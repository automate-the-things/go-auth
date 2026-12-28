package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// Authenticator performs username/password authentication against an LDAP directory.
type Authenticator struct {
	url            string
	userDNTemplate string
	serviceBindDN  string
	// servicePassword is the service account's bind password in locked
	// memory. The authenticator owns it from the moment WithServiceAccount is
	// applied, opens it only for the duration of a single service bind, and
	// destroys it in Close (or in NewAuthenticator, if construction fails).
	servicePassword enclave.ByteAccess
	// hasServiceAccount records that WithServiceAccount was applied, so that an
	// empty DN is refused instead of skipping the service bind.
	hasServiceAccount bool
	// optionErr collects a failed Destroy of a password an option replaced.
	// Options cannot return an error, so NewAuthenticator reports it.
	optionErr   error
	startTLS    bool
	tlsConfig   *tls.Config
	timeout     time.Duration
	implicitTLS bool
	// target is the parsed URL; targetErr, when set, is reported by the dial.
	target    target
	targetErr error
	// inflight counts the calls that passed enter. Close sets closed first and
	// then waits for them, so the credential is destroyed only once no call
	// can still need it, and a call that arrives meanwhile is refused at once
	// instead of waiting past its own deadline.
	inflight sync.WaitGroup
	mu       sync.Mutex
	closed   bool // guarded by mu

	dialContext func(ctx context.Context) (ldapConn, error)
}

// Option configures the authenticator.
type Option func(*Authenticator)

// WithUserDNTemplate configures how user DNs are derived from usernames.
// The template must contain exactly one %s verb, which will be replaced with
// the username, and no other verb; %% stands for a percent sign.
// NewAuthenticator refuses any other template.
func WithUserDNTemplate(template string) Option {
	return func(a *Authenticator) {
		a.userDNTemplate = template
	}
}

// WithServiceAccount sets the DN and password used for an initial bind before
// authenticating users. NewAuthenticator refuses a blank DN.
//
// The authenticator TAKES OWNERSHIP of password: NewAuthenticator destroys it
// if construction fails, and Close destroys it otherwise. Do not use or
// destroy it after passing it here. Applying the option twice replaces the
// first password, which is destroyed.
//
// The password is opened only for the duration of the service bind. go-ldap's
// Bind takes it as a string, so it is lent through a heap copy that is wiped
// when the bind returns; go-ldap's BER packet keeps its own copy, which is
// residue R1 (docs/security/credential-residues.md).
func WithServiceAccount(dn string, password enclave.ByteAccess) Option {
	return func(a *Authenticator) {
		if a.servicePassword != password {
			a.optionErr = credential.DestroyAll(a.optionErr, a.servicePassword)
		}
		a.hasServiceAccount = true
		a.serviceBindDN = dn
		a.servicePassword = password
	}
}

// WithStartTLS enables StartTLS negotiation after connecting over ldap://.
func WithStartTLS() Option {
	return func(a *Authenticator) {
		a.startTLS = true
	}
}

// WithTLSConfig supplies the TLS configuration used for StartTLS or ldaps
// connections. NewAuthenticator copies it and never changes cfg; in the copy an
// empty ServerName is replaced by the host of the LDAP URL.
func WithTLSConfig(cfg *tls.Config) Option {
	return func(a *Authenticator) {
		a.tlsConfig = cfg
	}
}

// WithTimeout limits each Authenticate call as a whole, from the connect to the
// user bind. Zero or less means no limit besides the call's context.
func WithTimeout(d time.Duration) Option {
	return func(a *Authenticator) {
		a.timeout = d
	}
}

// WithDialContext overrides the dial logic. Used in tests.
func WithDialContext(dial func(ctx context.Context) (ldapConn, error)) Option {
	return func(a *Authenticator) {
		a.dialContext = dial
	}
}

// ldapConn captures the subset of methods we exercise on *ldap.Conn.
type ldapConn interface {
	Bind(username, password string) error
	StartTLS(config *tls.Config) error
	Close() error
}

var (
	// ErrMissingTemplate indicates no template was supplied to derive user DNs.
	ErrMissingTemplate = errors.New("ldap: user DN template must be configured")
	// ErrInvalidTemplate indicates the user DN template does not have exactly
	// one %s verb, or has another verb.
	ErrInvalidTemplate = errors.New("ldap: user DN template must contain exactly one %s and no other verb")
	// ErrEmptyURL indicates NewAuthenticator was given no LDAP URL.
	ErrEmptyURL = errors.New("ldap: url must not be empty")
	// ErrMissingCredentials indicates Authenticate was called without a
	// username or without a live password enclave. A destroyed password also
	// matches enclave.ErrEnclaveDestroyed.
	ErrMissingCredentials = errors.New("ldap: username and password must not be empty")
	// ErrInvalidCredentials indicates the directory answered the user bind
	// with LDAPResultInvalidCredentials: it does not accept this username and
	// password. Every other failure, a refused service-account bind included,
	// does not match it. The error also wraps the go-ldap error.
	ErrInvalidCredentials = errors.New("ldap: invalid credentials")
	// ErrServiceDNRequired indicates WithServiceAccount was given a blank DN.
	ErrServiceDNRequired = errors.New("ldap: service account DN must be provided")
	// ErrServicePasswordRequired indicates WithServiceAccount was given a DN
	// without a live password enclave.
	ErrServicePasswordRequired = errors.New("ldap: service account password must be provided")
	// ErrClosed indicates the authenticator has been closed and its service
	// account password destroyed.
	ErrClosed = errors.New("ldap: authenticator is closed")
)

// NewAuthenticator constructs an LDAP authenticator targeting the provided LDAP URL.
//
// It owns the service-account password from WithServiceAccount on every
// return path: when it returns an error the password has already been
// destroyed.
func NewAuthenticator(url string, opts ...Option) (*Authenticator, error) {
	auth := &Authenticator{url: url}

	// Options run before the URL check so that a password handed over in one
	// of them is known to this function, and destroyed, on every refusal.
	for _, opt := range opts {
		if opt != nil {
			opt(auth)
		}
	}

	err := auth.validate()
	if auth.optionErr != nil {
		err = errors.Join(err, auth.optionErr)
	}
	if err != nil {
		return nil, credential.DestroyAll(err, auth.servicePassword)
	}

	// The URL is parsed once, here; the dial uses the result and reports a
	// URL that does not parse.
	auth.target, auth.targetErr = parseTarget(url)
	if auth.target.tls {
		auth.implicitTLS = true
		auth.startTLS = false
	}
	if auth.targetErr == nil && (auth.implicitTLS || auth.startTLS) {
		auth.tlsConfig = clientTLSConfig(auth.tlsConfig, auth.target.host)
	}

	return auth, nil
}

func (a *Authenticator) validate() error {
	if strings.TrimSpace(a.url) == "" {
		return ErrEmptyURL
	}
	if a.hasServiceAccount {
		if strings.TrimSpace(a.serviceBindDN) == "" {
			return ErrServiceDNRequired
		}
		if err := credential.Require(a.servicePassword, ErrServicePasswordRequired); err != nil {
			return err
		}
	}
	return validateTemplate(a.userDNTemplate)
}

func validateTemplate(template string) error {
	if template == "" {
		return ErrMissingTemplate
	}
	// %% is a literal percent sign, so the s after it is not a verb.
	verbs := strings.ReplaceAll(template, "%%", "")
	if strings.Count(verbs, "%s") != 1 || strings.Count(verbs, "%") != 1 {
		return ErrInvalidTemplate
	}
	return nil
}

// enter registers an Authenticate call, or reports false once Close has begun.
// Every successful enter is paired with inflight.Done.
func (a *Authenticator) enter() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return false
	}
	a.inflight.Add(1)
	return true
}

// closing reports whether Close has begun.
func (a *Authenticator) closing() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

// Close destroys the service-account password the authenticator owns. It
// waits for every in-flight Authenticate to return first — one that has not
// reached its service bind yet still needs the password — and it is
// idempotent. Authenticate fails with ErrClosed as soon as Close has begun.
func (a *Authenticator) Close() error {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	a.inflight.Wait()
	return credential.Destroy(a.servicePassword)
}

// Authenticate binds to LDAP using the derived user DN.
//
// The error matches ErrInvalidCredentials only when the directory refused the
// user's own credentials before ctx ended and before Close began; any other
// error is a login that was not decided.
//
// The password is BORROWED: it is opened for the user bind and never
// destroyed here; the caller still owns it.
//
// The call ends when ctx or the WithTimeout limit does, whatever the server is
// doing; the error then matches context.Canceled or context.DeadlineExceeded.
func (a *Authenticator) Authenticate(ctx context.Context, username string, password enclave.ByteAccess) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.enter() {
		return ErrClosed
	}
	defer a.inflight.Done()
	if strings.TrimSpace(username) == "" {
		return ErrMissingCredentials
	}
	if err := credential.Require(password, ErrMissingCredentials); err != nil {
		return err
	}
	if a.userDNTemplate == "" {
		return ErrMissingTemplate
	}

	if a.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.timeout)
		defer cancel()
	}

	userDN := fmt.Sprintf(a.userDNTemplate, username)

	conn, err := a.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if a.startTLS {
		if err := conn.StartTLS(a.tlsConfig); err != nil {
			return stepError(ctx, "starttls", err)
		}
	}

	if a.serviceBindDN != "" {
		// Residue R1: go-ldap's Bind takes the password as a string.
		err := credential.WithTransientString(a.servicePassword, func(servicePassword string) error {
			return conn.Bind(a.serviceBindDN, servicePassword)
		})
		if err != nil {
			return stepError(ctx, "service bind", err)
		}
	}

	// Residue R1: go-ldap's Bind takes the password as a string.
	err = credential.WithTransientString(password, func(userPassword string) error {
		return conn.Bind(userDN, userPassword)
	})
	if err != nil {
		// Only an answer that arrives while the login is still live is a
		// refusal; after a cancel, the deadline or the start of Close, the
		// login returns what stepError gives it.
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) && ctx.Err() == nil && !a.closing() {
			return fmt.Errorf("ldap: user bind failed: %w: %w", ErrInvalidCredentials, err)
		}
		return stepError(ctx, "user bind", err)
	}
	// The connection is closed asynchronously when ctx ends, so a success can
	// arrive after it: a login decided after its deadline does not count.
	if err := ctx.Err(); err != nil {
		return stepError(ctx, "user bind", err)
	}

	return nil
}
