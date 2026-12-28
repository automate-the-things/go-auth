// RADIUS is in every build and refuses to run when FIPS is activated.
//
// Every RADIUS reply is authenticated with MD5: RFC 2865 §3 defines the
// Response Authenticator as MD5(Code || ID || Length || RequestAuth ||
// Attributes || Secret), and RFC 2869 §5.14 defines the Message-Authenticator
// as HMAC-MD5. There is no conforming RADIUS without MD5, and RadSec (RFC 6614)
// does not help — it wraps the same packet in TLS, and the inner authenticator
// is still MD5. So this backend cannot be made FIPS-140-only compliant; under
// GODEBUG=fips140=only NewAuthenticator returns ErrFIPSUnsupported (fips.go)
// rather than shipping a backend that panics on first use. See docs/fips.md.

// Package radius authenticates users against a RADIUS server, with PAP or
// EAP-TLS, over UDP or RadSec (RADIUS over TLS). It is unavailable when FIPS is
// enforced: see ErrFIPSUnsupported.
package radius

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"
	radiuslib "layeh.com/radius"
	"layeh.com/radius/rfc2865"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

var (
	// ErrRejected indicates the RADIUS server rejected the credentials provided.
	ErrRejected = errors.New("radius: access rejected")
	// ErrEmptyAddress indicates NewAuthenticator was given no server address.
	ErrEmptyAddress = errors.New("radius: address must not be empty")
	// ErrMissingSharedSecret indicates NewAuthenticator was given no live
	// shared-secret enclave. A destroyed one also matches
	// enclave.ErrEnclaveDestroyed.
	ErrMissingSharedSecret = errors.New("radius: secret must not be empty")
	// ErrMissingUsername indicates a PAP Authenticate was called without a
	// username.
	ErrMissingUsername = errors.New("radius: username must not be empty")
	// ErrMissingPassword indicates a PAP Authenticate was called without a
	// live password enclave. A destroyed one also matches
	// enclave.ErrEnclaveDestroyed.
	ErrMissingPassword = errors.New("radius: password must not be empty")
	// ErrClosed indicates the authenticator has been closed and its shared
	// secret destroyed.
	ErrClosed = errors.New("radius: authenticator is closed")
)

type packetExchanger interface {
	exchange(ctx context.Context, packet *radiuslib.Packet, addr string) (*radiuslib.Packet, error)
}

type authConfig struct {
	exchanger          packetExchanger
	network            string
	tlsConfig          *tls.Config
	useTLS             bool
	tlsDialer          dialContext
	retry              time.Duration
	maxPacketErrors    int
	insecureSkipVerify bool
	dialTimeout        time.Duration
	eapTLS             *EAPTLSConfig
}

type dialContext interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Option configures an Authenticator.
type Option func(*authConfig)

// WithPacketExchanger replaces the transport. It is a test seam: the interface
// is unexported, so only this package can implement it. The other transport
// options have no effect with it.
//
// The packet an exchanger is given aliases the shared secret's locked pages,
// borrowed for the length of the exchange and unmapped by Close. An
// implementation must not retain the packet, its Secret field, or anything
// derived from them beyond the call — a read after Close is of unmapped memory
// and faults the process.
// The exchangers in this package, and layeh.com/radius itself, use the secret
// only on the synchronous encode and verify paths.
func WithPacketExchanger(pe packetExchanger) Option {
	return func(c *authConfig) {
		c.exchanger = pe
	}
}

// WithNetwork overrides the transport network used by the underlying RADIUS client when TLS is not enabled.
func WithNetwork(network string) Option {
	return func(c *authConfig) {
		c.network = network
	}
}

// WithTLSConfig enables RadSec (RADIUS-over-TLS) using the provided TLS configuration.
// The configuration is cloned, so later changes to it have no effect. A nil
// configuration makes NewAuthenticator fail. With WithTLSDialer the
// configuration is required but not used.
func WithTLSConfig(cfg *tls.Config) Option {
	return func(c *authConfig) {
		c.useTLS = true
		c.tlsConfig = cfg
	}
}

// WithTLSDialer overrides the RadSec dialer. Primarily used for testing.
//
// It has an effect only together with WithTLSConfig. The dialer must set up TLS
// itself: the TLS configuration and WithDialTimeout are not applied to it.
func WithTLSDialer(d dialContext) Option {
	return func(c *authConfig) {
		c.tlsDialer = d
	}
}

// WithRetry sets the interval at which an unanswered Access-Request is resent.
// By default, and when d is zero or negative, nothing is resent.
func WithRetry(d time.Duration) Option {
	return func(c *authConfig) {
		c.retry = d
	}
}

// WithMaxPacketErrors makes an exchange fail at the nth response that is
// malformed or fails the Response Authenticator check. Earlier ones are
// dropped. By default, and when n is zero or negative, there is no limit.
func WithMaxPacketErrors(n int) Option {
	return func(c *authConfig) {
		c.maxPacketErrors = n
	}
}

// WithInsecureSkipVerify turns off verification of the Response Authenticator
// when skip is true. It changes neither TLS certificate verification nor the
// Message-Authenticator check of EAP-TLS. Avoid enabling outside of controlled
// tests.
func WithInsecureSkipVerify(skip bool) Option {
	return func(c *authConfig) {
		c.insecureSkipVerify = skip
	}
}

// WithEAPTLS enables EAP-TLS authentication, in place of PAP, using the provided
// configuration. The pointer is kept, not copied: do not change the value
// afterwards. A nil cfg leaves PAP in force, without an error.
func WithEAPTLS(cfg *EAPTLSConfig) Option {
	return func(c *authConfig) {
		c.eapTLS = cfg
	}
}

// WithDialTimeout bounds connecting to the server, the TLS handshake of RadSec
// included. It does not bound waiting for a response; use the context for that.
// By default, and when d is zero or negative, there is no timeout.
func WithDialTimeout(d time.Duration) Option {
	return func(c *authConfig) {
		c.dialTimeout = d
	}
}

type radiusClient struct {
	client *radiuslib.Client
}

type tlsPacketExchanger struct {
	dialer             dialContext
	retry              time.Duration
	maxPacketErrors    int
	insecureSkipVerify bool
}

func (c radiusClient) exchange(ctx context.Context, packet *radiuslib.Packet, addr string) (*radiuslib.Packet, error) {
	return c.client.Exchange(ctx, packet, addr)
}

// Authenticator performs PAP or, with WithEAPTLS, EAP-TLS authentication against
// an upstream RADIUS server. It is safe for concurrent use. Create it with
// NewAuthenticator.
type Authenticator struct {
	address string
	// secret is the RADIUS shared secret in locked memory. The authenticator
	// owns it, borrows it for the length of a single packet exchange, and
	// destroys it in Close.
	secret enclave.ByteAccess
	client packetExchanger
	eapTLS *EAPTLSConfig
	// lifecycle orders Close against in-flight calls: every call holds the
	// read lock for its whole length and Close takes the write lock, so the
	// credential is destroyed only once no call can still need it.
	lifecycle sync.RWMutex
	closed    bool // guarded by lifecycle
}

// NewAuthenticator constructs a RADIUS authenticator.
//
// The address must include host and port (for example, "127.0.0.1:1812").
// sharedSecret is the shared secret that protects Access-Request packets, in
// locked memory; build it with enclave.NewMemory (which wipes the
// caller's slice) or, from a configuration string, with
// enclave.NewMemory([]byte(s)). Options adjust transport behavior,
// enable TLS, or supply custom packet exchangers.
//
// It TAKES OWNERSHIP of sharedSecret on every return path: when it returns an
// error — the FIPS refusal included — the enclave has already been destroyed,
// and otherwise Close destroys it. Do not use or destroy it afterwards, and
// give each authenticator its own enclave.
//
// Under FIPS activation this returns ErrFIPSUnsupported ahead of every argument
// check, whatever the arguments are, so startup code can branch on
// errors.Is(err, ErrFIPSUnsupported) to learn the backend is unavailable.
func NewAuthenticator(address string, sharedSecret enclave.ByteAccess, opts ...Option) (*Authenticator, error) {
	auth, err := newAuthenticator(address, sharedSecret, opts)
	if err != nil {
		return nil, credential.DestroyAll(err, sharedSecret)
	}
	return auth, nil
}

func newAuthenticator(address string, sharedSecret enclave.ByteAccess, opts []Option) (*Authenticator, error) {
	// Refuse to start under FIPS activation rather than panic on the first
	// Access-Request, ahead of the argument checks: a FIPS-activated
	// deployment must be told the backend is categorically unavailable, not
	// that its arguments are wrong. See fips.go.
	if fips140OnlyActive() {
		return nil, ErrFIPSUnsupported
	}
	if address == "" {
		return nil, ErrEmptyAddress
	}
	if err := credential.Require(sharedSecret, ErrMissingSharedSecret); err != nil {
		return nil, err
	}

	cfg := &authConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}

	client := cfg.exchanger
	if client == nil {
		if cfg.useTLS {
			tlsExchanger, err := newTLSPacketExchanger(cfg)
			if err != nil {
				return nil, err
			}
			client = tlsExchanger
		} else {
			netDialer := net.Dialer{}
			if cfg.dialTimeout > 0 {
				netDialer.Timeout = cfg.dialTimeout
			}
			rClient := &radiuslib.Client{}
			if cfg.network != "" {
				rClient.Net = cfg.network
			}
			rClient.Dialer = netDialer
			if cfg.retry > 0 {
				rClient.Retry = cfg.retry
			}
			if cfg.maxPacketErrors > 0 {
				rClient.MaxPacketErrors = cfg.maxPacketErrors
			}
			rClient.InsecureSkipVerify = cfg.insecureSkipVerify
			client = radiusClient{client: rClient}
		}
	}

	return &Authenticator{
		address: address,
		secret:  sharedSecret,
		client:  client,
		eapTLS:  cfg.eapTLS,
	}, nil
}

// Close destroys the shared secret the authenticator owns. It waits for every
// in-flight Authenticate to return first, and it is idempotent. Authenticate
// fails with ErrClosed afterwards.
func (a *Authenticator) Close() error {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	a.closed = true
	return credential.Destroy(a.secret)
}

// Authenticate validates the provided username/password pair.
//
// The password is BORROWED and never destroyed here. With EAP-TLS configured
// the client certificate is the credential, the password is ignored, and it
// may be nil. The username is then used only when EAPTLSConfig.Identity is
// empty.
//
// A nil ctx means context.Background. Without a deadline, a server that does
// not answer blocks the call, and Close with it.
func (a *Authenticator) Authenticate(ctx context.Context, username string, password enclave.ByteAccess) error {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	if a.closed {
		return ErrClosed
	}
	if a.eapTLS != nil {
		return a.authenticateEAPTLS(ctx, username)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if username == "" {
		return ErrMissingUsername
	}
	if err := credential.Require(password, ErrMissingPassword); err != nil {
		return err
	}

	// The packet keeps a reference to the shared secret rather than a copy of
	// it: layeh.com/radius reads it back when the request is encoded and again
	// when the response authenticator is checked. So the whole exchange runs
	// inside the borrow, and only the response code — which carries nothing
	// secret — is carried back out. Nothing that aliases the key may escape
	// this callback: Close unmaps the pages, so a retained reference faults
	// rather than reads stale bytes.
	var code radiuslib.Code
	// Residue R2: layeh's MD5 state absorbs the shared secret on the heap.
	err := credential.WithBytes(a.secret, func(sharedSecret []byte) error {
		packet := radiuslib.New(radiuslib.CodeAccessRequest, sharedSecret)
		if err := rfc2865.UserName_SetString(packet, username); err != nil {
			return fmt.Errorf("radius: set username: %w", err)
		}
		// UserPassword_Set obfuscates straight out of the borrowed bytes
		// (RFC 2865 §5.2); only the obfuscated attribute reaches the packet.
		err := credential.WithBytes(password, func(plaintext []byte) error {
			return rfc2865.UserPassword_Set(packet, plaintext)
		})
		if err != nil {
			return fmt.Errorf("radius: set password: %w", err)
		}

		response, err := a.client.exchange(ctx, packet, a.address)
		if err != nil {
			return err
		}
		code = response.Code
		return nil
	})
	if err != nil {
		return err
	}

	switch code {
	case radiuslib.CodeAccessAccept:
		return nil
	case radiuslib.CodeAccessReject:
		return ErrRejected
	default:
		return fmt.Errorf("radius: unexpected response code %s", code)
	}
}

func newTLSPacketExchanger(cfg *authConfig) (*tlsPacketExchanger, error) {
	if cfg.tlsConfig == nil {
		return nil, errors.New("radius: TLS configuration must be provided")
	}

	var dialer dialContext
	if cfg.tlsDialer != nil {
		dialer = cfg.tlsDialer
	} else {
		clone := cfg.tlsConfig.Clone()
		if clone == nil {
			return nil, errors.New("radius: TLS configuration must not be nil")
		}
		// FreeRADIUS takes each TLS record as one whole RADIUS packet, and
		// dynamic record sizing would split a packet larger than about 1200
		// bytes over several records. exchange writes a packet with one Write,
		// so it then travels in one record.
		clone.DynamicRecordSizingDisabled = true
		netDialer := &net.Dialer{}
		if cfg.dialTimeout > 0 {
			netDialer.Timeout = cfg.dialTimeout
		}
		dialer = &tls.Dialer{
			NetDialer: netDialer,
			Config:    clone,
		}
	}

	return &tlsPacketExchanger{
		dialer:             dialer,
		retry:              cfg.retry,
		maxPacketErrors:    cfg.maxPacketErrors,
		insecureSkipVerify: cfg.insecureSkipVerify,
	}, nil
}

func (t *tlsPacketExchanger) exchange(ctx context.Context, packet *radiuslib.Packet, addr string) (*radiuslib.Packet, error) {
	if ctx == nil {
		return nil, errors.New("radius: context must not be nil")
	}

	wire, err := packet.Encode()
	if err != nil {
		return nil, err
	}

	conn, err := t.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		return nil, err
	}
	defer conn.Close()

	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}

	// The retransmit goroutine stops on stopCtx; failures are judged against
	// the caller's ctx. context closes a parent's Done channel before it
	// cancels the children, so a peer reacting to the caller's cancellation can
	// fail the Read while stopCtx still reads as live. The
	// caller's Err is set before its Done closes, so checking it is never
	// behind the peer.
	stopCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var retryTimer <-chan time.Time
	if t.retry > 0 {
		ticker := time.NewTicker(t.retry)
		defer ticker.Stop()
		retryTimer = ticker.C
	}

	go func() {
		defer conn.Close()
		for {
			select {
			case <-retryTimer:
				// Best-effort retransmit: a failed write is retried on the
				// next tick, and the surrounding read loop reports timeout.
				_, _ = conn.Write(wire)
			case <-stopCtx.Done():
				return
			}
		}
	}()

	incoming := make([]byte, radiuslib.MaxPacketLength)
	var packetErrorCount int

	for {
		n, err := conn.Read(incoming)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, err
		}

		received, err := radiuslib.Parse(incoming[:n], packet.Secret)
		if err != nil {
			packetErrorCount++
			if t.maxPacketErrors > 0 && packetErrorCount >= t.maxPacketErrors {
				return nil, err
			}
			continue
		}

		if !t.insecureSkipVerify && !radiuslib.IsAuthenticResponse(incoming[:n], wire, packet.Secret) {
			packetErrorCount++
			if t.maxPacketErrors > 0 && packetErrorCount >= t.maxPacketErrors {
				return nil, &radiuslib.NonAuthenticResponseError{}
			}
			continue
		}

		return received, nil
	}
}
