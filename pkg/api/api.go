// Package api puts the go-auth backends behind one Login call.
//
// An adapter such as LDAP or OAuth turns an authenticator into a Handler, and
// a Service tries its named handlers in order. The caller keeps ownership of
// the authenticators: a Service never closes them. The package logs nothing;
// the returned error is its only report.
package api

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
	ldapauth "github.com/jeremyhahn/go-auth/pkg/ldap"
	"github.com/jeremyhahn/go-auth/pkg/oauth"
	"github.com/jeremyhahn/go-auth/pkg/otp"
	"github.com/jeremyhahn/go-auth/pkg/pam"
	"github.com/jeremyhahn/go-auth/pkg/pkcs11"
	"github.com/jeremyhahn/go-auth/pkg/radius"
	"github.com/jeremyhahn/go-auth/pkg/tacacs"
	"github.com/jeremyhahn/go-auth/pkg/tpm2"
	"github.com/jeremyhahn/go-auth/pkg/yubikey"
)

// Handler defines the contract for a backend authenticator.
// The implementation should return nil on success or an error on failure. When
// the user or the credential is not accepted, the error is or wraps ErrRejected;
// any other error means that the login could not be decided.
//
// password and otp are BORROWED for the length of the call and either may be
// nil. A Handler must not retain them and must not destroy them: they belong to
// the caller, which is Service.Login for a login through a Service.
type Handler interface {
	Authenticate(ctx context.Context, username string, password, otp enclave.ByteAccess) error
}

// HandlerFunc adapts a function to the Handler interface.
type HandlerFunc func(ctx context.Context, username string, password, otp enclave.ByteAccess) error

// Authenticate executes the underlying function.
func (f HandlerFunc) Authenticate(ctx context.Context, username string, password, otp enclave.ByteAccess) error {
	return f(ctx, username, password, otp)
}

// BackendName identifies a registered authentication backend.
type BackendName string

const (
	BackendPAM     BackendName = "pam"
	BackendRADIUS  BackendName = "radius"
	BackendTACACS  BackendName = "tacacs"
	BackendLDAP    BackendName = "ldap"
	BackendPKCS11  BackendName = "pkcs11"
	BackendYubiKey BackendName = "yubikey"
	BackendOAuth   BackendName = "oauth"
	BackendTPM2    BackendName = "tpm2"
	BackendOTP     BackendName = "otp"
)

// Backend represents a named authentication backend.
type Backend struct {
	Name    BackendName
	Handler Handler
}

// Config contains the ordered list of backends the service should attempt.
type Config struct {
	Backends []Backend
}

// Service coordinates authentication attempts across configured backends.
type Service struct {
	backends []Backend
}

var (
	// ErrNoBackends indicates the service was initialized without any backends.
	ErrNoBackends = errors.New("api: no authentication backends configured")
	// ErrInvalidBackend indicates that a configured backend cannot be used: it
	// has no handler, a nil HandlerFunc, an adapter over a nil authenticator,
	// no name, or the name of an earlier backend. An adapter over a nil
	// authenticator also returns it when it is called directly.
	ErrInvalidBackend = errors.New("api: invalid backend")
	// ErrBackendNotFound indicates a requested backend name does not exist.
	ErrBackendNotFound = errors.New("api: requested backend not configured")
	// ErrMissingCredentials indicates the request does not contain mandatory
	// fields: a username and a live password enclave. A destroyed password
	// also matches enclave.ErrEnclaveDestroyed.
	ErrMissingCredentials = errors.New("api: username and password are required")
	// ErrMissingPIN indicates a backend requires a PIN/secret but none was provided.
	ErrMissingPIN = errors.New("api: pin required")
	// ErrMissingOTP indicates a backend requires an OTP but none was provided.
	ErrMissingOTP = errors.New("api: otp required")
)

// NewService builds a Service from the supplied configuration.
//
// It returns ErrNoBackends for an empty list. It returns ErrInvalidBackend,
// with the backend's index and the reason, for a backend with no handler, a
// nil HandlerFunc, an adapter over a nil authenticator, an empty name, or a
// name that an earlier backend has. The first fault is the one reported. A nil
// authenticator is an untyped nil or a nil pointer. A nil pointer of the
// caller's own Handler type is not detected.
//
// The list is copied, so a later change to cfg.Backends has no effect.
func NewService(cfg Config) (*Service, error) {
	if len(cfg.Backends) == 0 {
		return nil, ErrNoBackends
	}

	backends := make([]Backend, 0, len(cfg.Backends))
	seen := map[BackendName]struct{}{}
	for i, b := range cfg.Backends {
		if b.Handler == nil {
			return nil, fmt.Errorf("%w at index %d: no handler", ErrInvalidBackend, i)
		}
		switch h := b.Handler.(type) {
		case HandlerFunc:
			if h == nil {
				return nil, fmt.Errorf("%w at index %d: nil handler function", ErrInvalidBackend, i)
			}
		case nilAuthenticatorHandler:
			return nil, fmt.Errorf("%w at index %d: %s", ErrInvalidBackend, i, h.reason())
		}
		if b.Name == "" {
			return nil, fmt.Errorf("%w at index %d: empty name", ErrInvalidBackend, i)
		}
		if _, ok := seen[b.Name]; ok {
			return nil, fmt.Errorf("%w at index %d: duplicate name %q", ErrInvalidBackend, i, b.Name)
		}
		seen[b.Name] = struct{}{}
		backends = append(backends, b)
	}

	return &Service{backends: backends}, nil
}

// LoginRequest contains the credentials and optional target backend.
//
// Username and Password are always required, also for a backend that ignores
// them. An empty Backend selects every backend, in order.
//
// Password and OTP are go-enclave locked memory. Password carries whatever
// single credential the target backend takes — a password, a PKCS#11 PIN, a
// TPM authorization value or an OAuth bearer token — and OTP the one-time
// password for backends that take one. Build them with
// enclave.NewMemory (which wipes the caller's slice) or, at a boundary
// that hands out strings, enclave.NewMemory([]byte(s)), which leaves the
// string itself in memory.
//
// Service.Login TAKES OWNERSHIP of both: it destroys them when the attempt
// completes, whether it succeeds, fails or is refused. Do not use or destroy
// them after passing the request to Login, and build a new request for a
// retry.
type LoginRequest struct {
	Backend  BackendName
	Username string
	Password enclave.ByteAccess
	OTP      enclave.ByteAccess
}

// Login attempts authentication using the configured backends.
//
// It tries the backend named in req.Backend, or every backend in order when
// that is empty, and returns nil at the first success. When every one of them
// fails, it returns their errors joined, each with its backend's name.
//
// The joined error matches ErrRejected when at least one backend refused the
// login and none failed. A backend that returned ErrMissingOTP or ErrMissingPIN
// was skipped and counts as neither. When one backend refused and another
// failed, the login was not decided: the error does not match ErrRejected, but
// still matches each backend's own values.
//
// A nil or empty Service returns ErrNoBackends, an empty username or a password
// that is nil or destroyed returns ErrMissingCredentials, and an unknown
// backend name returns ErrBackendNotFound. A nil ctx counts as
// context.Background(). A ctx that is done before a backend is tried ends the
// login with the context's error alone.
//
// It owns req.Password and req.OTP and destroys them before returning, on
// every path. Backends borrow them for the length of their attempt. A failed
// Destroy is joined to the returned error, so a login that succeeded still
// reports credentials that could not be wiped.
func (s *Service) Login(ctx context.Context, req LoginRequest) (err error) {
	defer func() {
		err = credential.DestroyAll(err, req.Password, req.OTP)
	}()

	if s == nil || len(s.backends) == 0 {
		return ErrNoBackends
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Username == "" {
		return ErrMissingCredentials
	}
	if err := credential.Require(req.Password, ErrMissingCredentials); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	var targets []Backend
	if req.Backend != "" {
		for _, b := range s.backends {
			if b.Name == req.Backend {
				targets = append(targets, b)
				break
			}
		}
		if len(targets) == 0 {
			return ErrBackendNotFound
		}
	} else {
		targets = s.backends
	}

	var errs []error
	for _, b := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := b.Handler.Authenticate(ctx, req.Username, req.Password, req.OTP); err == nil {
			return nil
		} else {
			errs = append(errs, fmt.Errorf("%s: %w", b.Name, err))
		}
	}

	if len(errs) == 0 {
		return ErrNoBackends
	}
	return joinBackendErrors(errs)
}

// passwordAuthenticator describes authenticators that take a username and a
// password (or bearer token) held in an enclave.
type passwordAuthenticator interface {
	Authenticate(ctx context.Context, username string, password enclave.ByteAccess) error
}

// pinAuthenticator describes authenticators that take a single PIN or
// authorization value held in an enclave.
type pinAuthenticator interface {
	Authenticate(ctx context.Context, pin enclave.ByteAccess) error
}

// otpAuthenticator describes authenticators that take a one-time password
// held in an enclave.
type otpAuthenticator interface {
	Authenticate(ctx context.Context, otp enclave.ByteAccess) error
}

// firstLive returns primary when it holds material and fallback otherwise.
// This is the "password, else OTP" (or the reverse) choice the adapters
// make; it selects a borrowed enclave and copies nothing.
func firstLive(primary, fallback enclave.ByteAccess) enclave.ByteAccess {
	if credential.Alive(primary) {
		return primary
	}
	return fallback
}

// nilAuthenticatorHandler is what an adapter returns when its authenticator is
// nil. NewService refuses it, and calling it directly returns
// ErrInvalidBackend. Its value is the adapter's name.
type nilAuthenticatorHandler string

// reason says why the handler cannot be used.
func (h nilAuthenticatorHandler) reason() string {
	return string(h) + " adapter over a nil authenticator"
}

// Authenticate always returns ErrInvalidBackend.
func (h nilAuthenticatorHandler) Authenticate(context.Context, string, enclave.ByteAccess, enclave.ByteAccess) error {
	return fmt.Errorf("%w: %s", ErrInvalidBackend, h.reason())
}

// isNil reports whether auth is an untyped nil or a nil pointer. A nil
// *Authenticator in an interface is not equal to nil, so the pointer is
// checked by reflection.
func isNil(auth any) bool {
	if auth == nil {
		return true
	}
	v := reflect.ValueOf(auth)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// PAM creates a Handler that delegates to a PAM authenticator.
// It forwards the username and the password, or the OTP when there is no live
// password.
// pam.ErrRejected also matches ErrRejected.
// NewService refuses the Handler when auth is nil.
func PAM(auth passwordAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("PAM")
	}
	return HandlerFunc(func(ctx context.Context, username string, password, otp enclave.ByteAccess) error {
		return markRejected(auth.Authenticate(ctx, username, firstLive(password, otp)), pam.ErrRejected)
	})
}

// RADIUS creates a Handler that delegates to a RADIUS authenticator.
// It forwards the username and the password, or the OTP when there is no live
// password.
// With EAP-TLS, radius.Authenticator ignores the password.
// radius.ErrRejected also matches ErrRejected.
// NewService refuses the Handler when auth is nil.
func RADIUS(auth passwordAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("RADIUS")
	}
	return HandlerFunc(func(ctx context.Context, username string, password, otp enclave.ByteAccess) error {
		return markRejected(auth.Authenticate(ctx, username, firstLive(password, otp)), radius.ErrRejected)
	})
}

// TACACS creates a Handler that delegates to a TACACS+ authenticator.
// It forwards the username and the password, or the OTP when there is no live
// password.
// tacacs.ErrAuthenticationFailed also matches ErrRejected.
// NewService refuses the Handler when auth is nil.
func TACACS(auth passwordAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("TACACS")
	}
	return HandlerFunc(func(ctx context.Context, username string, password, otp enclave.ByteAccess) error {
		return markRejected(auth.Authenticate(ctx, username, firstLive(password, otp)), tacacs.ErrAuthenticationFailed)
	})
}

// LDAP creates a Handler that delegates to an LDAP authenticator.
// It forwards the username and the password, and ignores the OTP.
// With an ldapauth.Authenticator, a login ends when its context or the
// authenticator's WithTimeout limit does, whichever is first.
// ldapauth.ErrInvalidCredentials also matches ErrRejected.
// NewService refuses the Handler when auth is nil.
func LDAP(auth passwordAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("LDAP")
	}
	return HandlerFunc(func(ctx context.Context, username string, password, _ enclave.ByteAccess) error {
		return markRejected(auth.Authenticate(ctx, username, password), ldapauth.ErrInvalidCredentials)
	})
}

// OAuth creates a Handler that delegates to an OAuth authenticator.
// The token is taken from the password, or from the OTP when there is no live
// password. Service.Login requires a live password, so pass it the token there.
// The username is forwarded, but oauth.Authenticator ignores it, so a valid
// token does not prove that it belongs to that user.
// oauth.ErrInvalidToken, ErrExpiredToken and ErrInvalidClaims also match
// ErrRejected, unless the introspection or the key set request failed.
// NewService refuses the Handler when auth is nil.
func OAuth(auth passwordAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("OAuth")
	}
	return HandlerFunc(func(ctx context.Context, username string, password, otp enclave.ByteAccess) error {
		return markOAuthRejected(auth.Authenticate(ctx, username, firstLive(password, otp)))
	})
}

// OTP creates a Handler that delegates to an OTP authenticator.
// The code is taken from the OTP, or from the password when there is no live
// OTP. With neither, the Handler returns ErrMissingOTP.
// The username is not forwarded, so a valid code does not prove that it belongs
// to that user.
// For TOTP, the code is validated against the current time with skew tolerance.
// For HOTP, the code is validated against the configured counter value, which
// the Handler never advances. Use otp.Authenticator.ValidateCounter for HOTP.
// otp.ErrInvalidCode also matches ErrRejected, unless the error wraps another
// cause.
// NewService refuses the Handler when auth is nil.
func OTP(auth otpAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("OTP")
	}
	return HandlerFunc(func(ctx context.Context, _ string, password, otp enclave.ByteAccess) error {
		code := firstLive(otp, password)
		if !credential.Alive(code) {
			return ErrMissingOTP
		}
		return markOTPRejected(auth.Authenticate(ctx, code))
	})
}

// PKCS11 adapts a PIN-based authenticator into a Handler.
// The PIN is taken from the password, or from the OTP when there is no live
// password. With neither, the Handler returns ErrMissingPIN.
// The username is not forwarded, so a valid PIN does not prove that the token
// belongs to that user.
// pkcs11.ErrInvalidPIN also matches ErrRejected. The native provider returns it
// for CKR_PIN_INCORRECT, CKR_PIN_INVALID and CKR_PIN_LEN_RANGE, but not for
// CKR_PIN_LOCKED or CKR_PIN_EXPIRED.
// NewService refuses the Handler when auth is nil.
func PKCS11(auth pinAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("PKCS11")
	}
	return HandlerFunc(func(ctx context.Context, _ string, password, otp enclave.ByteAccess) error {
		pin := firstLive(password, otp)
		if !credential.Alive(pin) {
			return ErrMissingPIN
		}
		return markRejected(auth.Authenticate(ctx, pin), pkcs11.ErrInvalidPIN)
	})
}

// YubiKey adapts an OTP-based authenticator into a Handler.
// It forwards only the OTP, and returns ErrMissingOTP without a live one.
// The username and the password are not forwarded, so a valid OTP does not prove
// that the YubiKey belongs to that user.
// yubikey.ErrInvalidOTP also matches ErrRejected.
// NewService refuses the Handler when auth is nil.
func YubiKey(auth otpAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("YubiKey")
	}
	return HandlerFunc(func(ctx context.Context, _ string, _, otp enclave.ByteAccess) error {
		if !credential.Alive(otp) {
			return ErrMissingOTP
		}
		return markRejected(auth.Authenticate(ctx, otp), yubikey.ErrInvalidOTP)
	})
}

// TPM2 adapts a TPM 2.0 authenticator into a Handler.
// The authorization value for the unseal is taken from the password, or from
// the OTP when there is no live password. With neither, the Handler returns
// ErrMissingPIN. Whether the TPM verifies the value depends on how the object
// was sealed.
// The username is not forwarded, so a success does not prove that the sealed
// object belongs to that user.
// tpm2.ErrInvalidPassword also matches ErrRejected.
// NewService refuses the Handler when auth is nil.
func TPM2(auth pinAuthenticator) Handler {
	if isNil(auth) {
		return nilAuthenticatorHandler("TPM2")
	}
	return HandlerFunc(func(ctx context.Context, _ string, password, otp enclave.ByteAccess) error {
		pin := firstLive(password, otp)
		if !credential.Alive(pin) {
			return ErrMissingPIN
		}
		return markRejected(auth.Authenticate(ctx, pin), tpm2.ErrInvalidPassword)
	})
}

// Ensure the concrete authenticators satisfy the passwordAuthenticator interface.
var (
	_ passwordAuthenticator = (*ldapauth.Authenticator)(nil)
	_ passwordAuthenticator = (*oauth.Authenticator)(nil)
	_ passwordAuthenticator = (*pam.Authenticator)(nil)
	_ passwordAuthenticator = (*radius.Authenticator)(nil)
	_ passwordAuthenticator = (*tacacs.Authenticator)(nil)
	_ pinAuthenticator      = (*pkcs11.Authenticator)(nil)
	_ pinAuthenticator      = (*tpm2.Authenticator)(nil)
	_ otpAuthenticator      = (*yubikey.Authenticator)(nil)
	_ otpAuthenticator      = (*otp.Authenticator)(nil)
)
