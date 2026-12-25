// Package pkcs11 authenticates users by logging in to a PKCS#11 token with a
// PIN. The native provider needs cgo and the pkcs11 build tag; other builds
// must supply a SessionProvider.
package pkcs11

import (
	"context"
	"errors"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// Session represents an active PKCS#11 session capable of authenticating a PIN.
//
// Login BORROWS the PIN for the length of the call: an implementation reads it
// through WithBytes (or, where the binding only takes a string, through a
// copy it wipes), must not retain it, and must not destroy it.
type Session interface {
	// Login verifies the PIN. A nil error means the user is authenticated.
	Login(ctx context.Context, pin enclave.ByteAccess) error
	// Logout ends the session and releases everything Open acquired. It is
	// called exactly once after a successful Open, even when Login failed or ctx
	// is done. An error makes Authenticate fail.
	Logout(ctx context.Context) error
}

// SessionProvider abstracts creation of PKCS#11 sessions from configuration.
type SessionProvider interface {
	// Open returns a new session for one login. It must release its own resources
	// when it returns an error.
	Open(ctx context.Context, cfg Config) (Session, error)
}

var (
	errSystemProviderUnavailable = errors.New("pkcs11: system provider unavailable; build with PKCS#11 support to use default")
	// ErrInvalidPIN is for SessionProvider implementations to report a rejected
	// PIN. This package never returns it: the native provider returns the
	// github.com/miekg/pkcs11 error unchanged, for example
	// pkcs11.Error(pkcs11.CKR_PIN_INCORRECT).
	ErrInvalidPIN = errors.New("pkcs11: invalid PIN")
	// ErrNilAuthenticator indicates a method was called on a nil authenticator.
	ErrNilAuthenticator = errors.New("pkcs11: authenticator is nil")
	// ErrMissingPIN indicates Authenticate was called without a live PIN
	// enclave. A destroyed one also matches enclave.ErrEnclaveDestroyed.
	ErrMissingPIN = errors.New("pkcs11: pin must not be empty")
	// ErrMissingModulePath indicates the configuration names no PKCS#11 module.
	ErrMissingModulePath = errors.New("pkcs11: module path must not be empty")
	// ErrMissingTokenSelector indicates the configuration names neither a
	// token label nor a slot.
	ErrMissingTokenSelector = errors.New("pkcs11: either token label or slot must be specified")
)

// Config supplies the parameters required to locate and access a PKCS#11
// token. ModulePath, the path of the PKCS#11 shared library, and at least one
// of TokenLabel and Slot are required.
//
// TokenLabel selects the first present token with that label; the native
// provider ignores case and surrounding spaces. It is ignored when Slot is set.
// Slot is the slot ID as a decimal number; the native provider reports an
// invalid value at login, not in NewAuthenticator.
type Config struct {
	ModulePath string
	TokenLabel string
	Slot       string
}

func (c Config) validate() error {
	if c.ModulePath == "" {
		return ErrMissingModulePath
	}
	if c.TokenLabel == "" && c.Slot == "" {
		return ErrMissingTokenSelector
	}
	return nil
}

var systemSessionProvider SessionProvider

// SetSystemSessionProvider installs the default session provider used when callers
// pass nil to NewAuthenticator. Primarily useful for tests or wiring concrete
// implementations from hosting applications. It is not safe for concurrent use
// with NewAuthenticator; call it during program start. It does not affect
// existing authenticators.
func SetSystemSessionProvider(p SessionProvider) {
	systemSessionProvider = p
}

// Authenticator validates PIN-based credentials against a PKCS#11 token.
//
// It has no mutable state, so concurrent calls are as safe as its provider.
// The native provider is not safe for them: it initializes the module on every
// login and finalizes it afterwards, and that state is shared by the whole
// process. Do not let logins overlap each other, or any other use of the same
// module in the process.
type Authenticator struct {
	cfg      Config
	provider SessionProvider
}

// NewAuthenticator constructs a PKCS#11 authenticator. If provider is nil the
// package-level system provider is used. The native one exists only in builds
// with cgo and the pkcs11 build tag; it loads Config.ModulePath at each login.
// In other builds a nil provider is an error unless SetSystemSessionProvider
// installed one.
//
// It returns ErrMissingModulePath or ErrMissingTokenSelector for an incomplete
// configuration. It does not open the module or check that the token exists.
func NewAuthenticator(cfg Config, provider SessionProvider) (*Authenticator, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if provider == nil {
		if systemSessionProvider == nil {
			return nil, errSystemProviderUnavailable
		}
		provider = systemSessionProvider
	}
	return &Authenticator{cfg: cfg, provider: provider}, nil
}

// Authenticate opens a PKCS#11 session and attempts to log in with the provided PIN.
//
// The PIN is BORROWED: it is lent to the session's Login and never destroyed
// here; the caller still owns it.
func (a *Authenticator) Authenticate(ctx context.Context, pin enclave.ByteAccess) (err error) {
	if a == nil {
		return ErrNilAuthenticator
	}
	if err := credential.Require(pin, ErrMissingPIN); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	session, err := a.provider.Open(ctx, a.cfg)
	if err != nil {
		return err
	}

	defer func() {
		if cerr := session.Logout(ctx); cerr != nil {
			if err != nil {
				err = errors.Join(err, cerr)
			} else {
				err = cerr
			}
		}
	}()

	return session.Login(ctx, pin)
}
