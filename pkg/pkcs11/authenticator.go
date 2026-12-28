// Package pkcs11 authenticates a user by logging in to a PKCS#11 token with a
// PIN.
//
// The native provider needs cgo and the pkcs11 build tag. It loads the module
// named in Config, logs in as the normal user, logs out and finalizes the
// module. It runs one login at a time in the process. In any other build, pass a
// SessionProvider to NewAuthenticator or install one with
// SetSystemSessionProvider.
package pkcs11

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// Session represents an active PKCS#11 session capable of authenticating a PIN.
//
// Login BORROWS the PIN for the length of the call: an implementation reads it
// through WithBytes (or, where the binding only takes a string, through a
// copy it wipes), must not retain it, and must not destroy it.
type Session interface {
	// Login presents the PIN to the token. A nil error means that the token
	// accepted it.
	Login(ctx context.Context, pin enclave.ByteAccess) error
	// Logout ends the session and releases what Open acquired. Authenticate
	// calls it once after each successful Open, also when Login failed, and
	// with the login's context, which may already be done. An error fails the
	// authentication.
	Logout(ctx context.Context) error
}

// SessionProvider abstracts creation of PKCS#11 sessions from configuration.
type SessionProvider interface {
	// Open returns a session on the token that cfg selects. When it returns an
	// error, Logout is not called.
	Open(ctx context.Context, cfg Config) (Session, error)
}

var (
	// ErrSystemProviderUnavailable indicates NewAuthenticator was given no
	// provider and none is installed. The native one needs cgo and the pkcs11
	// build tag.
	ErrSystemProviderUnavailable = errors.New("pkcs11: system provider unavailable; build with PKCS#11 support to use default")
	// ErrInvalidPIN indicates that the token refused the PIN as wrong. The
	// native provider wraps the module's CKR_PIN_INCORRECT, CKR_PIN_INVALID and
	// CKR_PIN_LEN_RANGE with it, so that errors.Is matches both it and the
	// module's own Error of github.com/miekg/pkcs11. CKR_PIN_LOCKED,
	// CKR_PIN_EXPIRED and other codes do not match it. A custom Session returns
	// it, bare or wrapped, for a wrong PIN.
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
	// ErrInvalidSlot indicates the configured slot is not a decimal slot ID
	// that fits in 32 bits.
	ErrInvalidSlot = errors.New("pkcs11: invalid slot")
)

// Config supplies the parameters required to locate and access a PKCS#11 token.
type Config struct {
	// ModulePath is the path of the PKCS#11 shared library. It is required.
	ModulePath string
	// TokenLabel is the label of the token. It is required unless Slot is set.
	// The native provider ignores case and surrounding spaces, and uses the
	// first token that matches.
	TokenLabel string
	// Slot is a decimal PKCS#11 slot ID that fits in 32 bits. It is required
	// unless TokenLabel is set. The native provider uses it, and not
	// TokenLabel, when both are set.
	Slot string
}

func (c Config) validate() error {
	if c.ModulePath == "" {
		return ErrMissingModulePath
	}
	if c.TokenLabel == "" && c.Slot == "" {
		return ErrMissingTokenSelector
	}
	if c.Slot != "" {
		if _, err := c.slotID(); err != nil {
			return err
		}
	}
	return nil
}

// slotID parses Slot.
func (c Config) slotID() (uint, error) {
	id, err := strconv.ParseUint(c.Slot, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidSlot, err)
	}
	return uint(id), nil
}

var systemSessionProvider SessionProvider

// SetSystemSessionProvider installs the default session provider used when callers
// pass nil to NewAuthenticator. Primarily useful for tests or wiring concrete
// implementations from hosting applications.
//
// It replaces the native provider, and affects only authenticators built
// afterwards. It is not synchronized: call it during start-up.
func SetSystemSessionProvider(p SessionProvider) {
	systemSessionProvider = p
}

// Authenticator validates PIN-based credentials against a PKCS#11 token.
// Build it with NewAuthenticator. It is safe for concurrent use if its provider
// is; the native provider is.
type Authenticator struct {
	cfg      Config
	provider SessionProvider
}

// NewAuthenticator constructs a PKCS#11 authenticator using the supplied configuration.
// If provider is nil the package-level system provider is used: the one installed with
// SetSystemSessionProvider or, in a build with cgo and the pkcs11 tag, the native one.
// Without either it returns ErrSystemProviderUnavailable.
//
// It checks only the form of the configuration, and does so before the provider. The
// native provider loads the module at each login, so a wrong path fails in Authenticate.
func NewAuthenticator(cfg Config, provider SessionProvider) (*Authenticator, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if provider == nil {
		if systemSessionProvider == nil {
			return nil, ErrSystemProviderUnavailable
		}
		provider = systemSessionProvider
	}
	return &Authenticator{cfg: cfg, provider: provider}, nil
}

// Authenticate opens a PKCS#11 session and attempts to log in with the provided PIN.
//
// The PIN is BORROWED: it is lent to the session's Login and never destroyed
// here; the caller still owns it. A nil or destroyed PIN returns ErrMissingPIN.
//
// A nil ctx counts as context.Background(). A ctx that is already done returns its
// error before a session is opened. Provider errors are returned unchanged. A failed
// Logout fails the authentication even when the login succeeded; when both fail, the
// two errors are joined.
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
