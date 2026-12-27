// Package yubikey validates YubiKey one-time passwords.
//
// An Authenticator holds the Yubico client id and API key and passes each OTP
// to an OTPValidator. The default validator is an HTTPValidator for YubiCloud,
// which is refused under FIPS 140-only mode with ErrFIPSUnsupported.
package yubikey

import (
	"context"
	"errors"
	"sync"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// OTPValidator describes a component capable of validating a YubiKey OTP.
//
// Both credentials are BORROWED for the length of the call: apiKey is the
// authenticator's Yubico API key and otp is the caller's one-time password.
// An implementation reads them through WithBytes, must not retain the bytes,
// and must not destroy either enclave.
//
// An Authenticator does not serialize its calls, so an implementation must be
// safe for concurrent use if the Authenticator is used from several goroutines.
type OTPValidator interface {
	Validate(ctx context.Context, clientID string, apiKey, otp enclave.ByteAccess) error
}

var (
	errSystemValidatorUnavailable = errors.New("yubikey: system validator unavailable; configure a validator implementation")
	// ErrInvalidOTP indicates HTTPValidator got a response whose status is not
	// OK. That covers every refusal by the service, not only a bad OTP. This
	// package does not check the syntax of the OTP.
	ErrInvalidOTP = errors.New("yubikey: invalid OTP")
	// ErrNilAuthenticator indicates a method was called on a nil authenticator.
	ErrNilAuthenticator = errors.New("yubikey: authenticator is nil")
	// ErrMissingClientID indicates the configuration has no Yubico client id.
	ErrMissingClientID = errors.New("yubikey: client id must not be empty")
	// ErrMissingAPIKey indicates the configuration has no live API key
	// enclave. A destroyed one also matches enclave.ErrEnclaveDestroyed.
	ErrMissingAPIKey = errors.New("yubikey: api key must not be empty")
	// ErrMissingOTP indicates Authenticate was called without a live OTP
	// enclave. A destroyed one also matches enclave.ErrEnclaveDestroyed.
	ErrMissingOTP = errors.New("yubikey: otp must not be empty")
	// ErrClosed indicates the authenticator has been closed and its API key
	// destroyed.
	ErrClosed = errors.New("yubikey: authenticator is closed")
)

// Config contains the inputs required to talk to a YubiKey validation service.
type Config struct {
	// ClientID is the client id issued by Yubico. It is required.
	ClientID string
	// APIKey is the base64 API key issued by Yubico, in locked memory. Build
	// it with enclave.NewMemory (which wipes the caller's slice) or,
	// from a configuration string, enclave.NewMemory([]byte(s)).
	//
	// NewAuthenticator TAKES OWNERSHIP of it on every return path, and Close
	// destroys it. Do not use or destroy it afterwards.
	APIKey enclave.ByteAccess
}

func (c Config) validate() error {
	if c.ClientID == "" {
		return ErrMissingClientID
	}
	return credential.Require(c.APIKey, ErrMissingAPIKey)
}

var systemValidator OTPValidator

// SetSystemValidator installs the package-level validator used when callers pass
// nil to NewAuthenticator. Useful for tests or dependency injection.
//
// After SetSystemValidator(nil) there is no default, and NewAuthenticator fails
// when its validator is nil. The call is not synchronized: do not run it at the
// same time as NewAuthenticator.
func SetSystemValidator(v OTPValidator) {
	systemValidator = v
}

// Authenticator validates YubiKey generated OTPs using a configured validator.
// It is safe for concurrent use if its validator is.
type Authenticator struct {
	cfg       Config
	validator OTPValidator
	// lifecycle orders Close against in-flight calls: every call holds the
	// read lock for its whole length and Close takes the write lock, so the
	// credential is destroyed only once no call can still need it.
	lifecycle sync.RWMutex
	closed    bool // guarded by lifecycle
}

// NewAuthenticator constructs a YubiKey authenticator. If validator is nil the
// package-level system validator is used — the YubiCloud HTTPValidator unless
// SetSystemValidator replaced it.
//
// It owns cfg.APIKey on every return path: when it returns an error the key
// has already been destroyed, and otherwise Close destroys it.
//
// Under FIPS activation it returns ErrFIPSUnsupported, ahead of the
// configuration checks, when the validator it would use is the YubiCloud one.
// Any other validator is accepted as usual.
func NewAuthenticator(cfg Config, validator OTPValidator) (*Authenticator, error) {
	if validator == nil {
		validator = systemValidator
	}
	if err := checkConstruction(cfg, validator); err != nil {
		return nil, credential.DestroyAll(err, cfg.APIKey)
	}
	return &Authenticator{cfg: cfg, validator: validator}, nil
}

func checkConstruction(cfg Config, validator OTPValidator) error {
	if refusedUnderFIPS(validator) {
		return ErrFIPSUnsupported
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if validator == nil {
		return errSystemValidatorUnavailable
	}
	return nil
}

// Close destroys the API key the authenticator owns. It waits for every
// in-flight Authenticate to finish — including a YubiCloud exchange whose
// response signature still has to be verified with the key — and it is
// idempotent.
// Authenticate fails with ErrClosed afterwards.
func (a *Authenticator) Close() error {
	if a == nil {
		return nil
	}
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	a.closed = true
	return credential.Destroy(a.cfg.APIKey)
}

// Authenticate validates the provided OTP.
//
// A YubiKey OTP is a credential for as long as the validation service would
// accept it, so it travels in an enclave like every other credential. It is
// BORROWED: the caller still owns it and destroys it.
//
// An Authenticator that did not come from NewAuthenticator has no
// configuration, and fails with ErrMissingClientID.
func (a *Authenticator) Authenticate(ctx context.Context, otp enclave.ByteAccess) error {
	if a == nil {
		return ErrNilAuthenticator
	}
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	if a.closed {
		return ErrClosed
	}
	// NewAuthenticator has checked the configuration; a zero value has none,
	// and no validator to call.
	if err := a.cfg.validate(); err != nil {
		return err
	}
	if err := credential.Require(otp, ErrMissingOTP); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return a.validator.Validate(ctx, a.cfg.ClientID, a.cfg.APIKey, otp)
}
