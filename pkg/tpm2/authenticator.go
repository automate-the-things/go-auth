package tpm2

import (
	"context"
	"errors"
	"fmt"
	"slices"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// Handle represents a TPM object handle for sealed data.
type Handle uint32

// TPMSession represents an active TPM connection capable of unsealing data.
type TPMSession interface {
	// Unseal attempts to unseal data from the TPM using the provided handle and password.
	// The provider starts the authorization session that the object needs, such
	// as a PCR policy session over Config.PCRSelection. Return a nil error only
	// when the TPM released the object.
	//
	// The password is BORROWED: read it through WithBytes, do not retain it,
	// do not destroy it. The unsealed data is returned in an enclave that the
	// CALLER owns; move the TPM's response into it with
	// enclave.NewMemory, which wipes the response buffer, so the
	// plaintext never stays on the heap. The authenticator destroys whatever
	// is returned, including an enclave returned alongside an error.
	//
	// When there is no enclave to return, return an untyped nil, never a
	// typed-nil pointer wrapped in the interface: the authenticator tells
	// "absent" from "present" with a nil check, and a method call on a
	// typed-nil enclave panics.
	Unseal(ctx context.Context, handle Handle, password enclave.ByteAccess) (enclave.ByteAccess, error)
	// Close terminates the TPM session. Authenticate calls it once after each
	// successful Open, with the login's context, which may already be done. An
	// error fails the authentication.
	Close(ctx context.Context) error
}

// TPMProvider abstracts creation of TPM sessions from configuration.
type TPMProvider interface {
	// Open establishes a connection to the TPM device and returns a session.
	Open(ctx context.Context, cfg Config) (TPMSession, error)
}

// Common errors returned by the TPM authenticator.
//
// ErrTPMUnavailable, ErrInvalidPassword, ErrPCRMismatch and ErrInvalidHandle are
// for providers to report. This package never returns them itself.
var (
	// ErrTPMUnavailable indicates the TPM device is not accessible.
	ErrTPMUnavailable = errors.New("tpm2: device unavailable")
	// ErrInvalidPassword indicates the supplied password was rejected during unsealing.
	ErrInvalidPassword = errors.New("tpm2: invalid authorization")
	// ErrPCRMismatch indicates PCR policy validation failed during unseal.
	ErrPCRMismatch = errors.New("tpm2: pcr policy validation failed")
	// ErrNilAuthenticator indicates a nil authenticator was used.
	ErrNilAuthenticator = errors.New("tpm2: authenticator is nil")
	// ErrEmptyPassword indicates Authenticate was called without a live
	// password enclave. A destroyed one also matches
	// enclave.ErrEnclaveDestroyed.
	ErrEmptyPassword = errors.New("tpm2: password must not be empty")
	// ErrInvalidHandle indicates an invalid sealed object handle.
	ErrInvalidHandle = errors.New("tpm2: invalid sealed object handle")
	// ErrSystemProviderUnavailable indicates NewAuthenticator was given no
	// provider and none is installed with SetSystemTPMProvider.
	ErrSystemProviderUnavailable = errors.New("tpm2: system provider unavailable; configure a TPM provider")
)

// Config supplies the parameters required to locate and unseal data from a TPM 2.0 device.
type Config struct {
	// DevicePath is the path to the TPM device (e.g., "/dev/tpm0", "/dev/tpmrm0").
	DevicePath string
	// SealedHandle is the TPM handle containing the sealed data.
	// This is typically a persistent handle (0x81xxxxxx) or transient handle.
	SealedHandle Handle
	// PCRSelection lists the PCRs of the object's policy. At least one is
	// required, each from 0 to 23. The package only passes the list to the
	// provider: it does not check that the object was sealed to these PCRs.
	PCRSelection []int
	// HashAlgorithm specifies the hash algorithm for PCR banks.
	// Supported values: "SHA1", "SHA256", "SHA384", "SHA512", in that case.
	// An empty value reaches the provider as it is; the provider must read it
	// as "SHA256". Under FIPS 140-only mode "SHA1" is refused with
	// ErrFIPSUnsupported.
	HashAlgorithm string
}

// validate checks that the configuration is valid.
func (c Config) validate() error {
	if c.DevicePath == "" {
		return errors.New("tpm2: device path must not be empty")
	}
	if c.SealedHandle == 0 {
		return errors.New("tpm2: sealed handle must be specified")
	}
	if len(c.PCRSelection) == 0 {
		return errors.New("tpm2: at least one PCR must be selected")
	}

	// Validate PCR numbers (typically 0-23 for TPM 2.0)
	for _, pcr := range c.PCRSelection {
		if pcr < 0 || pcr > 23 {
			return fmt.Errorf("tpm2: PCR %d is invalid; must be between 0 and 23", pcr)
		}
	}

	// Validate hash algorithm if specified
	if c.HashAlgorithm != "" {
		switch c.HashAlgorithm {
		case "SHA1":
			// Valid, except under FIPS 140-only mode
			return checkFIPSSHA1Bank()
		case "SHA256", "SHA384", "SHA512":
			// Valid algorithms
		default:
			return fmt.Errorf("tpm2: unsupported hash algorithm: %s", c.HashAlgorithm)
		}
	}

	return nil
}

var systemTPMProvider TPMProvider

// SetSystemTPMProvider installs the default TPM provider used when callers
// pass nil to NewAuthenticator. Primarily useful for tests or wiring concrete
// implementations from hosting applications.
//
// No provider is installed by default. A call affects only authenticators built
// afterwards. It is not synchronized: call it during start-up.
func SetSystemTPMProvider(p TPMProvider) {
	systemTPMProvider = p
}

// Authenticator validates credentials by unsealing data from a TPM 2.0 device.
// The TPM checks the PCRs only if the object was sealed with a PCR policy that is
// the only way to unseal it.
//
// Build it with NewAuthenticator. It is safe for concurrent use if its provider is.
type Authenticator struct {
	cfg      Config
	provider TPMProvider
}

// NewAuthenticator constructs a TPM 2.0 authenticator using the supplied configuration.
// If provider is nil, the provider installed with SetSystemTPMProvider is used; if there
// is none, it returns ErrSystemProviderUnavailable.
//
// Under FIPS 140-only mode a HashAlgorithm of "SHA1" returns ErrFIPSUnsupported.
//
// It checks only the form of the configuration, and does so before the provider. It does
// not open the device or look at the sealed object. It copies cfg.PCRSelection.
func NewAuthenticator(cfg Config, provider TPMProvider) (*Authenticator, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if provider == nil {
		if systemTPMProvider == nil {
			return nil, ErrSystemProviderUnavailable
		}
		provider = systemTPMProvider
	}
	// The caller keeps its slice; a later change to it must not reach a login.
	cfg.PCRSelection = slices.Clone(cfg.PCRSelection)
	return &Authenticator{cfg: cfg, provider: provider}, nil
}

// Authenticate attempts to unseal data from the TPM using the provided password.
// It succeeds when the session unseals the object and closes without an error.
//
// Provider errors are returned unchanged. A provider reports ErrPCRMismatch if the
// current PCR values don't match the sealed policy and ErrInvalidPassword if the password
// is incorrect. A failed Close, or a failure to destroy the unsealed data, also fails the
// authentication. Several failures in one call are joined, so use errors.Is.
//
// A nil or destroyed password returns ErrEmptyPassword, even for an object that needs no
// password. A nil ctx counts as context.Background(). A ctx that is already done returns
// its error before a session is opened.
//
// The password is BORROWED and never destroyed here. The unsealed data is only
// the proof that unsealing succeeded; it is destroyed before Authenticate
// returns, on every path.
func (a *Authenticator) Authenticate(ctx context.Context, password enclave.ByteAccess) (err error) {
	if a == nil {
		return ErrNilAuthenticator
	}
	if err := credential.Require(password, ErrEmptyPassword); err != nil {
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
		if cerr := session.Close(ctx); cerr != nil {
			if err != nil {
				err = errors.Join(err, cerr)
			} else {
				err = cerr
			}
		}
	}()

	// Attempt to unseal the data. What the TPM verifies, the password, the PCR
	// values or both, depends on how the object was sealed.
	unsealed, err := session.Unseal(ctx, a.cfg.SealedHandle, password)
	// credential.DestroyAll skips a nil enclave (a method call on one would
	// panic), and runs on the error path too: a session that
	// returns material alongside an error must not leave it alive.
	return credential.DestroyAll(err, unsealed)
}
