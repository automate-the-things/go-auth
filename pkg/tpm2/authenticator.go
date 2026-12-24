package tpm2

import (
	"context"
	"errors"
	"fmt"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// Handle represents a TPM object handle for sealed data.
type Handle uint32

// TPMSession represents an active TPM connection capable of unsealing data.
type TPMSession interface {
	// Unseal attempts to unseal data from the TPM using the provided handle and password.
	// The TPM will automatically verify PCR policy during the unseal operation.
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
	//
	// A nil error counts as a successful unseal, even when the returned enclave
	// is nil; authentication then fails only if destroying the data or Close
	// fails. Return an error whenever the TPM did not unseal the data.
	Unseal(ctx context.Context, handle Handle, password enclave.ByteAccess) (enclave.ByteAccess, error)
	// Close terminates the TPM session.
	Close(ctx context.Context) error
}

// TPMProvider abstracts creation of TPM sessions from configuration.
type TPMProvider interface {
	// Open establishes a connection to the TPM device and returns a session.
	Open(ctx context.Context, cfg Config) (TPMSession, error)
}

// Sentinel errors. This package itself returns only ErrNilAuthenticator and
// ErrEmptyPassword. ErrTPMUnavailable, ErrInvalidPassword, ErrPCRMismatch and
// ErrInvalidHandle are for TPMProvider and TPMSession implementations to
// return; Authenticate passes them through.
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
	// errSystemProviderUnavailable indicates no system provider is configured.
	errSystemProviderUnavailable = errors.New("tpm2: system provider unavailable; configure a TPM provider")
)

// Config supplies the parameters required to locate and unseal data from a TPM 2.0 device.
type Config struct {
	// DevicePath is the path to the TPM device (e.g., "/dev/tpm0", "/dev/tpmrm0").
	DevicePath string
	// SealedHandle is the TPM handle containing the sealed data.
	// This is typically a persistent handle (0x81xxxxxx) or transient handle.
	SealedHandle Handle
	// PCRSelection specifies which PCR registers must match for unsealing.
	// PCR values 0-23 are typically available on TPM 2.0 devices.
	PCRSelection []int
	// HashAlgorithm names the hash algorithm of the PCR bank: "SHA1", "SHA256",
	// "SHA384" or "SHA512", in exactly that case. Any other non-empty value is
	// refused. An empty value is passed to the provider as an empty string; no
	// default is filled in, and the provider must read it as SHA-256.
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
		case "SHA1", "SHA256", "SHA384", "SHA512":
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
// implementations from hosting applications. It is not safe for concurrent use
// with NewAuthenticator; call it during program start. It does not affect
// existing authenticators.
func SetSystemTPMProvider(p TPMProvider) {
	systemTPMProvider = p
}

// Authenticator validates credentials by unsealing data from a TPM 2.0 device.
// The unsealing operation automatically validates PCR policy, providing
// hardware-based platform integrity verification.
type Authenticator struct {
	cfg      Config
	provider TPMProvider
}

// NewAuthenticator constructs a TPM 2.0 authenticator using the supplied configuration.
// If provider is nil, the package-level system provider is used.
//
// The provider, not this package, applies PCRSelection and reports a PCR
// mismatch. An invalid configuration, or a nil provider with none installed,
// returns an error with no sentinel.
func NewAuthenticator(cfg Config, provider TPMProvider) (*Authenticator, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if provider == nil {
		if systemTPMProvider == nil {
			return nil, errSystemProviderUnavailable
		}
		provider = systemTPMProvider
	}
	return &Authenticator{cfg: cfg, provider: provider}, nil
}

// Authenticate attempts to unseal data from the TPM using the provided password.
// The TPM automatically validates PCR policy during unsealing, providing hardware-based
// verification that the platform is in a trusted state.
//
// Errors from the provider and session are returned unchanged, or joined with
// an error from destroying the data or from Close. ErrPCRMismatch and ErrInvalidPassword appear only if the
// implementation returns them.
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

	// Attempt to unseal the data. The TPM will automatically verify:
	// 1. The password/authorization value is correct
	// 2. The PCR values match the sealed policy
	unsealed, err := session.Unseal(ctx, a.cfg.SealedHandle, password)
	// credential.DestroyAll skips a nil enclave (a method call on one would
	// panic), and runs on the error path too: a session that
	// returns material alongside an error must not leave it alive.
	return credential.DestroyAll(err, unsealed)
}
