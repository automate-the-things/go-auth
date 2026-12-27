package main

import (
	"context"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/tpm2"
)

// demoProvider stands in for a TPM so that the example runs anywhere. It
// protects nothing: a real provider talks to the device at cfg.DevicePath and
// lets the TPM check the password and the PCRs.
type demoProvider struct {
	// reference is the expected password, owned by the caller. It must not be
	// the enclave given to Authenticate: Unseal reads it inside that enclave's
	// WithBytes, and go-enclave forbids nesting calls on one enclave.
	reference       enclave.ByteAccess
	platformChanged bool
}

func (p demoProvider) Open(ctx context.Context, cfg tpm2.Config) (tpm2.TPMSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return demoSession{provider: p}, nil
}

type demoSession struct{ provider demoProvider }

func (s demoSession) Unseal(ctx context.Context, _ tpm2.Handle, password enclave.ByteAccess) (enclave.ByteAccess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.provider.platformChanged {
		return nil, tpm2.ErrPCRMismatch
	}
	var match bool
	err := password.WithBytes(func(b []byte) error {
		var err error
		match, err = s.provider.reference.EqualTo(b)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !match {
		return nil, tpm2.ErrInvalidPassword
	}
	// NewMemory wipes the slice it is given. The authenticator destroys the
	// enclave.
	return enclave.NewMemory([]byte("unsealed data"))
}

func (demoSession) Close(context.Context) error { return nil }
