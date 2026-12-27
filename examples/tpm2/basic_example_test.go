package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/tpm2"
)

func sealed(t *testing.T, s string) enclave.ByteAccess {
	t.Helper()
	e, err := enclave.NewMemory([]byte(s))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	t.Cleanup(func() {
		if err := e.Destroy(); err != nil {
			t.Errorf("Destroy: %v", err)
		}
	})
	return e
}

func TestLogin(t *testing.T) {
	// The provider's reference is a distinct enclave from the one passed to
	// login, as demoProvider requires.
	reference := sealed(t, "right")
	right, wrong := sealed(t, "right"), sealed(t, "wrong")

	if err := login(demoProvider{reference: reference}, right); err != nil {
		t.Errorf("right password: %v", err)
	}
	if err := login(demoProvider{reference: reference}, wrong); !errors.Is(err, tpm2.ErrInvalidPassword) {
		t.Errorf("wrong password: err = %v, want ErrInvalidPassword", err)
	}
	if err := login(demoProvider{reference: reference, platformChanged: true}, right); !errors.Is(err, tpm2.ErrPCRMismatch) {
		t.Errorf("changed platform: err = %v, want ErrPCRMismatch", err)
	}
	tpm2.SetSystemTPMProvider(nil)
	if err := login(nil, right); !errors.Is(err, tpm2.ErrSystemProviderUnavailable) {
		t.Errorf("no provider: err = %v, want ErrSystemProviderUnavailable", err)
	}
}

// TestDescribeMatchesWrappedErrors: a provider may wrap its errors, and
// Authenticate joins a close error to them.
func TestDescribeMatchesWrappedErrors(t *testing.T) {
	closeErr := errors.New("close failed")
	for want, err := range map[string]error{
		"wrong password":       errors.Join(tpm2.ErrInvalidPassword, closeErr),
		"platform changed":     fmt.Errorf("unseal: %w", tpm2.ErrPCRMismatch),
		"no permission":        fmt.Errorf("open: %w", tpm2.ErrTPMUnavailable),
		"no TPM provider":      tpm2.ErrSystemProviderUnavailable,
		"not decided: close f": closeErr,
	} {
		if got := describe(err); !strings.Contains(got, want) {
			t.Errorf("describe(%v) = %q, want it to contain %q", err, got, want)
		}
	}
}
