package tpm2_test

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-auth/pkg/tpm2"
)

// TestSystemProviderUnavailableIsExported matches the error as a caller does,
// from outside the package.
func TestSystemProviderUnavailableIsExported(t *testing.T) {
	tpm2.SetSystemTPMProvider(nil)
	_, err := tpm2.NewAuthenticator(tpm2.Config{
		DevicePath:   "/dev/tpmrm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{7},
	}, nil)
	if !errors.Is(err, tpm2.ErrSystemProviderUnavailable) {
		t.Fatalf("err = %v, want ErrSystemProviderUnavailable", err)
	}
}
