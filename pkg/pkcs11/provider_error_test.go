package pkcs11_test

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-auth/pkg/pkcs11"
)

// TestSystemProviderUnavailableIsExported matches the error as a caller does,
// from outside the package.
func TestSystemProviderUnavailableIsExported(t *testing.T) {
	pkcs11.SetSystemSessionProvider(nil)
	_, err := pkcs11.NewAuthenticator(pkcs11.Config{ModulePath: "mod.so", TokenLabel: "token"}, nil)
	if !errors.Is(err, pkcs11.ErrSystemProviderUnavailable) {
		t.Fatalf("err = %v, want ErrSystemProviderUnavailable", err)
	}
}
