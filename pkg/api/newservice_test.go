package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"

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

// requireRefused registers bad after a usable backend and checks that
// NewService refuses it with ErrInvalidBackend, naming its index and reason.
func requireRefused(t *testing.T, bad Backend, reason string) {
	t.Helper()
	svc, err := NewService(Config{Backends: []Backend{
		{Name: "usable", Handler: &stubHandler{}},
		bad,
	}})
	if !errors.Is(err, ErrInvalidBackend) {
		t.Fatalf("NewService error = %v, want ErrInvalidBackend", err)
	}
	if svc != nil {
		t.Error("NewService returned a service with its error")
	}
	for _, want := range []string{"index 1", reason} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

// nilAdapters lists every adapter over an untyped nil and over a nil pointer
// to the authenticator it is made for.
func nilAdapters() []struct {
	name    string
	adapter string
	handler Handler
} {
	return []struct {
		name    string
		adapter string
		handler Handler
	}{
		{"PAM/untyped nil", "PAM", PAM(nil)},
		{"PAM/nil pointer", "PAM", PAM((*pam.Authenticator)(nil))},
		{"RADIUS/untyped nil", "RADIUS", RADIUS(nil)},
		{"RADIUS/nil pointer", "RADIUS", RADIUS((*radius.Authenticator)(nil))},
		{"TACACS/untyped nil", "TACACS", TACACS(nil)},
		{"TACACS/nil pointer", "TACACS", TACACS((*tacacs.Authenticator)(nil))},
		{"LDAP/untyped nil", "LDAP", LDAP(nil)},
		{"LDAP/nil pointer", "LDAP", LDAP((*ldapauth.Authenticator)(nil))},
		{"OAuth/untyped nil", "OAuth", OAuth(nil)},
		{"OAuth/nil pointer", "OAuth", OAuth((*oauth.Authenticator)(nil))},
		{"OTP/untyped nil", "OTP", OTP(nil)},
		{"OTP/nil pointer", "OTP", OTP((*otp.Authenticator)(nil))},
		{"PKCS11/untyped nil", "PKCS11", PKCS11(nil)},
		{"PKCS11/nil pointer", "PKCS11", PKCS11((*pkcs11.Authenticator)(nil))},
		{"YubiKey/untyped nil", "YubiKey", YubiKey(nil)},
		{"YubiKey/nil pointer", "YubiKey", YubiKey((*yubikey.Authenticator)(nil))},
		{"TPM2/untyped nil", "TPM2", TPM2(nil)},
		{"TPM2/nil pointer", "TPM2", TPM2((*tpm2.Authenticator)(nil))},
	}
}

func TestNewService_RefusesNilHandler(t *testing.T) {
	requireRefused(t, Backend{Name: BackendPAM}, "no handler")
}

func TestNewService_RefusesNilHandlerFunc(t *testing.T) {
	requireRefused(t, Backend{Name: BackendPAM, Handler: HandlerFunc(nil)}, "nil handler function")
}

func TestNewService_RefusesAdapterOverNilAuthenticator(t *testing.T) {
	for _, tc := range nilAdapters() {
		t.Run(tc.name, func(t *testing.T) {
			requireRefused(t, Backend{Name: "bad", Handler: tc.handler}, tc.adapter+" adapter over a nil authenticator")
		})
	}
}

func TestNewService_RefusesEmptyName(t *testing.T) {
	requireRefused(t, Backend{Handler: &stubHandler{}}, "empty name")
}

func TestNewService_RefusesDuplicateName(t *testing.T) {
	requireRefused(t, Backend{Name: "usable", Handler: &stubHandler{}}, `duplicate name "usable"`)
}

func TestAdapterOverNilAuthenticator_ReturnsError(t *testing.T) {
	// call turns a panic into a test failure, so one adapter does not hide the
	// others.
	call := func(t *testing.T, h Handler, password, code enclave.ByteAccess) error {
		t.Helper()
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("Authenticate panicked: %v", r)
			}
		}()
		return h.Authenticate(context.Background(), "user", password, code)
	}

	for _, tc := range nilAdapters() {
		t.Run(tc.name, func(t *testing.T) {
			err := call(t, tc.handler, sealed(t, "secret"), sealed(t, "123456"))
			if !errors.Is(err, ErrInvalidBackend) {
				t.Fatalf("Authenticate error = %v, want ErrInvalidBackend", err)
			}
			if want := tc.adapter + " adapter over a nil authenticator"; !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		})
	}
}
