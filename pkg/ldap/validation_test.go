package ldapauth

import (
	"errors"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
)

func TestNewAuthenticatorChecksTheTemplate(t *testing.T) {
	for _, tc := range []struct {
		template string
		want     error
	}{
		{"uid=%s,dc=example,dc=com", nil},
		{"%s@example.com", nil},
		{"uid=%s,ou=100%%,dc=example", nil},
		{"uid=%%%s", nil},
		{"", ErrMissingTemplate},
		{"uid=alice,dc=example", ErrInvalidTemplate},
		{"uid=%s,ou=%s", ErrInvalidTemplate},
		{"uid=%%s,dc=example", ErrInvalidTemplate}, // the literal text %s
		{"uid=%s,ou=%d", ErrInvalidTemplate},
		{"uid=%v", ErrInvalidTemplate},
		{"uid=%s,ou=50%", ErrInvalidTemplate},
	} {
		t.Run(tc.template, func(t *testing.T) {
			service := pw(t, "service-password")
			auth, err := NewAuthenticator("ldap://example.com",
				WithUserDNTemplate(tc.template), WithServiceAccount("cn=admin", service))
			if !errors.Is(err, tc.want) {
				t.Fatalf("NewAuthenticator = %v, want %v", err, tc.want)
			}
			if (auth == nil) != (tc.want != nil) {
				t.Fatalf("authenticator = %v with error %v", auth, err)
			}
			if alive := service.IsAlive(); alive != (tc.want == nil) {
				t.Fatalf("service password alive = %v after error %v", alive, err)
			}
		})
	}
}

func TestNewAuthenticatorRequiresServiceDN(t *testing.T) {
	for name, tc := range map[string]struct {
		dn       string
		password enclave.ByteAccess
	}{
		"empty":              {"", pw(t, "service-password")},
		"blank":              {"  ", pw(t, "service-password")},
		"empty, no password": {"", nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewAuthenticator("ldap://example.com",
				WithUserDNTemplate("cn=%s"), WithServiceAccount(tc.dn, tc.password))
			if !errors.Is(err, ErrServiceDNRequired) {
				t.Fatalf("NewAuthenticator = %v, want ErrServiceDNRequired", err)
			}
			if tc.password != nil && tc.password.IsAlive() {
				t.Fatal("refused construction left the service password alive")
			}
		})
	}
}
