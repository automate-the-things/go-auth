package api

import (
	"context"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
)

// destroyed returns an enclave that held s and is no longer alive.
func destroyed(t *testing.T, s string) enclave.ByteAccess {
	t.Helper()
	e := sealed(t, s)
	if err := e.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	return e
}

// requireForwards checks that the adapter passes the username and the password
// to its authenticator, and the OTP when there is no live password.
func requireForwards(t *testing.T, adapter func(passwordAuthenticator) Handler) {
	t.Helper()
	tests := []struct {
		name     string
		password enclave.ByteAccess
		otp      enclave.ByteAccess
		want     string
	}{
		{"password", sealed(t, "secret"), nil, "secret"},
		{"password before OTP", sealed(t, "secret"), sealed(t, "123456"), "secret"},
		{"OTP when the password is nil", nil, sealed(t, "123456"), "123456"},
		{"OTP when the password is destroyed", destroyed(t, "secret"), sealed(t, "123456"), "123456"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakePasswordAuthenticator{}
			if err := adapter(fake).Authenticate(context.Background(), "user", tt.password, tt.otp); err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			if fake.username != "user" {
				t.Errorf("forwarded username = %q, want %q", fake.username, "user")
			}
			if fake.password != tt.want {
				t.Errorf("forwarded credential = %q, want %q", fake.password, tt.want)
			}
		})
	}
}

func TestTACACSWrapper(t *testing.T) {
	requireForwards(t, TACACS)
}

func TestOAuthWrapper(t *testing.T) {
	requireForwards(t, OAuth)
}
