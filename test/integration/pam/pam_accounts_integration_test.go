//go:build integration && cgo

package pam_test

import (
	"context"
	"errors"
	"os"
	"os/user"
	"sync"
	"testing"

	pam "github.com/msteinert/pam/v2"
)

// requireFixture ends the test before any login when the PAM service or an
// account is missing. The tests change no account: pkg/pam/Dockerfile creates
// every one of them when the image is built.
func requireFixture(t *testing.T, users ...string) {
	t.Helper()
	if _, err := os.Stat("/etc/pam.d/go-auth-test"); err != nil {
		t.Fatalf("PAM service go-auth-test is missing (%v); run this suite in the image built from pkg/pam/Dockerfile", err)
	}
	for _, name := range users {
		if _, err := user.Lookup(name); err != nil {
			t.Fatalf("account %s is missing (%v); run this suite in the image built from pkg/pam/Dockerfile", name, err)
		}
	}
}

// TestAuthenticateRefusesAccountState drives pam_unix over accounts the image
// locked or marked as needing a new password.
func TestAuthenticateRefusesAccountState(t *testing.T) {
	for _, tc := range []struct {
		name string
		user string
		want pam.Error
	}{
		// pam_unix does not tell a locked password from a wrong one.
		{"locked", "lockeduser", pam.ErrAuth},
		{"password must be changed", "changeuser", pam.ErrNewAuthtokReqd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireFixture(t, tc.user)
			auth := newAuthenticator(t)
			if err := auth.Authenticate(context.Background(), tc.user, sealed(t, "secretpw")); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestAuthenticateConcurrentLogins runs right and wrong passwords through one
// Authenticator at the same time, against real libpam transactions.
func TestAuthenticateConcurrentLogins(t *testing.T) {
	requireFixture(t, "pamuser", "otheruser")
	auth := newAuthenticator(t)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		for _, tc := range []struct {
			user, password string
			want           error
		}{
			{"pamuser", "secretpw", nil},
			{"otheruser", "otherpw", nil},
			{"pamuser", "otherpw", pam.ErrAuth},
			{"otheruser", "secretpw", pam.ErrAuth},
		} {
			password := sealed(t, tc.password)
			wg.Go(func() {
				<-start
				if err := auth.Authenticate(context.Background(), tc.user, password); !errors.Is(err, tc.want) {
					t.Errorf("%s with %q: err = %v, want %v", tc.user, tc.password, err, tc.want)
				}
			})
		}
	}
	close(start)
	wg.Wait()
}
