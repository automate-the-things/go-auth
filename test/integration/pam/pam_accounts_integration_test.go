//go:build integration && cgo

package pam_test

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"testing"

	pam "github.com/msteinert/pam/v2"
)

// addUser creates a local account for one test. The suite runs as root in its
// own container (pkg/pam/Dockerfile).
func addUser(t *testing.T, name, password string) {
	t.Helper()
	run(t, "", "useradd", "-M", "-s", "/usr/sbin/nologin", name)
	t.Cleanup(func() { run(t, "", "userdel", name) })
	run(t, name+":"+password+"\n", "chpasswd")
}

func run(t *testing.T, stdin, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", name, err, out)
	}
}

// TestAuthenticateRefusesAccountState drives pam_unix over an account that
// logs in, and then no longer does once the host locks it or requires a new
// password.
func TestAuthenticateRefusesAccountState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		user   string
		change []string
		want   pam.Error
	}{
		// pam_unix does not tell a locked password from a wrong one.
		{"locked", "lockeduser", []string{"usermod", "-L"}, pam.ErrAuth},
		{"password must be changed", "changeuser", []string{"chage", "-d", "0"}, pam.ErrNewAuthtokReqd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := newAuthenticator(t)
			addUser(t, tc.user, "secretpw")
			password := sealed(t, "secretpw")

			if err := auth.Authenticate(context.Background(), tc.user, password); err != nil {
				t.Fatalf("before the change: %v", err)
			}
			run(t, "", tc.change[0], append(tc.change[1:], tc.user)...)
			if err := auth.Authenticate(context.Background(), tc.user, password); !errors.Is(err, tc.want) {
				t.Fatalf("after the change: err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestAuthenticateConcurrentLogins runs right and wrong passwords through one
// Authenticator at the same time, against real libpam transactions.
func TestAuthenticateConcurrentLogins(t *testing.T) {
	auth := newAuthenticator(t)
	addUser(t, "otheruser", "otherpw")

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
