//go:build !cgo

package pam

import (
	"errors"
	"testing"
)

// TestNoCgoBuildReportsPAMUnavailable: a build without cgo registers no system
// opener, so asking for it is an error at construction and never an
// authenticator that fails, or passes, later.
func TestNoCgoBuildReportsPAMUnavailable(t *testing.T) {
	auth, err := NewAuthenticator("login", nil)
	if !errors.Is(err, errSystemOpenerUnavailable) {
		t.Fatalf("err = %v, want errSystemOpenerUnavailable", err)
	}
	if auth != nil {
		t.Fatal("an authenticator was returned with the error")
	}

	if _, err := NewAuthenticator("login", &fakeSessionOpener{}); err != nil {
		t.Fatalf("an injected opener was refused: %v", err)
	}
}
