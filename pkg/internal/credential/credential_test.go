package credential

import (
	"errors"
	"strings"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
)

var errMissing = errors.New("test: credential required")

func TestRequire(t *testing.T) {
	live, err := enclave.NewMemory([]byte("pw"))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	defer live.Destroy()

	dead, err := enclave.NewMemory([]byte("pw"))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	dead.Destroy()

	if err := Require(live, errMissing); err != nil {
		t.Fatalf("Require(live) = %v, want nil", err)
	}
	if err := Require(nil, errMissing); !errors.Is(err, errMissing) || errors.Is(err, enclave.ErrEnclaveDestroyed) {
		t.Fatalf("Require(nil) = %v, want only the missing sentinel", err)
	}
	err = Require(dead, errMissing)
	if !errors.Is(err, errMissing) || !errors.Is(err, enclave.ErrEnclaveDestroyed) {
		t.Fatalf("Require(destroyed) = %v, want the missing sentinel joined with ErrEnclaveDestroyed", err)
	}
}

// TestDestroyAll proves the helper destroys every enclave, tolerates nil and
// already-destroyed ones, and hands the caller's error back unchanged when no
// Destroy fails, so == and errors.Is on a sentinel keep working.
func TestDestroyAll(t *testing.T) {
	first, err := enclave.NewMemory([]byte("pw"))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	second, err := enclave.NewMemory([]byte("pw"))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	if err := second.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	if got := DestroyAll(errMissing, first, nil, second); got != errMissing {
		t.Fatalf("DestroyAll(err) = %v, want err returned unchanged", got)
	}
	if first.IsAlive() {
		t.Fatal("DestroyAll left an enclave alive")
	}
	if got := DestroyAll(nil, first, second, nil); got != nil {
		t.Fatalf("DestroyAll(nil) = %v, want nil", got)
	}
	if got := DestroyAll(errMissing); got != errMissing {
		t.Fatalf("DestroyAll(err) with no enclaves = %v, want err", got)
	}
}

// TestWithTransientStringWipesTheCopy proves the one heap copy a string-only
// dependency forces is zeroed when the borrow ends: a reference retained past
// fn reads zeros, not the credential.
func TestWithTransientStringWipesTheCopy(t *testing.T) {
	e, err := enclave.NewMemory([]byte("hunter2"))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	defer e.Destroy()

	var retained string
	if err := WithTransientString(e, func(s string) error {
		if s != "hunter2" {
			t.Fatalf("fn saw %q, want the credential", s)
		}
		retained = s
		return nil
	}); err != nil {
		t.Fatalf("WithTransientString: %v", err)
	}

	if retained != strings.Repeat("\x00", len("hunter2")) {
		t.Fatalf("retained string = %q after the borrow, want zeros", retained)
	}
	if !e.IsAlive() {
		t.Fatal("WithTransientString destroyed a borrowed enclave")
	}
}

func TestWithTransientStringPropagatesErrors(t *testing.T) {
	e, err := enclave.NewMemory([]byte("pw"))
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	defer e.Destroy()

	sentinel := errors.New("fn failed")
	var retained string
	err = WithTransientString(e, func(s string) error {
		retained = s
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want fn's error", err)
	}
	if retained != "\x00\x00" {
		t.Fatalf("retained string = %q after a failed borrow, want zeros", retained)
	}

	e.Destroy()
	called := false
	err = WithTransientString(e, func(string) error { called = true; return nil })
	if !errors.Is(err, enclave.ErrEnclaveDestroyed) || called {
		t.Fatalf("destroyed enclave: err = %v, called = %v; want ErrEnclaveDestroyed and no call", err, called)
	}
}

// fakeBackend names the backend of an unfreezable handle.
type fakeBackend struct{}

func (fakeBackend) Name() string { return "fake" }

// unfreezable is a live ByteAccess that is not an enclave.Freezer, so Freeze
// must report a *CapabilityError for it instead of panicking.
type unfreezable struct{}

func (unfreezable) Size() int                             { return 0 }
func (unfreezable) IsAlive() bool                         { return true }
func (unfreezable) Destroy() error                        { return nil }
func (unfreezable) Backend() enclave.Backend              { return fakeBackend{} }
func (unfreezable) WithBytes(fn func([]byte) error) error { return fn(nil) }
func (unfreezable) EqualTo([]byte) (bool, error)          { return false, nil }

// TestNilAndLiveHelpers pins the helpers' contract for an absent credential:
// under go-enclave v0.12 a nil enclave.ByteAccess panics on any method call,
// so every helper must check for nil before it calls one.
func TestNilAndLiveHelpers(t *testing.T) {
	newLive := func(t *testing.T) enclave.ByteAccess {
		t.Helper()
		e, err := enclave.NewMemory([]byte("pw"))
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		t.Cleanup(func() { _ = e.Destroy() })
		return e
	}

	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{"Alive nil is false", func(t *testing.T) {
			if Alive(nil) {
				t.Fatal("Alive(nil) = true, want false")
			}
		}},
		{"Alive live is true", func(t *testing.T) {
			if !Alive(newLive(t)) {
				t.Fatal("Alive(live) = false, want true")
			}
		}},
		{"Destroy nil is a no-op", func(t *testing.T) {
			if err := Destroy(nil); err != nil {
				t.Fatalf("Destroy(nil) = %v, want nil", err)
			}
		}},
		{"Destroy live destroys", func(t *testing.T) {
			e := newLive(t)
			if err := Destroy(e); err != nil {
				t.Fatalf("Destroy(live) = %v, want nil", err)
			}
			if e.IsAlive() {
				t.Fatal("enclave alive after Destroy")
			}
		}},
		{"WithBytes nil never calls fn", func(t *testing.T) {
			called := false
			err := WithBytes(nil, func([]byte) error { called = true; return nil })
			if !errors.Is(err, enclave.ErrEnclaveDestroyed) {
				t.Fatalf("WithBytes(nil) = %v, want ErrEnclaveDestroyed", err)
			}
			if called {
				t.Fatal("WithBytes(nil) called fn")
			}
		}},
		{"WithBytes live lends the bytes", func(t *testing.T) {
			var got string
			err := WithBytes(newLive(t), func(b []byte) error { got = string(b); return nil })
			if err != nil || got != "pw" {
				t.Fatalf("WithBytes(live) = %q, %v; want \"pw\", nil", got, err)
			}
		}},
		{"Freeze nil is destroyed", func(t *testing.T) {
			if err := Freeze(nil); !errors.Is(err, enclave.ErrEnclaveDestroyed) {
				t.Fatalf("Freeze(nil) = %v, want ErrEnclaveDestroyed", err)
			}
		}},
		{"Freeze live memory succeeds", func(t *testing.T) {
			if err := Freeze(newLive(t)); err != nil {
				t.Fatalf("Freeze(live) = %v, want nil", err)
			}
		}},
		{"Freeze non-Freezer is a CapabilityError", func(t *testing.T) {
			err := Freeze(unfreezable{})
			var capErr *enclave.CapabilityError
			if !errors.As(err, &capErr) {
				t.Fatalf("Freeze(unfreezable) = %v, want *CapabilityError", err)
			}
			if capErr.Backend != "fake" || capErr.Capability != enclave.CapabilityFreeze {
				t.Fatalf("CapabilityError = %+v, want backend fake, capability freeze", capErr)
			}
			if !errors.Is(err, enclave.ErrCapabilityUnsupported) {
				t.Fatalf("Freeze(unfreezable) = %v, want ErrCapabilityUnsupported", err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, tc.run)
	}
}
