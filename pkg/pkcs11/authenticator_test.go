package pkcs11

import (
	"context"
	"errors"
	"strings"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
)

type fakeSessionProvider struct {
	session Session
	err     error
	calls   int
}

func (f *fakeSessionProvider) Open(ctx context.Context, cfg Config) (Session, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.session, nil
}

type fakeSession struct {
	loginErr  error
	logoutErr error
	logins    int
	logouts   int
	lastPIN   string
}

func (f *fakeSession) Login(ctx context.Context, pin enclave.ByteAccess) error {
	f.logins++
	// A copy taken during the call: the PIN is only borrowed.
	var value string
	err := pin.WithBytes(func(b []byte) error {
		value = string(b)
		return nil
	})
	if err != nil {
		return err
	}
	f.lastPIN = value
	return f.loginErr
}

func (f *fakeSession) Logout(ctx context.Context) error {
	f.logouts++
	return f.logoutErr
}

func TestConfigValidate(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"missing module", Config{}, false},
		{"missing selectors", Config{ModulePath: "/usr/lib/libpkcs11.so"}, false},
		{"label provided", Config{ModulePath: "mod.so", TokenLabel: "MyToken"}, true},
		{"slot provided", Config{ModulePath: "mod.so", Slot: "0"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validate()
			if tc.want && err != nil {
				t.Fatalf("expected success, got %v", err)
			}
			if !tc.want && err == nil {
				t.Fatalf("expected error, got nil")
			}
		})
	}
}

func TestNewAuthenticatorRequiresProvider(t *testing.T) {
	cfg := Config{ModulePath: "mod.so", TokenLabel: "token"}
	old := systemSessionProvider
	t.Cleanup(func() { systemSessionProvider = old })
	systemSessionProvider = nil
	if _, err := NewAuthenticator(cfg, nil); !errors.Is(err, ErrSystemProviderUnavailable) {
		t.Fatalf("expected ErrSystemProviderUnavailable, got %v", err)
	}
}

// TestNewAuthenticatorRejectsMalformedSlot: a slot that can never name a token
// fails at construction, not at the first login.
func TestNewAuthenticatorRejectsMalformedSlot(t *testing.T) {
	for _, slot := range []string{"abc", "-1", "0x1", " 1", "1.5", "4294967296"} {
		auth, err := NewAuthenticator(Config{ModulePath: "mod.so", TokenLabel: "token", Slot: slot}, &fakeSessionProvider{})
		if !errors.Is(err, ErrInvalidSlot) || auth != nil {
			t.Errorf("Slot %q: authenticator = %v, err = %v, want ErrInvalidSlot", slot, auth, err)
		}
	}
	for _, slot := range []string{"0", "4294967295"} {
		if _, err := NewAuthenticator(Config{ModulePath: "mod.so", Slot: slot}, &fakeSessionProvider{}); err != nil {
			t.Errorf("Slot %q: %v", slot, err)
		}
	}
}

func TestNewAuthenticatorUsesProvidedProvider(t *testing.T) {
	cfg := Config{ModulePath: "mod.so", TokenLabel: "token"}
	fake := &fakeSessionProvider{}
	auth, err := NewAuthenticator(cfg, fake)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if auth == nil {
		t.Fatalf("expected authenticator instance")
	}
}

func TestAuthenticateSuccess(t *testing.T) {
	cfg := Config{ModulePath: "mod.so", TokenLabel: "token"}
	sess := &fakeSession{}
	provider := &fakeSessionProvider{session: sess}

	auth, err := NewAuthenticator(cfg, provider)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := auth.Authenticate(context.Background(), sealed(t, "1234")); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if provider.calls != 1 {
		t.Fatalf("expected provider open once, got %d", provider.calls)
	}
	if sess.logins != 1 || sess.logouts != 1 {
		t.Fatalf("expected one login/logout, got login=%d logout=%d", sess.logins, sess.logouts)
	}
	if sess.lastPIN != "1234" {
		t.Fatalf("unexpected pin passed to session: %s", sess.lastPIN)
	}
}

func TestAuthenticatePropagatesLoginError(t *testing.T) {
	cfg := Config{ModulePath: "mod.so", TokenLabel: "token"}
	want := errors.New("login failed")
	sess := &fakeSession{loginErr: want}
	provider := &fakeSessionProvider{session: sess}

	auth, err := NewAuthenticator(cfg, provider)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := auth.Authenticate(context.Background(), sealed(t, "1234")); !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
}

// TestAuthenticate_PassesErrInvalidPINThrough: a Session's ErrInvalidPIN reaches
// the caller with the module's code beside it, joined with a logout error or not.
func TestAuthenticate_PassesErrInvalidPINThrough(t *testing.T) {
	code := moduleCode(ckrPINIncorrect)
	logoutErr := errors.New("logout failed")
	for _, tt := range []struct {
		name      string
		loginErr  error
		logoutErr error
	}{
		{"bare", ErrInvalidPIN, nil},
		{"with the module's code", pinLoginError(ckrPINIncorrect, code), nil},
		{"with a logout error", pinLoginError(ckrPINIncorrect, code), logoutErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sess := &fakeSession{loginErr: tt.loginErr, logoutErr: tt.logoutErr}
			auth, err := NewAuthenticator(Config{ModulePath: "mod.so", TokenLabel: "token"}, &fakeSessionProvider{session: sess})
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			err = auth.Authenticate(context.Background(), sealed(t, "1234"))
			if !errors.Is(err, ErrInvalidPIN) {
				t.Errorf("errors.Is(%q, ErrInvalidPIN) = false, want true", err)
			}
			if tt.loginErr != ErrInvalidPIN && !errors.Is(err, code) {
				t.Errorf("errors.Is(%q, the module's code) = false, want true", err)
			}
			if tt.logoutErr != nil && !errors.Is(err, tt.logoutErr) {
				t.Errorf("errors.Is(%q, the logout error) = false, want true", err)
			}
			if strings.Contains(err.Error(), "1234") {
				t.Errorf("error text %q holds the PIN", err)
			}
		})
	}
}

func TestAuthenticateIncludesLogoutError(t *testing.T) {
	cfg := Config{ModulePath: "mod.so", TokenLabel: "token"}
	loginErr := errors.New("bad pin")
	logoutErr := errors.New("logout failed")
	sess := &fakeSession{loginErr: loginErr, logoutErr: logoutErr}
	provider := &fakeSessionProvider{session: sess}

	auth, err := NewAuthenticator(cfg, provider)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = auth.Authenticate(context.Background(), sealed(t, "1234"))
	if !errors.Is(err, loginErr) {
		t.Fatalf("expected login error, got %v", err)
	}
	if !errors.Is(err, logoutErr) {
		t.Fatalf("expected logout error to be joined, got %v", err)
	}
}

func TestAuthenticateRejectsEmptyPIN(t *testing.T) {
	cfg := Config{ModulePath: "mod.so", TokenLabel: "token"}
	provider := &fakeSessionProvider{session: &fakeSession{}}
	auth, err := NewAuthenticator(cfg, provider)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := auth.Authenticate(context.Background(), nil); err == nil {
		t.Fatalf("expected error for empty pin")
	}
}

func TestAuthenticateRespectsContextCancel(t *testing.T) {
	cfg := Config{ModulePath: "mod.so", TokenLabel: "token"}
	provider := &fakeSessionProvider{session: &fakeSession{}}
	auth, err := NewAuthenticator(cfg, provider)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := auth.Authenticate(ctx, sealed(t, "1234")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled, got %v", err)
	}
}

// TestAuthenticateBorrowsThePIN: the PIN stays the caller's, alive, whether
// the token accepts it or not.
func TestAuthenticateBorrowsThePIN(t *testing.T) {
	for _, loginErr := range []error{nil, errors.New("bad pin")} {
		provider := &fakeSessionProvider{session: &fakeSession{loginErr: loginErr}}
		auth, err := NewAuthenticator(Config{ModulePath: "mod.so", TokenLabel: "token"}, provider)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		pin := sealed(t, "1234")
		_ = auth.Authenticate(context.Background(), pin)
		if !pin.IsAlive() {
			t.Fatalf("loginErr=%v: Authenticate destroyed a borrowed PIN", loginErr)
		}
	}
}

func TestAuthenticateRejectsDestroyedPIN(t *testing.T) {
	provider := &fakeSessionProvider{session: &fakeSession{}}
	auth, err := NewAuthenticator(Config{ModulePath: "mod.so", TokenLabel: "token"}, provider)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	pin := sealed(t, "1234")
	pin.Destroy()
	err = auth.Authenticate(context.Background(), pin)
	if !errors.Is(err, ErrMissingPIN) || !errors.Is(err, enclave.ErrEnclaveDestroyed) {
		t.Fatalf("err = %v, want ErrMissingPIN joined with ErrEnclaveDestroyed", err)
	}
	if provider.calls != 0 {
		t.Fatalf("a session was opened %d times for a destroyed PIN", provider.calls)
	}
}

func TestAuthenticateNilAuthenticator(t *testing.T) {
	var auth *Authenticator
	if err := auth.Authenticate(context.Background(), sealed(t, "1234")); !errors.Is(err, ErrNilAuthenticator) {
		t.Fatalf("err = %v, want ErrNilAuthenticator", err)
	}
}
