package tpm2

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"
)

// mockTPMProvider implements TPMProvider for testing
type mockTPMProvider struct {
	openErr    error
	unsealErr  error
	unsealData []byte
	closeErr   error
	openCalled atomic.Bool

	mu       sync.Mutex
	sessions []*mockTPMSession
}

func (m *mockTPMProvider) Open(ctx context.Context, cfg Config) (TPMSession, error) {
	m.openCalled.Store(true)
	if m.openErr != nil {
		return nil, m.openErr
	}
	session := &mockTPMSession{
		cfg:        cfg,
		unsealErr:  m.unsealErr,
		unsealData: m.unsealData,
		closeErr:   m.closeErr,
	}
	m.mu.Lock()
	m.sessions = append(m.sessions, session)
	m.mu.Unlock()
	return session, nil
}

// unsealed returns every enclave the provider's sessions handed back.
func (m *mockTPMProvider) unsealed() []enclave.ByteAccess {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []enclave.ByteAccess
	for _, s := range m.sessions {
		out = append(out, s.returned...)
	}
	return out
}

type mockTPMSession struct {
	cfg         Config
	unsealErr   error
	unsealData  []byte
	closeErr    error
	closeCount  atomic.Int32
	unsealCount atomic.Int32
	// lastPassword is a copy of the authorization value, taken during the
	// call: the enclave itself is only borrowed.
	lastPassword string
	// returned holds every enclave Unseal handed to the authenticator, so a
	// test can prove the authenticator destroyed them.
	returned []enclave.ByteAccess
}

func (m *mockTPMSession) Unseal(ctx context.Context, handle Handle, password enclave.ByteAccess) (enclave.ByteAccess, error) {
	m.unsealCount.Add(1)
	var value string
	err := password.WithBytes(func(b []byte) error {
		value = string(b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.lastPassword = value
	if m.unsealErr != nil {
		return nil, m.unsealErr
	}
	data := m.unsealData
	if len(data) == 0 {
		data = []byte("unsealed-secret")
	}
	out, err := enclave.NewMemoryCopy(data)
	if err != nil {
		return nil, err
	}
	m.returned = append(m.returned, out)
	return out, nil
}

func (m *mockTPMSession) Close(ctx context.Context) error {
	m.closeCount.Add(1)
	return m.closeErr
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name        string
		cfg         Config
		wantErr     bool
		errContains string
	}{
		{
			name: "valid config with device path and handle",
			cfg: Config{
				DevicePath:    "/dev/tpm0",
				SealedHandle:  0x81000000,
				PCRSelection:  []int{0, 1, 7},
				HashAlgorithm: "SHA256",
			},
			wantErr: false,
		},
		{
			name: "valid config with default hash algorithm",
			cfg: Config{
				DevicePath:   "/dev/tpmrm0",
				SealedHandle: 0x81000001,
				PCRSelection: []int{0},
			},
			wantErr: false,
		},
		{
			name: "empty device path",
			cfg: Config{
				SealedHandle: 0x81000000,
				PCRSelection: []int{0},
			},
			wantErr:     true,
			errContains: "device path must not be empty",
		},
		{
			name: "invalid sealed handle",
			cfg: Config{
				DevicePath:   "/dev/tpm0",
				SealedHandle: 0,
				PCRSelection: []int{0},
			},
			wantErr:     true,
			errContains: "sealed handle must be specified",
		},
		{
			name: "empty PCR selection",
			cfg: Config{
				DevicePath:   "/dev/tpm0",
				SealedHandle: 0x81000000,
				PCRSelection: []int{},
			},
			wantErr:     true,
			errContains: "at least one PCR must be selected",
		},
		{
			name: "invalid PCR number",
			cfg: Config{
				DevicePath:   "/dev/tpm0",
				SealedHandle: 0x81000000,
				PCRSelection: []int{0, 24},
			},
			wantErr:     true,
			errContains: "PCR 24 is invalid",
		},
		{
			name: "negative PCR number",
			cfg: Config{
				DevicePath:   "/dev/tpm0",
				SealedHandle: 0x81000000,
				PCRSelection: []int{-1},
			},
			wantErr:     true,
			errContains: "PCR -1 is invalid",
		},
		{
			name: "unsupported hash algorithm",
			cfg: Config{
				DevicePath:    "/dev/tpm0",
				SealedHandle:  0x81000000,
				PCRSelection:  []int{0},
				HashAlgorithm: "MD5",
			},
			wantErr:     true,
			errContains: "unsupported hash algorithm",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Config.validate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && err != nil && tt.errContains != "" {
				if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("Config.validate() error = %q, want to contain %q", err.Error(), tt.errContains)
				}
			}
		})
	}
}

func TestNewAuthenticator(t *testing.T) {
	tests := []struct {
		name        string
		cfg         Config
		provider    TPMProvider
		wantErr     bool
		errContains string
	}{
		{
			name: "valid authenticator with provider",
			cfg: Config{
				DevicePath:   "/dev/tpm0",
				SealedHandle: 0x81000000,
				PCRSelection: []int{0, 1, 7},
			},
			provider: &mockTPMProvider{},
			wantErr:  false,
		},
		{
			name: "invalid config",
			cfg: Config{
				DevicePath: "",
			},
			provider:    &mockTPMProvider{},
			wantErr:     true,
			errContains: "device path must not be empty",
		},
		{
			name: "nil provider without system provider",
			cfg: Config{
				DevicePath:   "/dev/tpm0",
				SealedHandle: 0x81000000,
				PCRSelection: []int{0},
			},
			provider:    nil,
			wantErr:     true,
			errContains: "system provider unavailable",
		},
	}

	// Save and restore system provider
	oldProvider := systemTPMProvider
	defer func() { systemTPMProvider = oldProvider }()
	systemTPMProvider = nil

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := NewAuthenticator(tt.cfg, tt.provider)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewAuthenticator() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && err != nil && tt.errContains != "" {
				if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("NewAuthenticator() error = %q, want to contain %q", err.Error(), tt.errContains)
				}
			}
			if !tt.wantErr && auth == nil {
				t.Error("NewAuthenticator() returned nil authenticator without error")
			}
			if !tt.wantErr && auth != nil {
				if auth.cfg.DevicePath != tt.cfg.DevicePath {
					t.Errorf("NewAuthenticator() cfg.DevicePath = %v, want %v", auth.cfg.DevicePath, tt.cfg.DevicePath)
				}
			}
		})
	}
}

func TestNewAuthenticatorWithSystemProvider(t *testing.T) {
	cfg := Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{0},
	}

	// Set system provider
	oldProvider := systemTPMProvider
	defer func() { systemTPMProvider = oldProvider }()

	mock := &mockTPMProvider{}
	SetSystemTPMProvider(mock)

	auth, err := NewAuthenticator(cfg, nil)
	if err != nil {
		t.Fatalf("NewAuthenticator() with system provider failed: %v", err)
	}
	if auth == nil {
		t.Fatal("NewAuthenticator() returned nil authenticator")
	}
}

// TestNewAuthenticatorCopiesPCRSelection: the caller's slice is not shared, so
// changing it later cannot change which PCRs a login checks.
func TestNewAuthenticatorCopiesPCRSelection(t *testing.T) {
	selection := []int{0, 7}
	provider := &mockTPMProvider{}
	auth, err := NewAuthenticator(Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: selection,
	}, provider)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	selection[0], selection[1] = 16, 23

	if err := auth.Authenticate(context.Background(), sealed(t, "password")); err != nil {
		t.Fatalf("Authenticate() failed: %v", err)
	}
	if got := provider.sessions[0].cfg.PCRSelection; !slices.Equal(got, []int{0, 7}) {
		t.Fatalf("the provider got PCRs %v, want [0 7]", got)
	}
}

func TestAuthenticateSuccess(t *testing.T) {
	cfg := Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{0, 1, 7},
	}

	provider := &mockTPMProvider{
		unsealData: []byte("secret-data"),
	}

	auth, err := NewAuthenticator(cfg, provider)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	ctx := context.Background()
	err = auth.Authenticate(ctx, sealed(t, "password123"))
	if err != nil {
		t.Errorf("Authenticate() failed: %v", err)
	}

	if !provider.openCalled.Load() {
		t.Error("Authenticate() did not call provider.Open()")
	}
}

func TestAuthenticateErrors(t *testing.T) {
	tests := []struct {
		name     string
		auth     *Authenticator
		ctx      context.Context
		password string
		provider *mockTPMProvider
		wantErr  error
	}{
		{
			name:     "nil authenticator",
			auth:     nil,
			ctx:      context.Background(),
			password: "password",
			wantErr:  ErrNilAuthenticator,
		},
		{
			name: "empty password",
			auth: &Authenticator{
				cfg: Config{
					DevicePath:   "/dev/tpm0",
					SealedHandle: 0x81000000,
					PCRSelection: []int{0},
				},
				provider: &mockTPMProvider{},
			},
			ctx:      context.Background(),
			password: "",
			wantErr:  ErrEmptyPassword,
		},
		{
			name: "context canceled",
			auth: &Authenticator{
				cfg: Config{
					DevicePath:   "/dev/tpm0",
					SealedHandle: 0x81000000,
					PCRSelection: []int{0},
				},
				provider: &mockTPMProvider{},
			},
			ctx: func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			}(),
			password: "password",
			wantErr:  context.Canceled,
		},
		{
			name: "TPM unavailable",
			auth: &Authenticator{
				cfg: Config{
					DevicePath:   "/dev/tpm0",
					SealedHandle: 0x81000000,
					PCRSelection: []int{0},
				},
				provider: &mockTPMProvider{
					openErr: ErrTPMUnavailable,
				},
			},
			ctx:      context.Background(),
			password: "password",
			wantErr:  ErrTPMUnavailable,
		},
		{
			name: "invalid authorization",
			auth: &Authenticator{
				cfg: Config{
					DevicePath:   "/dev/tpm0",
					SealedHandle: 0x81000000,
					PCRSelection: []int{0},
				},
				provider: &mockTPMProvider{
					unsealErr: ErrInvalidPassword,
				},
			},
			ctx:      context.Background(),
			password: "wrong-password",
			wantErr:  ErrInvalidPassword,
		},
		{
			name: "PCR mismatch",
			auth: &Authenticator{
				cfg: Config{
					DevicePath:   "/dev/tpm0",
					SealedHandle: 0x81000000,
					PCRSelection: []int{0, 1, 7},
				},
				provider: &mockTPMProvider{
					unsealErr: ErrPCRMismatch,
				},
			},
			ctx:      context.Background(),
			password: "password",
			wantErr:  ErrPCRMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			if tt.auth == nil {
				err = (*Authenticator)(nil).Authenticate(tt.ctx, sealed(t, tt.password))
			} else {
				err = tt.auth.Authenticate(tt.ctx, sealed(t, tt.password))
			}

			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Authenticate() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestAuthenticateContextHandling(t *testing.T) {
	cfg := Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{0},
	}

	t.Run("nil context defaults to background", func(t *testing.T) {
		provider := &mockTPMProvider{
			unsealData: []byte("secret"),
		}
		auth, err := NewAuthenticator(cfg, provider)
		if err != nil {
			t.Fatalf("NewAuthenticator() failed: %v", err)
		}

		err = auth.Authenticate(nil, sealed(t, "password"))
		if err != nil {
			t.Errorf("Authenticate() with nil context failed: %v", err)
		}
	})

	t.Run("context timeout during operation", func(t *testing.T) {
		provider := &mockTPMProvider{
			unsealData: []byte("secret"),
		}
		auth, err := NewAuthenticator(cfg, provider)
		if err != nil {
			t.Fatalf("NewAuthenticator() failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
		defer cancel()
		<-ctx.Done()

		err = auth.Authenticate(ctx, sealed(t, "password"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Authenticate() error = %v, want context.DeadlineExceeded", err)
		}
	})
}

// requireClosedOnce fails unless the provider opened one session and that
// session was closed exactly once.
func requireClosedOnce(t *testing.T, provider *mockTPMProvider) {
	t.Helper()
	if len(provider.sessions) != 1 {
		t.Fatalf("%d sessions were opened, want 1", len(provider.sessions))
	}
	if got := provider.sessions[0].closeCount.Load(); got != 1 {
		t.Fatalf("Close was called %d times, want 1", got)
	}
}

func TestAuthenticateSessionCleanup(t *testing.T) {
	closeErr := errors.New("close failed")
	tests := []struct {
		name     string
		provider *mockTPMProvider
		want     []error
	}{
		{"session closed on success", &mockTPMProvider{}, nil},
		{"session closed on error", &mockTPMProvider{unsealErr: ErrInvalidPassword}, []error{ErrInvalidPassword}},
		{"close error fails the login", &mockTPMProvider{closeErr: closeErr}, []error{closeErr}},
		{
			"close error joins the unseal error",
			&mockTPMProvider{unsealErr: ErrInvalidPassword, closeErr: closeErr},
			[]error{ErrInvalidPassword, closeErr},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := NewAuthenticator(Config{
				DevicePath:   "/dev/tpm0",
				SealedHandle: 0x81000000,
				PCRSelection: []int{0},
			}, tt.provider)
			if err != nil {
				t.Fatalf("NewAuthenticator() failed: %v", err)
			}

			err = auth.Authenticate(context.Background(), sealed(t, "password"))
			if len(tt.want) == 0 && err != nil {
				t.Errorf("Authenticate() failed: %v", err)
			}
			for _, want := range tt.want {
				if !errors.Is(err, want) {
					t.Errorf("Authenticate() error = %v, want it to match %v", err, want)
				}
			}
			requireClosedOnce(t, tt.provider)
		})
	}
}

func TestConcurrentAuthenticate(t *testing.T) {
	cfg := Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{0},
	}

	provider := &mockTPMProvider{
		unsealData: []byte("secret"),
	}

	auth, err := NewAuthenticator(cfg, provider)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	const numGoroutines = 10
	errChan := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			errChan <- auth.Authenticate(context.Background(), sealed(t, "password"))
		}()
	}

	for i := 0; i < numGoroutines; i++ {
		if err := <-errChan; err != nil {
			t.Errorf("Concurrent Authenticate() failed: %v", err)
		}
	}
}

func TestSetSystemTPMProvider(t *testing.T) {
	oldProvider := systemTPMProvider
	defer func() { systemTPMProvider = oldProvider }()

	mock := &mockTPMProvider{}
	SetSystemTPMProvider(mock)

	if systemTPMProvider != mock {
		t.Error("SetSystemTPMProvider() did not set the provider")
	}

	SetSystemTPMProvider(nil)
	if systemTPMProvider != nil {
		t.Error("SetSystemTPMProvider(nil) did not clear the provider")
	}
}

func TestHandleType(t *testing.T) {
	tests := []struct {
		name   string
		handle Handle
		want   uint32
	}{
		{"persistent handle", 0x81000000, 0x81000000},
		{"transient handle", 0x80000000, 0x80000000},
		{"zero handle", 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if uint32(tt.handle) != tt.want {
				t.Errorf("Handle value = %#x, want %#x", tt.handle, tt.want)
			}
		})
	}
}

func TestErrorTypes(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"ErrTPMUnavailable", ErrTPMUnavailable},
		{"ErrInvalidPassword", ErrInvalidPassword},
		{"ErrPCRMismatch", ErrPCRMismatch},
		{"ErrNilAuthenticator", ErrNilAuthenticator},
		{"ErrEmptyPassword", ErrEmptyPassword},
		{"ErrInvalidHandle", ErrInvalidHandle},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil {
				t.Errorf("%s is nil", tt.name)
			}
			if tt.err.Error() == "" {
				t.Errorf("%s has empty error message", tt.name)
			}
		})
	}
}

// TestAuthenticateDestroysUnsealedMaterial proves the unsealed plaintext never
// outlives Authenticate: the enclave the session returns is destroyed before
// Authenticate does, and the borrowed password is not.
func TestAuthenticateDestroysUnsealedMaterial(t *testing.T) {
	provider := &mockTPMProvider{unsealData: []byte("sealed-key-material")}
	auth, err := NewAuthenticator(Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{0},
	}, provider)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	password := sealed(t, "password")
	if err := auth.Authenticate(context.Background(), password); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	unsealed := provider.unsealed()
	if len(unsealed) != 1 {
		t.Fatalf("Unseal returned %d enclaves, want 1", len(unsealed))
	}
	if unsealed[0].IsAlive() {
		t.Fatal("the unsealed material is still alive after Authenticate")
	}
	if !password.IsAlive() {
		t.Fatal("Authenticate destroyed a borrowed password")
	}
	if got := provider.sessions[0].lastPassword; got != "password" {
		t.Fatalf("session saw password %q", got)
	}
}

func TestAuthenticateRejectsDestroyedPassword(t *testing.T) {
	provider := &mockTPMProvider{}
	auth, err := NewAuthenticator(Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{0},
	}, provider)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	password := sealed(t, "password")
	password.Destroy()

	err = auth.Authenticate(context.Background(), password)
	if !errors.Is(err, ErrEmptyPassword) || !errors.Is(err, enclave.ErrEnclaveDestroyed) {
		t.Fatalf("err = %v, want ErrEmptyPassword joined with ErrEnclaveDestroyed", err)
	}
	if provider.openCalled.Load() {
		t.Fatal("a TPM session was opened for a destroyed password")
	}
}

// leakySession returns unsealed material AND an error, which a careless
// implementation might do; the authenticator must still destroy it.
type leakySession struct{ returned enclave.ByteAccess }

func (l *leakySession) Unseal(context.Context, Handle, enclave.ByteAccess) (enclave.ByteAccess, error) {
	e, err := enclave.NewMemory([]byte("unsealed"))
	if err != nil {
		return nil, err
	}
	l.returned = e
	return e, ErrPCRMismatch
}
func (l *leakySession) Close(context.Context) error { return nil }

type leakyProvider struct{ session *leakySession }

func (p *leakyProvider) Open(context.Context, Config) (TPMSession, error) { return p.session, nil }

func TestAuthenticateDestroysUnsealedMaterialOnError(t *testing.T) {
	session := &leakySession{}
	auth, err := NewAuthenticator(Config{
		DevicePath:   "/dev/tpm0",
		SealedHandle: 0x81000000,
		PCRSelection: []int{0},
	}, &leakyProvider{session: session})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	if err := auth.Authenticate(context.Background(), sealed(t, "password")); !errors.Is(err, ErrPCRMismatch) {
		t.Fatalf("err = %v, want ErrPCRMismatch", err)
	}
	if session.returned.IsAlive() {
		t.Fatal("material returned alongside an error is still alive")
	}
}
