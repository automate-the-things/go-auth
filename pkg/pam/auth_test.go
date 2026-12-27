package pam

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
)

func TestNewAuthenticatorValidatesServiceName(t *testing.T) {
	_, err := NewAuthenticator("", nil)
	if err == nil {
		t.Fatalf("expected error for empty service name")
	}
}

func TestNewAuthenticatorUsesDefaultOpenerWhenNil(t *testing.T) {
	original := systemSessionOpener
	defer func() { systemSessionOpener = original }()

	fake := &fakeSessionOpener{}
	systemSessionOpener = fake

	auth, err := NewAuthenticator("testservice", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if auth.sessionOpener != fake {
		t.Fatalf("expected default session opener to be injected")
	}
}

type fakeSession struct {
	authenticateErr error
	closeErr        error
	authenticated   bool
	closed          bool
	borrowed        enclave.ByteAccess
}

func (f *fakeSession) Authenticate(_ context.Context, password enclave.ByteAccess) error {
	if !password.IsAlive() {
		return errors.New("password must not be empty")
	}
	f.borrowed = password
	if f.authenticateErr != nil {
		return f.authenticateErr
	}
	f.authenticated = true
	return nil
}

func (f *fakeSession) Close() error {
	f.closed = true
	return f.closeErr
}

type fakeSessionOpener struct {
	session       Session
	openErr       error
	lastService   string
	lastUsername  string
	openCallCount int
}

func (f *fakeSessionOpener) Open(_ context.Context, service, username string) (Session, error) {
	f.openCallCount++
	f.lastService = service
	f.lastUsername = username
	if f.openErr != nil {
		return nil, f.openErr
	}
	return f.session, nil
}

func TestAuthenticateSuccess(t *testing.T) {
	fakeSess := &fakeSession{}
	opener := &fakeSessionOpener{session: fakeSess}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	err = auth.Authenticate(context.Background(), "jane", sealed(t, "s3cret"))
	if err != nil {
		t.Fatalf("unexpected authentication error: %v", err)
	}

	if !fakeSess.authenticated {
		t.Fatalf("expected session to authenticate")
	}
	if !fakeSess.closed {
		t.Fatalf("expected session to close")
	}
	if opener.lastService != "login" || opener.lastUsername != "jane" {
		t.Fatalf("unexpected session open parameters: got service=%q username=%q", opener.lastService, opener.lastUsername)
	}
}

func TestAuthenticateValidatesInputs(t *testing.T) {
	opener := &fakeSessionOpener{}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	cases := []struct {
		name     string
		username string
		password string
	}{
		{name: "empty username", password: "secret"},
		{name: "empty password", username: "jane"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.Authenticate(context.Background(), tc.username, sealed(t, tc.password))
			if err == nil {
				t.Fatalf("expected error for invalid input")
			}
			if opener.openCallCount != 0 {
				t.Fatalf("expected session opener to not be called on invalid input")
			}
		})
	}
}

func TestAuthenticatePropagatesSessionOpenError(t *testing.T) {
	opener := &fakeSessionOpener{openErr: errors.New("boom")}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	err = auth.Authenticate(context.Background(), "jane", sealed(t, "pw"))
	if !errors.Is(err, opener.openErr) {
		t.Fatalf("expected open error, got %v", err)
	}
}

func TestAuthenticatePropagatesSessionAuthenticateError(t *testing.T) {
	fakeSess := &fakeSession{authenticateErr: errors.New("denied")}
	opener := &fakeSessionOpener{session: fakeSess}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	err = auth.Authenticate(context.Background(), "jane", sealed(t, "pw"))
	if !errors.Is(err, fakeSess.authenticateErr) {
		t.Fatalf("expected authenticate error, got %v", err)
	}
	if !fakeSess.closed {
		t.Fatalf("expected session to close even on failure")
	}
}

func TestAuthenticateJoinsErrorsWhenCloseFailsAfterAuthError(t *testing.T) {
	authErr := errors.New("denied")
	closeErr := errors.New("close failure")
	fakeSess := &fakeSession{authenticateErr: authErr, closeErr: closeErr}
	opener := &fakeSessionOpener{session: fakeSess}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	err = auth.Authenticate(context.Background(), "jane", sealed(t, "pw"))
	if !errors.Is(err, authErr) {
		t.Fatalf("expected authenticate error to be present, got %v", err)
	}
	if !errors.Is(err, closeErr) {
		t.Fatalf("expected close error to be present, got %v", err)
	}
	if !fakeSess.closed {
		t.Fatalf("expected session to close when errors occur")
	}
}

// TestAuthenticate_PassesErrRejectedThrough: a Session reports a refusal with
// ErrRejected, and the caller can match it, also when closing the session fails.
// A close error alone is not a refusal.
func TestAuthenticate_PassesErrRejectedThrough(t *testing.T) {
	closeErr := errors.New("close failure")
	refused := fmt.Errorf("%w: wrong password", ErrRejected)

	for _, tc := range []struct {
		name              string
		authErr, closeErr error
		rejected          bool
	}{
		{name: "bare", authErr: ErrRejected, rejected: true},
		{name: "wrapped", authErr: refused, rejected: true},
		{name: "joined with a close error", authErr: refused, closeErr: closeErr, rejected: true},
		{name: "other error", authErr: errors.New("directory down")},
		{name: "close error alone", closeErr: closeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &fakeSession{authenticateErr: tc.authErr, closeErr: tc.closeErr}
			auth, err := NewAuthenticator("login", &fakeSessionOpener{session: sess})
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			err = auth.Authenticate(context.Background(), "jane", sealed(t, "s3cret"))
			if got := errors.Is(err, ErrRejected); got != tc.rejected {
				t.Errorf("errors.Is(%v, ErrRejected) = %v, want %v", err, got, tc.rejected)
			}
			for _, want := range []error{tc.authErr, tc.closeErr} {
				if want != nil && !errors.Is(err, want) {
					t.Errorf("err = %v, want it to match %v", err, want)
				}
			}
		})
	}
}

func TestAuthenticateClosesSessionOnCloseFailure(t *testing.T) {
	fakeSess := &fakeSession{closeErr: errors.New("close failure")}
	opener := &fakeSessionOpener{session: fakeSess}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	err = auth.Authenticate(context.Background(), "jane", sealed(t, "pw"))
	if err == nil {
		t.Fatalf("expected error when close fails")
	}
	if !errors.Is(err, fakeSess.closeErr) {
		t.Fatalf("expected close error, got %v", err)
	}
}

func TestAuthenticateHonorsCanceledContext(t *testing.T) {
	opener := &fakeSessionOpener{}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = auth.Authenticate(ctx, "jane", sealed(t, "pw"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled error, got %v", err)
	}
	if opener.openCallCount != 0 {
		t.Fatalf("expected session open not to run when context canceled")
	}
}

func TestAuthenticateHonorsContextCanceledAfterOpen(t *testing.T) {
	sess := &idleSession{}
	ctx, cancel := context.WithCancel(context.Background())
	opener := &cancelingSessionOpener{session: sess, cancel: cancel}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	err = auth.Authenticate(ctx, "jane", sealed(t, "pw"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled error, got %v", err)
	}
	if sess.authenticateCalled {
		t.Fatalf("expected session authenticate not to be called when context canceled")
	}
	if !sess.closed {
		t.Fatalf("expected session to close when context canceled")
	}
}

func TestAuthenticateAllowsNilContext(t *testing.T) {
	fakeSess := &fakeSession{}
	opener := &fakeSessionOpener{session: fakeSess}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}

	if err := auth.Authenticate(nil, "jane", sealed(t, "pw")); err != nil {
		t.Fatalf("unexpected authentication error: %v", err)
	}
	if !fakeSess.authenticated {
		t.Fatalf("expected session to authenticate with nil context")
	}
	if !fakeSess.closed {
		t.Fatalf("expected session to close with nil context")
	}
}

type idleSession struct {
	authenticateCalled bool
	closed             bool
}

func (s *idleSession) Authenticate(_ context.Context, _ enclave.ByteAccess) error {
	s.authenticateCalled = true
	return nil
}

func (s *idleSession) Close() error {
	s.closed = true
	return nil
}

type cancelingSessionOpener struct {
	session Session
	cancel  context.CancelFunc
}

func (o *cancelingSessionOpener) Open(ctx context.Context, service, username string) (Session, error) {
	_ = service
	_ = username
	if o.cancel != nil {
		o.cancel()
	}
	return o.session, nil
}

// TestAuthenticateLendsAndKeepsThePassword: the session is handed the caller's
// enclave itself, not a copy, and it is still alive afterwards — Authenticate
// borrows it.
func TestAuthenticateLendsAndKeepsThePassword(t *testing.T) {
	fakeSess := &fakeSession{}
	auth, err := NewAuthenticator("login", &fakeSessionOpener{session: fakeSess})
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}
	password := sealed(t, "s3cret")
	if err := auth.Authenticate(context.Background(), "jane", password); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if fakeSess.borrowed != password {
		t.Fatal("the session was not lent the caller's enclave")
	}
	if !password.IsAlive() {
		t.Fatal("Authenticate destroyed a borrowed password")
	}
}

func TestAuthenticateRejectsDestroyedPassword(t *testing.T) {
	opener := &fakeSessionOpener{session: &fakeSession{}}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("unexpected error creating authenticator: %v", err)
	}
	password := sealed(t, "s3cret")
	password.Destroy()
	err = auth.Authenticate(context.Background(), "jane", password)
	if !errors.Is(err, ErrMissingPassword) || !errors.Is(err, enclave.ErrEnclaveDestroyed) {
		t.Fatalf("err = %v, want ErrMissingPassword joined with ErrEnclaveDestroyed", err)
	}
	if opener.openCallCount != 0 {
		t.Fatal("a PAM transaction was started for a destroyed password")
	}
}

// TestNewAuthenticatorReportsMissingSystemOpener covers the unavailable error
// in every build; pam_default_nocgo_test.go checks that a build without cgo is
// one that reports it.
func TestNewAuthenticatorReportsMissingSystemOpener(t *testing.T) {
	original := systemSessionOpener
	defer func() { systemSessionOpener = original }()
	systemSessionOpener = nil

	auth, err := NewAuthenticator("login", nil)
	if !errors.Is(err, errSystemOpenerUnavailable) || auth != nil {
		t.Fatalf("NewAuthenticator = %v, %v; want nil and errSystemOpenerUnavailable", auth, err)
	}
	if _, err := NewAuthenticator("", nil); !errors.Is(err, ErrEmptyServiceName) {
		t.Fatalf("empty service name = %v, want ErrEmptyServiceName", err)
	}
}

// account is one entry of accountOpener's directory.
type account struct {
	password string
	// state is what the account rules return once the password is right.
	state error
}

// accountOpener is a SessionOpener over a fixed set of accounts. Like PAM, it
// checks the password first and the account's state after it.
type accountOpener struct {
	accounts map[string]account
	open     atomic.Int64
}

var errWrongPassword = errors.New("wrong password")

func (o *accountOpener) Open(_ context.Context, _, username string) (Session, error) {
	o.open.Add(1)
	return &accountSession{opener: o, account: o.accounts[username]}, nil
}

type accountSession struct {
	opener  *accountOpener
	account account
}

func (s *accountSession) Authenticate(_ context.Context, password enclave.ByteAccess) error {
	return password.WithBytes(func(b []byte) error {
		if !bytes.Equal(b, []byte(s.account.password)) {
			return errWrongPassword
		}
		return s.account.state
	})
}

func (s *accountSession) Close() error {
	s.opener.open.Add(-1)
	return nil
}

// TestAuthenticateRefusesAccountState: the right password does not let in an
// account that is locked or whose password must be changed, and the caller sees
// which of the two it was.
func TestAuthenticateRefusesAccountState(t *testing.T) {
	errLocked := errors.New("account locked")
	errChange := errors.New("password must be changed")
	opener := &accountOpener{accounts: map[string]account{
		"active": {password: "s3cret"},
		"locked": {password: "s3cret", state: errLocked},
		"change": {password: "s3cret", state: errChange},
	}}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	for _, tc := range []struct {
		username, password string
		want               error
	}{
		{"active", "s3cret", nil},
		{"locked", "s3cret", errLocked},
		{"locked", "wrong", errWrongPassword},
		{"change", "s3cret", errChange},
		{"change", "wrong", errWrongPassword},
	} {
		t.Run(tc.username+"/"+tc.password, func(t *testing.T) {
			err := auth.Authenticate(context.Background(), tc.username, sealed(t, tc.password))
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if n := opener.open.Load(); n != 0 {
				t.Errorf("%d sessions left open", n)
			}
		})
	}
}

// TestAuthenticateConcurrentLogins runs many logins through one Authenticator:
// each gets the answer for its own user and password, and every session is
// closed.
func TestAuthenticateConcurrentLogins(t *testing.T) {
	const users = 16
	opener := &accountOpener{accounts: map[string]account{}}
	for i := range users {
		opener.accounts[fmt.Sprintf("user-%d", i)] = account{password: fmt.Sprintf("password-%d", i)}
	}
	auth, err := NewAuthenticator("login", opener)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range users {
		username := fmt.Sprintf("user-%d", i)
		right := sealed(t, fmt.Sprintf("password-%d", i))
		// Another user's password, so a mixed-up session shows as a success.
		wrong := sealed(t, fmt.Sprintf("password-%d", (i+1)%users))
		wg.Go(func() {
			<-start
			if err := auth.Authenticate(context.Background(), username, right); err != nil {
				t.Errorf("%s with the right password: %v", username, err)
			}
		})
		wg.Go(func() {
			<-start
			if err := auth.Authenticate(context.Background(), username, wrong); !errors.Is(err, errWrongPassword) {
				t.Errorf("%s with another user's password = %v, want errWrongPassword", username, err)
			}
		})
	}
	close(start)
	wg.Wait()

	if n := opener.open.Load(); n != 0 {
		t.Errorf("%d sessions left open", n)
	}
}
