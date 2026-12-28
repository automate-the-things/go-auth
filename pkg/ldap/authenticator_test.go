package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

type fakeConn struct {
	binds    []bindCall
	startTLS bool
	startErr error
	bindErrs []error
}

type bindCall struct {
	dn, password string
}

func (f *fakeConn) Bind(username, password string) error {
	// The password is lent through a buffer that is wiped when Bind returns,
	// so the fake keeps its own copy for the assertions.
	f.binds = append(f.binds, bindCall{username, strings.Clone(password)})
	if len(f.bindErrs) == 0 {
		return nil
	}
	err := f.bindErrs[0]
	f.bindErrs = f.bindErrs[1:]
	return err
}

func (f *fakeConn) StartTLS(_ *tls.Config) error {
	f.startTLS = true
	return f.startErr
}

func (f *fakeConn) Close() error { return nil }

func TestAuthenticateSuccess(t *testing.T) {
	conn := &fakeConn{}
	auth, err := NewAuthenticator("ldap://example.com:389", WithUserDNTemplate("cn=%s,dc=example,dc=com"), WithDialContext(func(ctx context.Context) (ldapConn, error) {
		return conn, nil
	}))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	if err := auth.Authenticate(context.Background(), "alice", pw(t, "password")); err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if len(conn.binds) != 1 {
		t.Fatalf("expected single bind, got %d", len(conn.binds))
	}
	if conn.binds[0].dn != "cn=alice,dc=example,dc=com" {
		t.Fatalf("unexpected bind DN %s", conn.binds[0].dn)
	}
	if conn.binds[0].password != "password" {
		t.Fatalf("unexpected bind password %s", conn.binds[0].password)
	}
}

func TestAuthenticateWithServiceAccount(t *testing.T) {
	conn := &fakeConn{}
	auth, err := NewAuthenticator("ldap://example.com:389",
		WithUserDNTemplate("uid=%s,ou=people,dc=example,dc=com"),
		WithServiceAccount("cn=admin,dc=example,dc=com", pw(t, "secret")),
		WithDialContext(func(ctx context.Context) (ldapConn, error) { return conn, nil }))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	if err := auth.Authenticate(context.Background(), "bob", pw(t, "pass")); err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if len(conn.binds) != 2 {
		t.Fatalf("expected two binds, got %d", len(conn.binds))
	}
	if conn.binds[0].dn != "cn=admin,dc=example,dc=com" {
		t.Fatalf("service bind mismatch: %v", conn.binds[0])
	}
	if conn.binds[1].dn != "uid=bob,ou=people,dc=example,dc=com" {
		t.Fatalf("user bind mismatch: %v", conn.binds[1])
	}
}

func TestAuthenticateStartTLS(t *testing.T) {
	conn := &fakeConn{}
	auth, err := NewAuthenticator("ldap://example.com:389",
		WithUserDNTemplate("cn=%s,dc=example,dc=com"),
		WithStartTLS(),
		WithDialContext(func(ctx context.Context) (ldapConn, error) { return conn, nil }))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	if err := auth.Authenticate(context.Background(), "alice", pw(t, "pass")); err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if !conn.startTLS {
		t.Fatalf("expected StartTLS to be invoked")
	}
}

func TestDialError(t *testing.T) {
	auth, err := NewAuthenticator("ldap://example.com:389", WithUserDNTemplate("cn=%s,dc=example,dc=com"),
		WithDialContext(func(ctx context.Context) (ldapConn, error) { return nil, errors.New("dial failed") }))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	err = auth.Authenticate(context.Background(), "user", pw(t, "pass"))
	if err == nil || !strings.Contains(err.Error(), "dial failed") {
		t.Fatalf("expected dial failed, got %v", err)
	}
}

func TestBindError(t *testing.T) {
	conn := &fakeConn{bindErrs: []error{errors.New("bad creds")}}
	auth, err := NewAuthenticator("ldap://example.com:389", WithUserDNTemplate("cn=%s,dc=example,dc=com"), WithDialContext(func(ctx context.Context) (ldapConn, error) { return conn, nil }))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	err = auth.Authenticate(context.Background(), "user", pw(t, "pass"))
	if err == nil || !strings.Contains(err.Error(), "user bind failed") {
		t.Fatalf("expected user bind failure, got %v", err)
	}
}

// resultErr is the error go-ldap returns when the directory answers an
// operation with the given result code.
func resultErr(code uint16) error {
	return ldap.NewError(code, errors.New("directory diagnostic"))
}

// authenticateOver runs one login over conn, or over a dial that fails with
// dialErr when that is set.
func authenticateOver(t *testing.T, conn *fakeConn, dialErr error, opts ...Option) error {
	t.Helper()
	opts = append([]Option{
		WithUserDNTemplate("cn=%s,dc=example,dc=com"),
		WithDialContext(func(context.Context) (ldapConn, error) {
			if dialErr != nil {
				return nil, dialErr
			}
			return conn, nil
		}),
	}, opts...)
	auth, err := NewAuthenticator("ldap://example.com:389", opts...)
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })
	return auth.Authenticate(context.Background(), "alice", pw(t, "pass"))
}

func TestAuthenticate_UserBindInvalidCredentials(t *testing.T) {
	refused := resultErr(ldap.LDAPResultInvalidCredentials)
	tests := []struct {
		name     string
		bindErrs []error
		opts     []Option
	}{
		{name: "user bind only", bindErrs: []error{refused}},
		{
			name:     "after a service bind",
			bindErrs: []error{nil, refused},
			opts:     []Option{WithServiceAccount("cn=admin,dc=example,dc=com", pw(t, "secret"))},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := authenticateOver(t, &fakeConn{bindErrs: tt.bindErrs}, nil, tt.opts...)
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("error = %v, want a match for ErrInvalidCredentials", err)
			}
			if !errors.Is(err, refused) || !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				t.Fatalf("error = %v, want it to wrap the go-ldap error", err)
			}
			if !strings.HasPrefix(err.Error(), "ldap: user bind failed: ") {
				t.Fatalf("error text = %q, want the user bind prefix", err)
			}
		})
	}
}

func TestAuthenticate_ServiceBindInvalidCredentialsIsNotARefusal(t *testing.T) {
	refused := resultErr(ldap.LDAPResultInvalidCredentials)
	conn := &fakeConn{bindErrs: []error{refused}}
	err := authenticateOver(t, conn, nil,
		WithServiceAccount("cn=admin,dc=example,dc=com", pw(t, "secret")))
	if !errors.Is(err, refused) {
		t.Fatalf("error = %v, want it to wrap the go-ldap error", err)
	}
	if errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("error = %v, a refused service account must not match ErrInvalidCredentials", err)
	}
	if !strings.HasPrefix(err.Error(), "ldap: service bind failed: ") {
		t.Fatalf("error text = %q, want the service bind prefix", err)
	}
	if len(conn.binds) != 1 {
		t.Fatalf("binds = %d, want the service bind alone", len(conn.binds))
	}
}

func TestAuthenticate_OtherFailuresAreNotRefusals(t *testing.T) {
	// The dial and StartTLS cases carry result code 49 too: the step decides,
	// not the code alone.
	invalid := resultErr(ldap.LDAPResultInvalidCredentials)
	busy := resultErr(ldap.LDAPResultBusy)
	network := resultErr(ldap.ErrorNetwork)
	untyped := errors.New("connection reset")
	tests := []struct {
		name    string
		conn    *fakeConn
		dialErr error
		opts    []Option
		want    error
	}{
		{name: "user bind, busy", conn: &fakeConn{bindErrs: []error{busy}}, want: busy},
		{name: "user bind, network", conn: &fakeConn{bindErrs: []error{network}}, want: network},
		{name: "user bind, untyped", conn: &fakeConn{bindErrs: []error{untyped}}, want: untyped},
		{name: "dial", dialErr: invalid, want: invalid},
		{name: "starttls", conn: &fakeConn{startErr: invalid}, opts: []Option{WithStartTLS()}, want: invalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := authenticateOver(t, tt.conn, tt.dialErr, tt.opts...)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want it to wrap %v", err, tt.want)
			}
			if errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("error = %v, must not match ErrInvalidCredentials", err)
			}
		})
	}
}

// hookConn runs onBind before each bind of the fake connection.
type hookConn struct {
	*fakeConn
	onBind func()
}

func (h hookConn) Bind(username, password string) error {
	h.onBind()
	return h.fakeConn.Bind(username, password)
}

func TestAuthenticate_InvalidCredentialsAfterContextEndIsNotARefusal(t *testing.T) {
	// Each context ends inside the user bind, not on a clock, so a slow runner
	// cannot end it before Authenticate reaches the bind.
	tests := []struct {
		name string
		// ctx returns a live context and a function that ends it.
		ctx  func() (context.Context, func())
		want error
	}{
		{
			name: "cancel",
			ctx: func() (context.Context, func()) {
				ctx, cancel := context.WithCancel(context.Background())
				return ctx, cancel
			},
			want: context.Canceled,
		},
		{
			name: "deadline",
			ctx: func() (context.Context, func()) {
				ctx := newEndableCtx()
				return ctx, func() { ctx.end(context.DeadlineExceeded) }
			},
			want: context.DeadlineExceeded,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refused := resultErr(ldap.LDAPResultInvalidCredentials)
			ctx, end := tt.ctx()
			defer end()
			fake := &fakeConn{bindErrs: []error{refused}}
			conn := hookConn{fakeConn: fake, onBind: end}
			auth, err := NewAuthenticator("ldap://example.com:389",
				WithUserDNTemplate("cn=%s,dc=example,dc=com"),
				WithDialContext(func(context.Context) (ldapConn, error) { return conn, nil }))
			if err != nil {
				t.Fatalf("NewAuthenticator error: %v", err)
			}
			t.Cleanup(func() { _ = auth.Close() })

			err = auth.Authenticate(ctx, "alice", pw(t, "pass"))
			if len(fake.binds) != 1 {
				t.Fatalf("binds = %d, want the user bind to be reached (error %v)", len(fake.binds), err)
			}
			if errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("error = %v, a bind that ends after the context must not match ErrInvalidCredentials", err)
			}
			if !errors.Is(err, refused) || !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				t.Fatalf("error = %v, want it to keep the go-ldap error with code 49", err)
			}
			if !errors.Is(ctx.Err(), tt.want) {
				t.Fatalf("ctx.Err() = %v, want the bind to have ended the context with %v", ctx.Err(), tt.want)
			}
			want := stepError(ctx, "user bind", refused)
			if err.Error() != want.Error() || errors.Is(err, ctx.Err()) != errors.Is(want, ctx.Err()) {
				t.Fatalf("error = %v, want what main gives a step that ended with the context: %v", err, want)
			}
		})
	}
}

// endableCtx is a context that ends only when end is called, with the error
// end is given, so a test can end it at an exact step.
type endableCtx struct {
	context.Context
	done chan struct{}
	once sync.Once
	mu   sync.Mutex
	err  error
}

func newEndableCtx() *endableCtx {
	return &endableCtx{Context: context.Background(), done: make(chan struct{})}
}

func (c *endableCtx) Done() <-chan struct{} { return c.done }

func (c *endableCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *endableCtx) end(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		close(c.done)
	})
}

func TestAuthenticate_InvalidCredentialsDuringCloseIsNotARefusal(t *testing.T) {
	refused := resultErr(ldap.LDAPResultInvalidCredentials)
	entered := make(chan struct{})
	release := make(chan struct{})
	conn := &fakeConn{bindErrs: []error{refused}}
	auth, err := NewAuthenticator("ldap://example.com:389",
		WithUserDNTemplate("cn=%s,dc=example,dc=com"),
		WithDialContext(func(context.Context) (ldapConn, error) {
			close(entered)
			<-release
			return conn, nil
		}))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	password := pw(t, "pass")
	callErr := make(chan error, 1)
	go func() { callErr <- auth.Authenticate(context.Background(), "alice", password) }()
	<-entered
	closeDone := make(chan error, 1)
	go func() { closeDone <- auth.Close() }()
	waitForPendingClose(auth)
	close(release)

	err = <-callErr
	if errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("error = %v, a bind that ends during Close must not match ErrInvalidCredentials", err)
	}
	if !errors.Is(err, refused) || err.Error() != stepError(context.Background(), "user bind", refused).Error() {
		t.Fatalf("error = %v, want the user bind error that main gives", err)
	}
	if err := <-closeDone; err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestInputValidation(t *testing.T) {
	if err := new(Authenticator).Authenticate(context.Background(), "user", pw(t, "pass")); !errors.Is(err, ErrMissingTemplate) {
		t.Fatalf("zero Authenticator: expected ErrMissingTemplate, got %v", err)
	}

	auth, err := NewAuthenticator("ldap://example.com:389", WithUserDNTemplate("cn=%s,dc=example,dc=com"))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}
	if err := auth.Authenticate(context.Background(), "", pw(t, "pass")); err == nil {
		t.Fatalf("expected error for empty username")
	}

	if err := auth.Authenticate(context.Background(), "user", nil); err == nil {
		t.Fatalf("expected error for empty password")
	}
}

func TestContextCancellation(t *testing.T) {
	dialInvoked := false
	auth, err := NewAuthenticator("ldap://example.com:389", WithUserDNTemplate("cn=%s,dc=example,dc=com"), WithDialContext(func(ctx context.Context) (ldapConn, error) {
		dialInvoked = true
		return &fakeConn{}, nil
	}))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := auth.Authenticate(ctx, "user", pw(t, "pass")); err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if dialInvoked {
		t.Fatalf("dial should not be invoked after cancellation")
	}
}

func TestTimeoutDialer(t *testing.T) {
	auth, err := NewAuthenticator("ldap://example.com:389", WithUserDNTemplate("cn=%s,dc=example,dc=com"), WithTimeout(10*time.Second))
	if err != nil {
		t.Fatalf("NewAuthenticator error: %v", err)
	}

	if auth.timeout != 10*time.Second {
		t.Fatalf("expected timeout to be set")
	}
}

func TestInvalidURL(t *testing.T) {
	if _, err := NewAuthenticator("", WithUserDNTemplate("cn=%s")); err == nil {
		t.Fatalf("expected error for empty url")
	}
}
