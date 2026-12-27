package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func TestParseTarget(t *testing.T) {
	for rawURL, want := range map[string]target{
		"ldap://dc.example.com":         {network: "tcp", address: "dc.example.com:389", host: "dc.example.com"},
		"LDAPS://dc.example.com":        {network: "tcp", address: "dc.example.com:636", host: "dc.example.com", tls: true},
		"ldaps://dc.example.com:3269":   {network: "tcp", address: "dc.example.com:3269", host: "dc.example.com", tls: true},
		"ldap://[::1]":                  {network: "tcp", address: "[::1]:389", host: "::1"},
		"ldap://[::1]:1389":             {network: "tcp", address: "[::1]:1389", host: "::1"},
		"cldap://dc.example.com":        {network: "udp", address: "dc.example.com:389", host: "dc.example.com"},
		"ldapi://":                      {network: "unix", address: defaultLDAPISocket},
		"ldapi:///":                     {network: "unix", address: defaultLDAPISocket},
		"ldapi:///run/ldapi":            {network: "unix", address: "/run/ldapi"},
		"ldapi://%2Frun%2Fldapi/dc=com": {network: "unix", address: "/run/ldapi"},
	} {
		if got, err := parseTarget(rawURL); err != nil || got != want {
			t.Errorf("parseTarget(%q) = %+v, %v, want %+v", rawURL, got, err, want)
		}
	}
	for _, rawURL := range []string{"http://example.com", "example.com", "ldap://exa mple", "ldapi://%zz"} {
		if got, err := parseTarget(rawURL); err == nil {
			t.Errorf("parseTarget(%q) = %+v, want an error", rawURL, got)
		}
	}
}

// TestLDAPIURLIsParsedAsAURL: the socket path of an ldapi URL is unescaped,
// and a URL with a query, a fragment, a host or a malformed escape is refused
// by NewAuthenticator, with the service password destroyed.
func TestLDAPIURLIsParsedAsAURL(t *testing.T) {
	for rawURL, want := range map[string]string{
		"ldapi:///run/ldap%20prod.sock":     "/run/ldap prod.sock",
		"ldapi:///run/ldap%25.sock":         "/run/ldap%.sock",
		"LDAPI:///run/ldap%20prod.sock":     "/run/ldap prod.sock",
		"ldapi://%2Frun%2Fldap%20prod.sock": "/run/ldap prod.sock",
		"ldapi://%2Frun%2Fldapi/dc=com":     "/run/ldapi",
		"ldapi://%2frun%2fldapi":            "/run/ldapi",
	} {
		got, err := parseTarget(rawURL)
		if err != nil || got != (target{network: "unix", address: want}) {
			t.Errorf("parseTarget(%q) = %+v, %v, want socket %q", rawURL, got, err, want)
		}
	}
	for _, rawURL := range []string{
		// a query or fragment
		"ldapi:///run/ldapi?x=1",
		"ldapi:///run/ldapi?",
		"ldapi:///run/ldapi#part",
		"ldapi:///run/ldapi#",
		"ldapi:///run/ldapi?x=1#part",
		"ldapi://%2Frun%2Fldapi?x=1",
		"ldapi://%2Frun%2Fldapi#part",
		"ldapi://%2Frun%2Fldapi/dc=com?x#part",
		"ldapi://?x=1",
		"ldapi:///#part",
		// a host
		"ldapi://localhost",
		"ldapi://localhost/run/ldapi",
		"ldapi://localhost:389/run/ldapi",
		"ldapi://run%2Fldapi",
		"ldapi://%20%2Frun%2Fldapi",
		// a malformed escape
		"ldapi:///run/%zz",
		"ldapi:///run/ldapi%2",
		"ldapi://%2Frun%2Fldapi/%zz",
		"ldapi://%zz",
		// a NUL byte, at which the kernel would end the socket path
		"ldapi:///run/ldap.sock%00other",
		"ldapi:///%00",
		"ldapi://%2Frun%2Fldap.sock%00other",
		"ldapi://%00",
		"ldapi://%2Frun%2Fldapi/dc=com%00x",
		"ldapi://%2Frun%2Fldapi\x00",
	} {
		if got, err := parseTarget(rawURL); !errors.Is(err, ErrInvalidLDAPIURL) {
			t.Errorf("parseTarget(%q) = %+v, %v, want ErrInvalidLDAPIURL", rawURL, got, err)
		}
		service := pw(t, "service-password")
		auth, err := NewAuthenticator(rawURL, WithUserDNTemplate("cn=%s"), WithServiceAccount("cn=admin", service))
		if auth != nil || !errors.Is(err, ErrInvalidLDAPIURL) {
			t.Errorf("NewAuthenticator(%q) = %v, %v, want ErrInvalidLDAPIURL", rawURL, auth, err)
		}
		if service.IsAlive() {
			t.Errorf("NewAuthenticator(%q) kept the service password alive after the refusal", rawURL)
		}
	}
}

// TestLDAPILoginReachesTheNamedSocket logs in over an escaped ldapi URL while a
// decoy listens at the path the raw text names.
func TestLDAPILoginReachesTheNamedSocket(t *testing.T) {
	dir := t.TempDir()
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	listen := func(path string) <-chan struct{} {
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatalf("listen %q: %v", path, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		reached := make(chan struct{}, 1)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				conns = append(conns, conn)
				mu.Unlock()
				select {
				case reached <- struct{}{}:
				default:
				}
			}
		}()
		return reached
	}
	named := listen(filepath.Join(dir, "ldap prod.sock"))
	decoy := listen(filepath.Join(dir, "ldap%20prod.sock"))

	for _, rawURL := range []string{
		"ldapi://" + strings.ReplaceAll(dir, "%", "%25") + "/ldap%20prod.sock",
		"ldapi://" + url.PathEscape(dir+"/ldap prod.sock"),
	} {
		auth, err := NewAuthenticator(rawURL, WithUserDNTemplate("cn=%s"))
		if err != nil {
			t.Fatalf("NewAuthenticator(%q): %v", rawURL, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		err = auth.Authenticate(ctx, "alice", pw(t, "password"))
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Authenticate(%q) = %v, want the deadline at the silent server", rawURL, err)
		}
		select {
		case <-named:
		case <-time.After(5 * time.Second):
			t.Errorf("Authenticate(%q) did not reach the named socket", rawURL)
		}
		select {
		case <-decoy:
			t.Errorf("Authenticate(%q) reached the decoy socket", rawURL)
		default:
		}
		if err := auth.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
}

// TestMalformedURLIsADialError keeps a URL that names no server a fault of the
// dial, with go-ldap's network code.
func TestMalformedURLIsADialError(t *testing.T) {
	auth, err := NewAuthenticator("http://example.com", WithUserDNTemplate("cn=%s"), WithStartTLS())
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	err = auth.Authenticate(context.Background(), "alice", pw(t, "password"))
	if !ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
		t.Fatalf("Authenticate = %v, want a network error", err)
	}
}

// TestURLWithoutHostIsADialError: a TCP or UDP URL that names no host is
// refused before anything is dialed, as a dial error from Authenticate.
func TestURLWithoutHostIsADialError(t *testing.T) {
	for _, rawURL := range []string{"ldaps:/directory", "ldap:/directory", "ldaps://", "ldaps://:636", "LDAPS://:636", "cldap://:389"} {
		if got, err := parseTarget(rawURL); !errors.Is(err, errMissingHost) {
			t.Errorf("parseTarget(%q) = %+v, %v, want errMissingHost", rawURL, got, err)
		}
		for _, opts := range [][]Option{nil, {WithStartTLS()}} {
			auth, err := NewAuthenticator(rawURL, append(opts, WithUserDNTemplate("cn=%s"))...)
			if err != nil {
				t.Fatalf("NewAuthenticator(%q): %v", rawURL, err)
			}
			err = auth.Authenticate(context.Background(), "alice", pw(t, "password"))
			if !errors.Is(err, errMissingHost) || !ldap.IsErrorWithCode(err, ldap.ErrorNetwork) ||
				!strings.HasPrefix(err.Error(), "ldap: dial failed: ") {
				t.Errorf("Authenticate(%q) = %v, want a dial error for the missing host", rawURL, err)
			}
		}
	}
}

// TestTLSIsChosenFromTheParsedURL: the scheme decides TLS in any case, and
// the constructor and the dialer agree.
//
// It guards behavior the old text check (a lowercased "ldaps://" prefix)
// already had; it does not tell the two apart. They differ only on a URL
// that has no host or does not parse (ldaps:/directory, ldaps:host,
// ldaps:///host, ldaps://, ldaps://host:bad), and such a URL is refused
// before the TLS choice matters: TestURLWithoutHostIsADialError and
// TestMalformedURLIsADialError cover those.
func TestTLSIsChosenFromTheParsedURL(t *testing.T) {
	for _, tc := range []struct {
		url      string
		startTLS bool
		wantTLS  bool
	}{
		{"ldaps://dc.example.com", false, true},
		{"LDAPS://dc.example.com", false, true},
		{"LdApS://dc.example.com:636", true, true},
		{"ldap://dc.example.com", false, false},
		{"LDAP://dc.example.com", true, false},
		{"ldapi:///var/run/slapd/ldapi", false, false},
	} {
		opts := []Option{WithUserDNTemplate("cn=%s")}
		if tc.startTLS {
			opts = append(opts, WithStartTLS())
		}
		auth, err := NewAuthenticator(tc.url, opts...)
		if err != nil {
			t.Fatalf("NewAuthenticator(%q): %v", tc.url, err)
		}
		target, err := parseTarget(tc.url)
		if err != nil {
			t.Fatalf("parseTarget(%q): %v", tc.url, err)
		}
		if target.tls != tc.wantTLS || auth.implicitTLS != tc.wantTLS {
			t.Errorf("%q: dialer TLS %v, constructor TLS %v, want %v", tc.url, target.tls, auth.implicitTLS, tc.wantTLS)
		}
		if tc.wantTLS && auth.startTLS {
			t.Errorf("%q: StartTLS kept on a TLS connection", tc.url)
		}
		if (tc.wantTLS || tc.startTLS) && (auth.tlsConfig == nil || auth.tlsConfig.ServerName != target.host) {
			t.Errorf("%q: TLS configuration %+v, want one for %q", tc.url, auth.tlsConfig, target.host)
		}
	}
}

func TestTLSConfigIsCopied(t *testing.T) {
	for _, tc := range []struct {
		url, given, want string
		opts             []Option
	}{
		{"ldap://dc.example.com:389", "", "dc.example.com", []Option{WithStartTLS()}},
		{"ldap://dc.example.com", "other.example.com", "other.example.com", []Option{WithStartTLS()}},
		{"ldaps://dc.example.com", "", "dc.example.com", nil},
	} {
		cfg := &tls.Config{ServerName: tc.given, MinVersion: tls.VersionTLS13}
		auth, err := NewAuthenticator(tc.url, append(tc.opts, WithUserDNTemplate("cn=%s"), WithTLSConfig(cfg))...)
		if err != nil {
			t.Fatalf("NewAuthenticator: %v", err)
		}
		if auth.tlsConfig.ServerName != tc.want || auth.tlsConfig.MinVersion != tls.VersionTLS13 {
			t.Errorf("%s: ServerName %q, MinVersion %x; want %q and the caller's minimum",
				tc.url, auth.tlsConfig.ServerName, auth.tlsConfig.MinVersion, tc.want)
		}
		if auth.tlsConfig == cfg || cfg.ServerName != tc.given {
			t.Errorf("%s: the caller's configuration was used or changed", tc.url)
		}
	}
}

// TestAuthenticateEndsWithItsContext logs in to a server that accepts the
// connection and never answers the bind.
func TestAuthenticateEndsWithItsContext(t *testing.T) {
	password, service := pw(t, "password"), pw(t, "service-password")
	socket := filepath.Join(t.TempDir(), "ldapi")
	ln, err := net.Listen("unix", socket) // the kernel accepts for it
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	auth, err := NewAuthenticator("ldapi://"+socket,
		WithUserDNTemplate("cn=%s"), WithServiceAccount("cn=admin", service))
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	done := make(chan error, 2)
	go func() {
		done <- auth.Authenticate(ctx, "alice", password)
		done <- auth.Close()
	}()
	for _, want := range []error{context.DeadlineExceeded, nil} {
		select {
		case err := <-done:
			if !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the login or Close hung")
		}
	}
}

// lateConn answers the bind with err once its context has ended.
type lateConn struct {
	fakeConn
	ctx context.Context
	err error
}

func (c *lateConn) Bind(string, string) error {
	<-c.ctx.Done()
	return c.err
}

// TestRefusalIsNotATimeout keeps the two apart when both happen: an answer from
// the directory is a refusal, and only a missing one is a timeout.
func TestRefusalIsNotATimeout(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		wantTimeout bool
	}{
		{"refused", ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("no")), false},
		{"no answer", ldap.NewError(ldap.ErrorNetwork, errors.New("closed")), true},
		{"plain error", errors.New("closed"), true},
		{"late success", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := NewAuthenticator("ldap://example.com", WithUserDNTemplate("cn=%s"),
				WithTimeout(time.Millisecond),
				WithDialContext(func(ctx context.Context) (ldapConn, error) {
					return &lateConn{ctx: ctx, err: tc.err}, nil
				}))
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			err = auth.Authenticate(context.Background(), "alice", pw(t, "password"))
			if err == nil || (tc.err != nil && !errors.Is(err, tc.err)) {
				t.Fatalf("Authenticate = %v, want it to wrap %v", err, tc.err)
			}
			if got := errors.Is(err, context.DeadlineExceeded); got != tc.wantTimeout {
				t.Fatalf("Authenticate = %v, matches DeadlineExceeded = %v, want %v", err, got, tc.wantTimeout)
			}
		})
	}
}
