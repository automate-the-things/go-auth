package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"strings"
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
		"ldapi:///run/ldap%20prod.sock": {network: "unix", address: "/run/ldap%20prod.sock"},
		"ldapi:///run/ldapi?x=1":        {network: "unix", address: "/run/ldapi?x=1"},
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

// TestLDAPISocketMatchesGoLDAP: for each form of ldapi URL, a login reaches
// the socket go-ldap's DialURL reaches.
func TestLDAPISocketMatchesGoLDAP(t *testing.T) {
	dir := t.TempDir()
	reached := make(chan string, 16)
	for _, name := range []string{"ldap%20prod.sock", "ldap prod.sock", "plain.sock", "q.sock?x=1", "q.sock"} {
		ln, err := net.Listen("unix", filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("listen %q: %v", name, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				reached <- name
				_ = conn.Close()
			}
		}()
	}
	socket := func() string {
		select {
		case name := <-reached:
			return name
		case <-time.After(5 * time.Second):
			return "(none)"
		}
	}

	for _, rawURL := range []string{
		"ldapi://" + dir + "/ldap%20prod.sock",             // an escaped path, kept as written
		"ldapi://" + dir + "/plain.sock",                   // a literal path
		"ldapi://" + url.PathEscape(dir+"/ldap prod.sock"), // an encoded authority
		"ldapi://" + dir + "/q.sock?x=1",                   // a path with a query
		"LDAPI://" + dir + "/ldap%20prod.sock",             // another spelling, read by net/url
	} {
		conn, err := ldap.DialURL(rawURL)
		if err != nil {
			t.Fatalf("DialURL(%q): %v", rawURL, err)
		}
		want := socket()
		_ = conn.Close()

		auth, err := NewAuthenticator(rawURL, WithUserDNTemplate("cn=%s"))
		if err != nil {
			t.Fatalf("NewAuthenticator(%q): %v", rawURL, err)
		}
		if err := auth.Authenticate(context.Background(), "alice", pw(t, "password")); err == nil {
			t.Errorf("Authenticate(%q) succeeded against a server that hangs up", rawURL)
		}
		if got := socket(); got != want {
			t.Errorf("%q: the login reached %q, go-ldap reached %q", rawURL, got, want)
		}
		_ = auth.Close()
	}
}

// TestMalformedURLIsADialError keeps a URL that names no server a fault of the
// dial, with go-ldap's network code.
func TestMalformedURLIsADialError(t *testing.T) {
	for _, rawURL := range []string{"http://example.com", "ldapi://%zz", "ldap://exa mple"} {
		auth, err := NewAuthenticator(rawURL, WithUserDNTemplate("cn=%s"), WithStartTLS())
		if err != nil {
			t.Fatalf("NewAuthenticator(%q): %v", rawURL, err)
		}
		err = auth.Authenticate(context.Background(), "alice", pw(t, "password"))
		if !ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
			t.Errorf("Authenticate(%q) = %v, want a network error", rawURL, err)
		}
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
