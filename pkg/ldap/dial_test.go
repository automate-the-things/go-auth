package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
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
