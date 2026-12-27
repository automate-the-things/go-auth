//go:build integration

package ldap_integration_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	ldapauth "github.com/jeremyhahn/go-auth/pkg/ldap"
)

const (
	loginLimit = 100 * time.Millisecond
	// hangGuard is how long a test waits before it calls a login hung.
	hangGuard = 5 * time.Second
)

// startMuteServer accepts connections, reads what arrives and never answers.
func startMuteServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				stop := context.AfterFunc(t.Context(), func() { _ = conn.Close() })
				defer stop()
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

// within fails the test when fn has not returned by hangGuard.
func within(t *testing.T, what string, fn func() error) error {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- fn() }()
	select {
	case err := <-result:
		return err
	case <-time.After(hangGuard):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

// TestLDAPLoginEndsOnTime stalls the server at each step of a login and ends
// the login by its context's deadline, by cancellation and by WithTimeout.
// Close must then return as well.
func TestLDAPLoginEndsOnTime(t *testing.T) {
	stallHandshake := func(_ *stubServer, sess *session, messageID int64, _ *ber.Packet) error {
		if err := writeResponse(sess.conn, messageID, appExtendedResponse, resultSuccess, ""); err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, sess.conn)
		return errUnbind
	}
	stallUserBind := func(s *stubServer, sess *session, messageID int64, op *ber.Packet) error {
		if op.Children[bindNameIndex].Data.String() == userDN {
			return nil
		}
		return handleBind(s, sess, messageID, op)
	}
	creds := map[string]string{serviceDN: "secret", userDN: "password"}
	serverTLS, roots := tlsFixture(t, "127.0.0.1")
	clientTLS := ldapauth.WithTLSConfig(&tls.Config{RootCAs: roots})

	stages := []struct {
		name string
		url  func(t *testing.T) string
		opts []ldapauth.Option
	}{
		{"LDAPS handshake", func(t *testing.T) string { return "ldaps://" + startMuteServer(t) }, nil},
		{"StartTLS request", func(t *testing.T) string { return "ldap://" + startMuteServer(t) },
			[]ldapauth.Option{ldapauth.WithStartTLS()}},
		{"StartTLS handshake", func(t *testing.T) string {
			return "ldap://" + startStubServer(t, creds, withHandler(appExtendedRequest, stallHandshake)).Addr()
		}, []ldapauth.Option{ldapauth.WithStartTLS()}},
		{"service bind", func(t *testing.T) string { return "ldap://" + startMuteServer(t) }, nil},
		{"user bind", func(t *testing.T) string {
			return "ldap://" + startStubServer(t, creds, withHandler(appBindRequest, stallUserBind)).Addr()
		}, nil},
		{"user bind over StartTLS", func(t *testing.T) string {
			return "ldap://" + startStubServer(t, creds, withStartTLS(serverTLS), withHandler(appBindRequest, stallUserBind)).Addr()
		}, []ldapauth.Option{ldapauth.WithStartTLS(), clientTLS}},
	}
	limits := []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
		opts []ldapauth.Option
		want error
	}{
		{"deadline", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), loginLimit)
		}, nil, context.DeadlineExceeded},
		{"cancel", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(loginLimit, cancel)
			return ctx, cancel
		}, nil, context.Canceled},
		{"WithTimeout", func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}, []ldapauth.Option{ldapauth.WithTimeout(loginLimit)}, context.DeadlineExceeded},
	}

	for _, stage := range stages {
		for _, limit := range limits {
			t.Run(stage.name+"/"+limit.name, func(t *testing.T) {
				t.Parallel()
				// Sealed before the server starts, so that cleanup closes the
				// server first: a hung bind would hold the password open.
				password, service := sealed(t, "password"), sealed(t, "secret")
				opts := append([]ldapauth.Option{
					ldapauth.WithUserDNTemplate(userTemplate),
					ldapauth.WithServiceAccount(serviceDN, service),
				}, stage.opts...)
				auth, err := ldapauth.NewAuthenticator(stage.url(t), append(opts, limit.opts...)...)
				if err != nil {
					t.Fatalf("NewAuthenticator: %v", err)
				}
				ctx, cancel := limit.ctx()
				defer cancel()

				err = within(t, "Authenticate", func() error { return auth.Authenticate(ctx, "alice", password) })
				if !errors.Is(err, limit.want) {
					t.Fatalf("Authenticate = %v, want %v", err, limit.want)
				}
				if err := within(t, "Close", auth.Close); err != nil {
					t.Fatalf("Close: %v", err)
				}
			})
		}
	}
}
