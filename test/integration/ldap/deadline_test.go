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
	// loginLimit bounds the deadline and WithTimeout cases. It is long enough
	// for a login on a loaded runner to reach its stage first; the cases run
	// in parallel, so the whole test takes about this long.
	loginLimit = time.Second
	// hangGuard is how long a test waits before it calls a login hung or a
	// stage never reached.
	hangGuard = 5 * time.Second
	// tlsHandshakeRecord is the first byte of a TLS handshake record.
	tlsHandshakeRecord = 0x16
)

// signal is closed once, when a stalled server has received what its stage is
// about.
type signal struct {
	once sync.Once
	c    chan struct{}
}

func newSignal() *signal { return &signal{c: make(chan struct{})} }

func (s *signal) fire() { s.once.Do(func() { close(s.c) }) }

// isTLSHandshake reads the first byte from r and reports whether it starts a
// TLS handshake record.
func isTLSHandshake(r io.Reader) bool {
	b := make([]byte, 1)
	_, err := io.ReadFull(r, b)
	return err == nil && b[0] == tlsHandshakeRecord
}

// ldapRequest reads LDAP messages from r until one whose operation has tag and
// passes match, and reports whether it arrived.
func ldapRequest(tag ber.Tag, match func(op *ber.Packet) bool) func(io.Reader) bool {
	return func(r io.Reader) bool {
		for {
			packet, err := ber.ReadPacket(r)
			if err != nil {
				return false
			}
			if len(packet.Children) < minLDAPMessageChildren {
				continue
			}
			op := packet.Children[protocolOpIndex]
			if op.ClassType == ber.ClassApplication && op.Tag == tag && match(op) {
				return true
			}
		}
	}
}

func isStartTLSRequest(op *ber.Packet) bool {
	return len(op.Children) > 0 && op.Children[0].Data.String() == startTLSOID
}

func bindsAs(dn string) func(op *ber.Packet) bool {
	return func(op *ber.Packet) bool {
		return len(op.Children) > bindNameIndex && op.Children[bindNameIndex].Data.String() == dn
	}
}

// startMuteServer accepts connections and never answers. It fires sig when
// recognise, reading from the connection, finds what the stage is about.
func startMuteServer(t *testing.T, recognise func(io.Reader) bool, sig *signal) string {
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
				if recognise(conn) {
					sig.fire()
				}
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
// Each case requires that the server received what its stage is about, so a
// login that stalls earlier or never connects fails. Close must then return
// as well.
func TestLDAPLoginEndsOnTime(t *testing.T) {
	// stallHandshake accepts StartTLS and then reads the client's handshake
	// without ever answering it.
	stallHandshake := func(sig *signal) opHandler {
		return func(_ *stubServer, sess *session, messageID int64, _ *ber.Packet) error {
			if err := writeResponse(sess.conn, messageID, appExtendedResponse, resultSuccess, ""); err != nil {
				return err
			}
			if isTLSHandshake(sess.conn) {
				sig.fire()
			}
			_, _ = io.Copy(io.Discard, sess.conn)
			return errUnbind
		}
	}
	// stallUserBind answers every bind but the user's, which it leaves
	// unanswered; it fires only when that bind arrives over TLS if overTLS.
	stallUserBind := func(sig *signal, overTLS bool) opHandler {
		return func(s *stubServer, sess *session, messageID int64, op *ber.Packet) error {
			if !bindsAs(userDN)(op) {
				return handleBind(s, sess, messageID, op)
			}
			if sess.tls || !overTLS {
				sig.fire()
			}
			return nil
		}
	}
	creds := map[string]string{serviceDN: "secret", userDN: "password"}
	serverTLS, roots := tlsFixture(t, "127.0.0.1")
	clientTLS := ldapauth.WithTLSConfig(&tls.Config{RootCAs: roots})

	stages := []struct {
		name  string
		what  string
		start func(t *testing.T, sig *signal) string
		opts  []ldapauth.Option
	}{
		{"LDAPS handshake", "a TLS handshake", func(t *testing.T, sig *signal) string {
			return "ldaps://" + startMuteServer(t, isTLSHandshake, sig)
		}, nil},
		{"StartTLS request", "the StartTLS request", func(t *testing.T, sig *signal) string {
			return "ldap://" + startMuteServer(t, ldapRequest(appExtendedRequest, isStartTLSRequest), sig)
		}, []ldapauth.Option{ldapauth.WithStartTLS()}},
		{"StartTLS handshake", "a TLS handshake after StartTLS", func(t *testing.T, sig *signal) string {
			return "ldap://" + startStubServer(t, creds, withHandler(appExtendedRequest, stallHandshake(sig))).Addr()
		}, []ldapauth.Option{ldapauth.WithStartTLS()}},
		{"service bind", "the service bind", func(t *testing.T, sig *signal) string {
			return "ldap://" + startMuteServer(t, ldapRequest(appBindRequest, bindsAs(serviceDN)), sig)
		}, nil},
		{"user bind", "the user bind", func(t *testing.T, sig *signal) string {
			return "ldap://" + startStubServer(t, creds, withHandler(appBindRequest, stallUserBind(sig, false))).Addr()
		}, nil},
		{"user bind over StartTLS", "the user bind over TLS", func(t *testing.T, sig *signal) string {
			return "ldap://" + startStubServer(t, creds, withStartTLS(serverTLS),
				withHandler(appBindRequest, stallUserBind(sig, true))).Addr()
		}, []ldapauth.Option{ldapauth.WithStartTLS(), clientTLS}},
	}
	limits := []struct {
		name string
		// cancelOnSignal cancels the context once the stage is reached.
		cancelOnSignal bool
		ctx            func() (context.Context, context.CancelFunc)
		opts           []ldapauth.Option
		want           error
	}{
		{"deadline", false, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), loginLimit)
		}, nil, context.DeadlineExceeded},
		{"cancel", true, func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}, nil, context.Canceled},
		{"WithTimeout", false, func() (context.Context, context.CancelFunc) {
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
				sig := newSignal()
				opts := append([]ldapauth.Option{
					ldapauth.WithUserDNTemplate(userTemplate),
					ldapauth.WithServiceAccount(serviceDN, service),
				}, stage.opts...)
				auth, err := ldapauth.NewAuthenticator(stage.start(t, sig), append(opts, limit.opts...)...)
				if err != nil {
					t.Fatalf("NewAuthenticator: %v", err)
				}
				ctx, cancel := limit.ctx()
				defer cancel()

				result := make(chan error, 1)
				go func() { result <- auth.Authenticate(ctx, "alice", password) }()
				if limit.cancelOnSignal {
					select {
					case <-sig.c:
						cancel()
					case err := <-result:
						t.Fatalf("Authenticate = %v before the server received %s", err, stage.what)
					case <-time.After(hangGuard):
						t.Fatalf("the server never received %s", stage.what)
					}
				}
				select {
				case err = <-result:
				case <-time.After(hangGuard):
					t.Fatal("Authenticate did not return")
				}
				if !errors.Is(err, limit.want) {
					t.Fatalf("Authenticate = %v, want %v", err, limit.want)
				}
				select {
				case <-sig.c:
				case <-time.After(hangGuard):
					t.Fatalf("Authenticate = %v, but the server never received %s: the login stalled at another step or never connected",
						err, stage.what)
				}
				if err := within(t, "Close", auth.Close); err != nil {
					t.Fatalf("Close: %v", err)
				}
			})
		}
	}
}
