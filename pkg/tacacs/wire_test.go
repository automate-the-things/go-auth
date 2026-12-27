package tacacs

import (
	"context"
	"errors"
	"testing"
	"time"

	tacplus "github.com/nwaples/tacplus"
)

// wireAuthenticator returns an authenticator connected to an in-process
// TACACS+ server that answers every login with handler.
func wireAuthenticator(t *testing.T, handler requestHandlerFunc) *Authenticator {
	t.Helper()
	addr, cleanup := startTestServer(t, handler)
	t.Cleanup(cleanup)

	auth, err := NewAuthenticator(addr, sealed(t, testSecret))
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	t.Cleanup(func() {
		if err := auth.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return auth
}

// testContext bounds a login, so that a lost reply fails the test instead of
// hanging it.
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// TestWireLoginStartFields pins the START packet of an ASCII login (RFC 8907
// §5.4.2.1) and the default privilege level.
func TestWireLoginStartFields(t *testing.T) {
	skipUnderFIPSActivation(t)
	starts := make(chan tacplus.AuthenStart, 1)
	auth := wireAuthenticator(t, func(_ context.Context, start *tacplus.AuthenStart, _ *tacplus.ServerSession) *tacplus.AuthenReply {
		starts <- *start
		return &tacplus.AuthenReply{Status: tacplus.AuthenStatusPass}
	})

	if err := auth.Authenticate(testContext(t), "alice", sealed(t, "pass")); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	start := <-starts
	if start.Action != tacplus.AuthenActionLogin {
		t.Errorf("action = %#x, want LOGIN", start.Action)
	}
	if start.AuthenType != tacplus.AuthenTypeASCII {
		t.Errorf("authen_type = %#x, want ASCII", start.AuthenType)
	}
	if start.AuthenService != tacplus.AuthenServiceLogin {
		t.Errorf("authen_service = %#x, want LOGIN", start.AuthenService)
	}
	if start.PrivLvl != 1 {
		t.Errorf("priv_lvl = %d, want the default 1", start.PrivLvl)
	}
	if start.User != "alice" {
		t.Errorf("user = %q, want alice", start.User)
	}
	if len(start.Data) != 0 {
		t.Errorf("data has %d bytes, want none in an ASCII login", len(start.Data))
	}
}

// TestWireGetUser checks that a username prompt is answered with the username,
// and the password prompt after it with the password.
func TestWireGetUser(t *testing.T) {
	skipUnderFIPSActivation(t)
	answers := make(chan string, 2)
	auth := wireAuthenticator(t, func(ctx context.Context, _ *tacplus.AuthenStart, session *tacplus.ServerSession) *tacplus.AuthenReply {
		user, err := session.GetUser(ctx, "Username:")
		if err != nil {
			return nil
		}
		answers <- user.Message
		pass, err := session.GetPass(ctx, "Password:")
		if err != nil {
			return nil
		}
		answers <- pass.Message
		return &tacplus.AuthenReply{Status: tacplus.AuthenStatusPass}
	})

	if err := auth.Authenticate(testContext(t), "alice", sealed(t, "pass")); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got := <-answers; got != "alice" {
		t.Errorf("GETUSER was answered with %q, want the username", got)
	}
	if got := <-answers; got != "pass" {
		t.Errorf("GETPASS was answered with %q, want the password", got)
	}
}

// TestWireFinalStatus covers the statuses that end a login without a PASS,
// both as the first reply and after a password prompt.
func TestWireFinalStatus(t *testing.T) {
	skipUnderFIPSActivation(t)
	cases := []struct {
		name    string
		status  uint8
		refused bool // the error must match ErrAuthenticationFailed
	}{
		{"FAIL", tacplus.AuthenStatusFail, true},
		{"FOLLOW", tacplus.AuthenStatusFollow, true},
		{"ERROR", tacplus.AuthenStatusError, false},
		{"RESTART", tacplus.AuthenStatusRestart, true},
	}

	for _, tc := range cases {
		for _, prompt := range []bool{false, true} {
			name := tc.name + " as the first reply"
			if prompt {
				name = tc.name + " after a prompt"
			}
			t.Run(name, func(t *testing.T) {
				auth := wireAuthenticator(t, func(ctx context.Context, _ *tacplus.AuthenStart, session *tacplus.ServerSession) *tacplus.AuthenReply {
					if prompt {
						if _, err := session.GetPass(ctx, "Password:"); err != nil {
							return nil
						}
					}
					return &tacplus.AuthenReply{Status: tc.status}
				})

				err := auth.Authenticate(testContext(t), "alice", sealed(t, "pass"))
				if err == nil {
					t.Fatal("the login was accepted")
				}
				if errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("no reply arrived: %v", err)
				}
				if got := errors.Is(err, ErrAuthenticationFailed); got != tc.refused {
					t.Fatalf("errors.Is(%v, ErrAuthenticationFailed) = %v, want %v", err, got, tc.refused)
				}
			})
		}
	}
}

// TestWireContextErrors ends the context while the server is silent.
func TestWireContextErrors(t *testing.T) {
	skipUnderFIPSActivation(t)
	cases := []struct {
		name string
		end  func(started <-chan struct{}) (context.Context, context.CancelFunc)
		want error
	}{
		{"deadline", func(<-chan struct{}) (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 100*time.Millisecond)
		}, context.DeadlineExceeded},
		{"cancellation", func(started <-chan struct{}) (context.Context, context.CancelFunc) {
			// The fallback deadline ends the test, and the goroutine, if
			// the server never receives START; the result is then
			// DeadlineExceeded and the test fails instead of hanging.
			fallback, stop := context.WithTimeout(context.Background(), 10*time.Second)
			ctx, cancel := context.WithCancel(fallback)
			go func() {
				select {
				case <-started:
					cancel()
				case <-ctx.Done():
				}
			}()
			return ctx, func() { cancel(); stop() }
		}, context.Canceled},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			auth := wireAuthenticator(t, func(ctx context.Context, _ *tacplus.AuthenStart, _ *tacplus.ServerSession) *tacplus.AuthenReply {
				close(started)
				<-ctx.Done() // the client has closed the connection
				return nil
			})

			ctx, cancel := tc.end(started)
			defer cancel()
			err := auth.Authenticate(ctx, "alice", sealed(t, "pass"))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if errors.Is(err, ErrAuthenticationFailed) {
				t.Fatalf("an undecided login matches ErrAuthenticationFailed: %v", err)
			}
		})
	}
}
