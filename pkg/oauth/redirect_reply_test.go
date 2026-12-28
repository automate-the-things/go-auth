package oauth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
)

// redirectCases are replies at /start, which redirect to /target or fail
// there, and at /target, given a channel that is closed when the test ends.
// want is the newest reply's status that the error must name once, or 0 when
// it must name none.
func redirectCases(t *testing.T) map[string]struct {
	start, target func(done <-chan struct{}) http.HandlerFunc
	want          int
	timeout       bool // the HTTP client's own timeout ends the call
} {
	found := func(<-chan struct{}) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/target", http.StatusFound)
		}
	}
	failing := func(<-chan struct{}) http.HandlerFunc { return hangUp(t) }
	return map[string]struct {
		start, target func(done <-chan struct{}) http.HandlerFunc
		want          int
		timeout       bool
	}{
		"302 then network failures": {start: found, target: failing, want: http.StatusFound},
		"503, 302, then network failures": {start: func(done <-chan struct{}) http.HandlerFunc {
			return replySequence(statusReply(http.StatusServiceUnavailable, `{"error":"server_error"}`), found(done))
		}, target: failing, want: http.StatusFound},
		"302 then a stall until the client's timeout": {start: found, target: func(done <-chan struct{}) http.HandlerFunc {
			return stallUntil(done)
		}, want: http.StatusFound, timeout: true},
		"network failures only": {start: failing, target: failing},
	}
}

// redirectServer serves start at /start and target at /target in memory, for a
// test in a synctest bubble, and closes done before the server, so that no
// stalled handler outlives the test. Requests reach it at redirectBase through
// a client that connectInMemory prepared.
func redirectServer(t *testing.T, start, target func(done <-chan struct{}) http.HandlerFunc) *httptest.Server {
	t.Helper()
	done := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle("/start", start(done))
	mux.Handle("/target", target(done))
	server := httptest.NewTestServer(t, mux)
	t.Cleanup(func() { close(done) }) // runs before the server's Close
	return server
}

// redirectBase is the base URL for requests to a redirectServer.
const redirectBase = "http://127.0.0.1"

// checkNamesReplyOnce checks that err names status exactly once, or no status
// when status is 0, and no other status, and that the cause stays reachable.
func checkNamesReplyOnce(t *testing.T, call string, err error, status int, timeout bool) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded, want an error", call)
	}
	text := err.Error()
	if status == 0 {
		if strings.Contains(text, "status ") {
			t.Errorf("%s error = %q, want no status named", call, text)
		}
	} else {
		if got := strings.Count(text, "status "); got != 1 {
			t.Errorf("%s error = %q names %d statuses, want 1", call, text, got)
		}
		if strings.Count(text, fmt.Sprintf("status %d", status)) != 1 {
			t.Errorf("%s error = %q, want status %d named once", call, text, status)
		}
	}
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		t.Errorf("%s error = %v, want the *url.Error reachable", call, err)
	}
	if timeout {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Errorf("%s error = %v, want a timeout reachable", call, err)
		}
	}
}

// TestDefaultClient_FailureAfterARedirect covers a request that fails in the
// network, or by the HTTP client's own timeout, at the target of a redirect,
// with the real default client: the error names the redirect's status once,
// although net/http calls the transport again for the target.
func TestDefaultClient_FailureAfterARedirect(t *testing.T) {
	for name, tt := range redirectCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				client := newDefaultHTTPClient(bubbleTimeout, nil, false)
				connectInMemory(t, client, redirectServer(t, tt.start, tt.target))
				req, err := http.NewRequest(http.MethodGet, redirectBase+"/start", nil)
				if err != nil {
					t.Fatalf("NewRequest() failed: %v", err)
				}
				resp, err := client.Do(req)
				if err == nil {
					resp.Body.Close()
				}
				checkNamesReplyOnce(t, "Do()", err, tt.want, tt.timeout)
			})
		})
	}
}

// TestAuthenticateClientCredentials_FailureAfterARedirect is
// TestDefaultClient_FailureAfterARedirect through the token exchange.
func TestAuthenticateClientCredentials_FailureAfterARedirect(t *testing.T) {
	for name, tt := range redirectCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				provider, err := CustomProvider(ProviderConfig{
					ProviderName:  "redirect",
					TokenEndpoint: redirectBase + "/start",
				})
				if err != nil {
					t.Fatalf("CustomProvider() failed: %v", err)
				}
				auth, err := NewAuthenticator(&Config{
					Provider:     provider,
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
					Flow:         FlowClientCredentials,
					Timeout:      bubbleTimeout,
				})
				if err != nil {
					t.Fatalf("NewAuthenticator() failed: %v", err)
				}
				t.Cleanup(func() { auth.Close() })
				connectInMemory(t, auth.flows.httpClient, redirectServer(t, tt.start, tt.target))

				_, err = auth.AuthenticateClientCredentials(context.Background())
				if !errors.Is(err, ErrTokenExchangeFailed) {
					t.Errorf("AuthenticateClientCredentials() error = %v, want ErrTokenExchangeFailed", err)
				}
				checkNamesReplyOnce(t, "AuthenticateClientCredentials()", err, tt.want, tt.timeout)
			})
		})
	}
}
