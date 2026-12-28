package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestNewDiscoveryClient(t *testing.T) {
	httpClient := &http.Client{}
	config := &OIDCConfig{
		Enabled: true,
	}

	dc := newDiscoveryClient(httpClient, config)

	if dc == nil {
		t.Fatal("newDiscoveryClient() returned nil")
	}

	if dc.httpClient != httpClient {
		t.Error("newDiscoveryClient() httpClient not set correctly")
	}

	if dc.config != config {
		t.Error("newDiscoveryClient() config not set correctly")
	}
}

// handlerTransport answers each request by calling the handler in process. No
// socket is involved, so a client that uses it can run in a synctest bubble.
type handlerTransport struct {
	handler http.HandlerFunc
}

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h.handler(rec, r)
	return rec.Result(), nil
}

func TestDiscoveryClient_GetDiscovery(t *testing.T) {
	validDoc := &OIDCDiscoveryConfig{
		Issuer:                           "https://example.com",
		AuthorizationEndpoint:            "https://example.com/authorize",
		TokenEndpoint:                    "https://example.com/token",
		JWKSUri:                          "https://example.com/jwks",
		ResponseTypesSupported:           []string{"code"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
	}

	t.Run("fetches and caches discovery document", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/openid-configuration" {
				t.Errorf("Unexpected path: %s", r.URL.Path)
			}
			if r.Method != http.MethodGet {
				t.Errorf("Unexpected method: %s", r.Method)
			}
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("Unexpected Accept header: %s", r.Header.Get("Accept"))
			}

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(validDoc)
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})
		doc, err := dc.getDiscovery(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("getDiscovery() error = %v", err)
		}

		if doc.Issuer != validDoc.Issuer {
			t.Errorf("getDiscovery() issuer = %s, want %s", doc.Issuer, validDoc.Issuer)
		}

		// Check cache
		cached := dc.GetCachedDiscovery()
		if cached == nil {
			t.Error("getDiscovery() did not cache document")
		}
	})

	t.Run("uses cached discovery", func(t *testing.T) {
		callCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callCount++
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(validDoc)
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{
			DiscoveryCacheTTL: 1 * time.Hour,
		})

		// First call
		_, err := dc.getDiscovery(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("getDiscovery() error = %v", err)
		}

		// Second call should use cache
		_, err = dc.getDiscovery(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("getDiscovery() error = %v", err)
		}

		if callCount != 1 {
			t.Errorf("getDiscovery() made %d HTTP calls, want 1 (second should use cache)", callCount)
		}
	})

	t.Run("refreshes expired cache", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			callCount := 0
			client := &http.Client{Transport: handlerTransport{func(w http.ResponseWriter, _ *http.Request) {
				callCount++
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(validDoc)
			}}}

			ttl := 50 * time.Millisecond
			dc := newDiscoveryClient(client, &OIDCConfig{DiscoveryCacheTTL: ttl})

			// First call
			_, err := dc.getDiscovery(context.Background(), validDoc.Issuer)
			if err != nil {
				t.Fatalf("getDiscovery() error = %v", err)
			}

			// Wait for cache to expire
			synctest.Sleep(ttl + time.Millisecond)

			// Second call should fetch again
			_, err = dc.getDiscovery(context.Background(), validDoc.Issuer)
			if err != nil {
				t.Fatalf("getDiscovery() error = %v", err)
			}

			if callCount != 2 {
				t.Errorf("getDiscovery() made %d HTTP calls, want 2 (cache expired)", callCount)
			}
		})
	})

	t.Run("returns cached document on fetch error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			callCount := 0
			client := &http.Client{Transport: handlerTransport{func(w http.ResponseWriter, _ *http.Request) {
				callCount++
				if callCount == 1 {
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(validDoc)
				} else {
					w.WriteHeader(http.StatusInternalServerError)
				}
			}}}

			ttl := 50 * time.Millisecond
			dc := newDiscoveryClient(client, &OIDCConfig{DiscoveryCacheTTL: ttl})

			// First call succeeds
			_, err := dc.getDiscovery(context.Background(), validDoc.Issuer)
			if err != nil {
				t.Fatalf("getDiscovery() error = %v", err)
			}

			// Wait for cache to expire
			synctest.Sleep(ttl + time.Millisecond)

			// Second call fails but returns cached
			doc, err := dc.getDiscovery(context.Background(), validDoc.Issuer)
			if err != nil {
				t.Fatalf("getDiscovery() error = %v, should return cached", err)
			}
			if doc.Issuer != validDoc.Issuer {
				t.Error("getDiscovery() did not return cached document on error")
			}
			if callCount != 2 {
				t.Errorf("getDiscovery() made %d HTTP calls, want 2 (the second one failing)", callCount)
			}
		})
	})

	t.Run("handles discovery disabled with manual config", func(t *testing.T) {
		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{
			SkipDiscovery: true,
			Discovery:     validDoc,
		})

		doc, err := dc.getDiscovery(context.Background(), "https://example.com")
		if err != nil {
			t.Fatalf("getDiscovery() error = %v", err)
		}

		if doc != validDoc {
			t.Error("getDiscovery() did not return manual config")
		}
	})

	t.Run("errors when discovery disabled without config", func(t *testing.T) {
		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{
			SkipDiscovery: true,
		})

		_, err := dc.getDiscovery(context.Background(), "https://example.com")
		if err == nil {
			t.Error("getDiscovery() should error when discovery disabled without config")
		}
	})

	t.Run("handles HTTP errors", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("not found"))
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})
		_, err := dc.getDiscovery(context.Background(), server.URL)
		if err == nil {
			t.Error("getDiscovery() should error on HTTP error")
		}
	})

	t.Run("handles invalid JSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("invalid json"))
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})
		_, err := dc.getDiscovery(context.Background(), server.URL)
		if err == nil {
			t.Error("getDiscovery() should error on invalid JSON")
		}
	})

	t.Run("validates discovery document", func(t *testing.T) {
		invalidDoc := &OIDCDiscoveryConfig{
			Issuer: "https://example.com",
			// Missing required fields
		}

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(invalidDoc)
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})
		_, err := dc.getDiscovery(context.Background(), server.URL)
		if err == nil {
			t.Error("getDiscovery() should error on invalid document")
		}
	})

	t.Run("handles context cancellation", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			// The request context is already canceled; a request that reached
			// the handler would block here until the client gave up on it.
			<-r.Context().Done()
		}))
		defer server.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel immediately

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})
		_, err := dc.getDiscovery(ctx, server.URL)
		if err == nil {
			t.Error("getDiscovery() should error on canceled context")
		}
	})

	t.Run("uses custom discovery URL", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/custom-discovery" {
				t.Errorf("Unexpected path: %s, want /custom-discovery", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(validDoc)
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{
			DiscoveryURL: server.URL + "/custom-discovery",
		})

		_, err := dc.getDiscovery(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("getDiscovery() error = %v", err)
		}
	})
}

// TestDiscoveryExpiredCache_BrokenRedirect covers a discovery reply that
// redirects while the cached document has expired. A redirect net/http cannot
// follow is a fault of the reply: it fails the call, and the expired
// document's userinfo endpoint gets no request. A valid target that cannot be
// reached is a network failure, and the expired document is used. Without a
// cached document both fail, and no error holds the redirect's text.
func TestDiscoveryExpiredCache_BrokenRedirect(t *testing.T) {
	for name, tt := range brokenRedirects(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			userInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				statusReply(http.StatusOK, `{"sub":"u"}`)(w, r)
			}))
			defer userInfo.Close()
			auth, issuer := discoveryAuthenticator(t, tt.reply)

			_, err := auth.GetDiscovery(context.Background())
			if !errors.Is(err, ErrOIDCDiscoveryFailed) {
				t.Errorf("GetDiscovery() error = %v, want ErrOIDCDiscoveryFailed", err)
			}
			checkLeavesOutTheRedirect(t, err, tt.want, tt.noCause)

			expiredDiscovery(t, auth, issuer, userInfo.URL)
			_, err = auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token"))
			if !tt.unusable {
				if err != nil || requests.Load() != 1 {
					t.Errorf("GetUserInfo() error = %v with %d userinfo requests, want the expired document used", err, requests.Load())
				}
				return
			}
			if !errors.Is(err, ErrOIDCDiscoveryFailed) {
				t.Errorf("GetUserInfo() error = %v, want ErrOIDCDiscoveryFailed", err)
			} else {
				checkLeavesOutTheRedirect(t, err, tt.want, tt.noCause)
			}
			if n := requests.Load(); n != 0 {
				t.Errorf("the expired document's userinfo endpoint got %d requests, want none", n)
			}
		})
	}
}

// malformedReplySecret stands for text of a reply that is not valid HTTP,
// which no error may hold.
const malformedReplySecret = "malformed-reply-secret-6b2e"

// unparsableReply writes reply on the raw connection and closes it. A write
// that fails, because the client gave up reading, is not an error of the test.
func unparsableReply(t *testing.T, reply string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("Hijack() failed: %v", err)
			return
		}
		defer conn.Close()
		conn.Write([]byte(reply))
	}
}

// TestDiscoveryExpiredCache_MalformedReply covers a discovery reply that is
// not valid HTTP while the cached document has expired, with the real default
// client. It is a fault of the provider: GetUserInfo and ValidateIDToken
// return the discovery error without the reply's text, also when it is the
// newest reply after a 503, and the expired document's userinfo endpoint gets
// no request. Such a reply, like a status of 600, is not sent again. A refused
// or broken connection, a timeout and a 5xx still let the expired document
// stand in.
// notSentAgain stands for every request after the first: it fails the test.
func notSentAgain(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the request was sent again")
		statusReply(http.StatusServiceUnavailable, `{"error":"server_error"}`)(w, r)
	}
}

func TestDiscoveryExpiredCache_MalformedReply(t *testing.T) {
	statusLine := unparsableReply(t, malformedReplySecret+"\r\n\r\n")
	header := unparsableReply(t, "HTTP/1.1 200 OK\r\n"+malformedReplySecret+"\r\n\r\n")
	// Every client here reads at most maxHeaders bytes of headers.
	const maxHeaders = 64 << 10
	largeHeaders := unparsableReply(t, "HTTP/1.1 200 OK\r\nX-Pad: "+malformedReplySecret+strings.Repeat("a", maxHeaders+8<<10)+"\r\n\r\n")
	unavailable := statusReply(http.StatusServiceUnavailable, `{"error":"server_error"}`)
	cases := map[string]struct {
		steps   func(t *testing.T, done <-chan struct{}) []http.HandlerFunc
		refused bool // discovery goes to a port that refuses connections
		// discoveryURL, when set, is where discovery goes; a dial of its host
		// fails with dialErr, or reaches the provider when dialErr is nil.
		discoveryURL string
		dialErr      error
		wantUsed     bool
	}{
		"malformed status line": {steps: func(t *testing.T, _ <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{statusLine, notSentAgain(t)}
		}},
		"malformed header line": {steps: func(t *testing.T, _ <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{header, notSentAgain(t)}
		}},
		"headers above the limit": {steps: func(t *testing.T, _ <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{largeHeaders, notSentAgain(t)}
		}},
		"503 then malformed": {steps: func(*testing.T, <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{unavailable, statusLine}
		}},
		"600": {steps: func(*testing.T, <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{statusReply(600, `{"error":"server_error"}`), notSentAgain(t)}
		}},
		"999": {steps: func(*testing.T, <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{statusReply(999, `{"error":"server_error"}`), notSentAgain(t)}
		}},
		"refused connection":                  {refused: true, wantUsed: true},
		"a host name that cannot be resolved": {discoveryURL: "http://unresolvable.test", dialErr: &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "unresolvable.test", IsNotFound: true}}, wantUsed: true},
		"a TLS failure":                       {discoveryURL: "https://plain-http.test", wantUsed: true}, // the provider speaks plain HTTP
		"a hang-up": {steps: func(t *testing.T, _ <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{hangUp(t)}
		}, wantUsed: true},
		"a stall until the client's timeout": {steps: func(_ *testing.T, done <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{stallUntil(done)}
		}, wantUsed: true},
		"503": {steps: func(*testing.T, <-chan struct{}) []http.HandlerFunc { return []http.HandlerFunc{unavailable} }, wantUsed: true},
		"500": {steps: func(*testing.T, <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{statusReply(http.StatusInternalServerError, `{"error":"server_error"}`)}
		}, wantUsed: true},
		"599": {steps: func(*testing.T, <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{statusReply(599, `{"error":"server_error"}`)}
		}, wantUsed: true},
		"503 then a hang-up": {steps: func(t *testing.T, _ <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{unavailable, hangUp(t)}
		}, wantUsed: true},
	}
	calls := map[string]func(t *testing.T, auth *Authenticator, issuer string) error{
		"GetUserInfo": func(t *testing.T, auth *Authenticator, _ string) error {
			_, err := auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token-9c4a"))
			return err
		},
		"ValidateIDToken": func(t *testing.T, auth *Authenticator, issuer string) error {
			idToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": issuer, "sub": "u"}).SignedString([]byte("test-key-for-hs256-at-least-32-bytes"))
			if err != nil {
				t.Fatalf("signing the ID token: %v", err)
			}
			_, err = auth.ValidateIDToken(context.Background(), sealedForTest(t, idToken), "", nil)
			return err
		},
	}
	for callName, call := range calls {
		for name, tt := range cases {
			t.Run(callName+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					var requests atomic.Int32
					userInfo := func(w http.ResponseWriter, r *http.Request) {
						requests.Add(1)
						statusReply(http.StatusOK, `{"sub":"u"}`)(w, r)
					}
					auth, issuer := bubbleDiscovery(t, func(done <-chan struct{}) []http.HandlerFunc {
						if tt.steps == nil {
							return []http.HandlerFunc{http.NotFound} // gets no request
						}
						return tt.steps(t, done)
					}, userInfo)
					transport := baseTransport(auth.discoveryClient.httpClient)
					transport.MaxResponseHeaderBytes = maxHeaders
					if tt.refused {
						closed := closedURL(t)
						auth.discoveryClient.config.DiscoveryURL = closed
						inMemory := transport.DialContext
						transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
							if "http://"+addr == closed {
								return new(net.Dialer).DialContext(ctx, network, addr)
							}
							return inMemory(ctx, network, addr)
						}
					}
					if tt.discoveryURL != "" {
						auth.discoveryClient.config.DiscoveryURL = tt.discoveryURL
						target, err := url.Parse(tt.discoveryURL)
						if err != nil {
							t.Fatalf("url.Parse() failed: %v", err)
						}
						inMemory := transport.DialContext
						transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
							if host, _, _ := net.SplitHostPort(addr); host == target.Hostname() && tt.dialErr != nil {
								return nil, tt.dialErr
							}
							return inMemory(ctx, network, addr)
						}
					}
					expiredDiscovery(t, auth, issuer, issuer+"/userinfo")

					err := call(t, auth, issuer)
					if tt.wantUsed {
						// The stale document is used, so the call fails later, if
						// at all, never on discovery.
						if errors.Is(err, ErrOIDCDiscoveryFailed) {
							t.Errorf("%s() error = %v, want the expired document used", callName, err)
						}
						if callName == "GetUserInfo" && requests.Load() != 1 {
							t.Errorf("the expired document's userinfo endpoint got %d requests, want 1", requests.Load())
						}
						return
					}
					if !errors.Is(err, ErrOIDCDiscoveryFailed) {
						t.Errorf("%s() error = %v, want ErrOIDCDiscoveryFailed", callName, err)
					}
					if err != nil && strings.Contains(err.Error(), malformedReplySecret) {
						t.Errorf("%s() error = %.200q, want it without the reply's text", callName, err)
					}
					if n := requests.Load(); n != 0 {
						t.Errorf("the expired document's userinfo endpoint got %d requests, want none", n)
					}
				})
			})
		}
	}
}

// clientFunc is an HTTPClient made of a function.
type clientFunc func(*http.Request) (*http.Response, error)

func (f clientFunc) Do(req *http.Request) (*http.Response, error) { return f(req) }

// TestDiscoveryExpiredCache_StatusBeforeAConnectionFailure covers a discovery
// request whose newest reply was status before a failure of the connection
// ended it. The expired document stands in after no reply, a 5xx and a
// redirect that was followed; a 429, another 4xx and a status from 600 to 999
// reach the caller.
func TestDiscoveryExpiredCache_StatusBeforeAConnectionFailure(t *testing.T) {
	const issuer = "http://provider.test"
	for status, wantUsed := range map[int]bool{
		0: true, 302: true, 500: true, 503: true, 599: true,
		404: false, 429: false, 600: false, 999: false,
	} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			failure := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
			dc := newDiscoveryClient(clientFunc(func(req *http.Request) (*http.Response, error) {
				if status != 0 {
					recordReply(req.Context(), status, "status "+strconv.Itoa(status))
				}
				if status >= 300 && status <= 399 {
					recordFollowed(req.Context()) // the redirect's target failed
				}
				return nil, failure
			}), &OIDCConfig{Enabled: true})
			expired := &OIDCDiscoveryConfig{
				Issuer:                           issuer,
				AuthorizationEndpoint:            issuer + "/authorize",
				TokenEndpoint:                    issuer + "/token",
				JWKSUri:                          issuer + "/jwks",
				ResponseTypesSupported:           []string{"code"},
				SubjectTypesSupported:            []string{"public"},
				IDTokenSigningAlgValuesSupported: []string{"RS256"},
				FetchedAt:                        time.Now().Add(-48 * time.Hour),
			}
			if err := dc.SetDiscovery(expired); err != nil {
				t.Fatalf("SetDiscovery() failed: %v", err)
			}

			doc, err := dc.getDiscovery(context.Background(), issuer)
			if wantUsed {
				if err != nil || doc != expired {
					t.Errorf("getDiscovery() = %v, %v, want the expired document", doc, err)
				}
				return
			}
			if !errors.Is(err, ErrOIDCDiscoveryFailed) || !errors.Is(err, failure) {
				t.Errorf("getDiscovery() = %v, %v, want ErrOIDCDiscoveryFailed and the failure", doc, err)
			}
		})
	}
}

// TestDiscoveryExpiredCache_ReplyAtTheDeadline covers a discovery request that
// ends at the client's own timeout while the cached document has expired,
// through GetUserInfo and ValidateIDToken. A reply that is not valid HTTP,
// also one the transport returns just after the deadline, refuses the request
// and the expired endpoints get no request. The errors that the transport
// returns for the timeout itself let the expired document stand in, and a
// caller's own canceled context stays the caller's error.
func TestDiscoveryExpiredCache_ReplyAtTheDeadline(t *testing.T) {
	afterTheDeadline := func(err error) func(*http.Request, context.CancelFunc) error {
		return func(req *http.Request, _ context.CancelFunc) error {
			<-req.Context().Done()
			time.Sleep(time.Millisecond) // the deadline has passed
			return err
		}
	}
	cases := map[string]struct {
		fail     func(req *http.Request, cancel context.CancelFunc) error
		wantUsed bool
		want     error
	}{
		"a malformed reply just after the deadline":     {fail: afterTheDeadline(errors.New("malformed HTTP response " + malformedReplySecret)), want: ErrOIDCDiscoveryFailed},
		"the deadline of the context":                   {fail: afterTheDeadline(context.DeadlineExceeded), wantUsed: true},
		"the closed Cancel channel":                     {fail: afterTheDeadline(errors.New(requestCanceledText)), wantUsed: true},
		"the closed Cancel channel before a connection": {fail: afterTheDeadline(errors.New(canceledWaitingForConnText)), wantUsed: true},
		"the caller's cancel": {fail: func(req *http.Request, cancel context.CancelFunc) error {
			cancel()
			return context.Cause(req.Context())
		}, want: context.Canceled},
	}
	calls := map[string]func(ctx context.Context, t *testing.T, auth *Authenticator, issuer string) error{
		"GetUserInfo": func(ctx context.Context, t *testing.T, auth *Authenticator, _ string) error {
			_, err := auth.GetUserInfo(ctx, sealedForTest(t, "access-token-9c4a"))
			return err
		},
		"ValidateIDToken": func(ctx context.Context, t *testing.T, auth *Authenticator, issuer string) error {
			idToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": issuer, "sub": "u"}).SignedString([]byte("test-key-for-hs256-at-least-32-bytes"))
			if err != nil {
				t.Fatalf("signing the ID token: %v", err)
			}
			_, err = auth.ValidateIDToken(ctx, sealedForTest(t, idToken), "", nil)
			return err
		},
	}
	const issuer = "http://provider.test"
	for callName, call := range calls {
		for name, tt := range cases {
			t.Run(callName+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					var requests atomic.Int32
					auth := authenticatorFor(t, issuer, time.Second)
					client := auth.discoveryClient.httpClient.(*defaultHTTPClient)
					client.client.Transport.(*retryTransport).base = roundTripFunc(func(req *http.Request) (*http.Response, error) {
						switch req.URL.Path {
						case "/.well-known/openid-configuration":
							return nil, tt.fail(req, cancel)
						case "/userinfo":
							requests.Add(1)
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     http.Header{"Content-Type": {"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"sub":"u"}`)),
								Request:    req,
							}, nil
						}
						return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: req}, nil
					})
					expiredDiscovery(t, auth, issuer, issuer+"/userinfo")

					err := call(ctx, t, auth, issuer)
					if tt.wantUsed {
						if errors.Is(err, ErrOIDCDiscoveryFailed) {
							t.Errorf("%s() error = %v, want the expired document used", callName, err)
						}
						if callName == "GetUserInfo" && requests.Load() != 1 {
							t.Errorf("the expired document's userinfo endpoint got %d requests, want 1", requests.Load())
						}
						return
					}
					if !errors.Is(err, tt.want) {
						t.Errorf("%s() error = %v, want %v", callName, err, tt.want)
					}
					if n := requests.Load(); n != 0 {
						t.Errorf("the expired document's userinfo endpoint got %d requests, want none", n)
					}
				})
			})
		}
	}
}

func TestBuildDiscoveryURL(t *testing.T) {
	tests := []struct {
		name   string
		issuer string
		want   string
	}{
		{
			name:   "standard issuer",
			issuer: "https://example.com",
			want:   "https://example.com/.well-known/openid-configuration",
		},
		{
			name:   "issuer with trailing slash",
			issuer: "https://example.com/",
			want:   "https://example.com/.well-known/openid-configuration",
		},
		{
			name:   "issuer with path",
			issuer: "https://example.com/oauth",
			want:   "https://example.com/oauth/.well-known/openid-configuration",
		},
		{
			name:   "issuer with whitespace",
			issuer: "  https://example.com  ",
			want:   "https://example.com/.well-known/openid-configuration",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildDiscoveryURL(tt.issuer)
			if got != tt.want {
				t.Errorf("buildDiscoveryURL() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestDiscoveryClient_RefreshDiscovery(t *testing.T) {
	validDoc := &OIDCDiscoveryConfig{
		Issuer:                           "https://example.com",
		AuthorizationEndpoint:            "https://example.com/authorize",
		TokenEndpoint:                    "https://example.com/token",
		JWKSUri:                          "https://example.com/jwks",
		ResponseTypesSupported:           []string{"code"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
	}

	t.Run("refreshes cached discovery", func(t *testing.T) {
		callCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callCount++
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(validDoc)
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})

		// Initial fetch
		_, err := dc.getDiscovery(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("getDiscovery() error = %v", err)
		}

		// Force refresh
		err = dc.RefreshDiscovery(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("RefreshDiscovery() error = %v", err)
		}

		if callCount != 2 {
			t.Errorf("RefreshDiscovery() made %d HTTP calls, want 2", callCount)
		}
	})

	t.Run("validates refreshed document", func(t *testing.T) {
		invalidDoc := &OIDCDiscoveryConfig{
			Issuer: "https://example.com",
		}

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(invalidDoc)
		}))
		defer server.Close()

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})

		err := dc.RefreshDiscovery(context.Background(), server.URL)
		if err == nil {
			t.Error("RefreshDiscovery() should error on invalid document")
		}
	})
}

func TestDiscoveryClient_SetDiscovery(t *testing.T) {
	validDoc := &OIDCDiscoveryConfig{
		Issuer:                           "https://example.com",
		AuthorizationEndpoint:            "https://example.com/authorize",
		TokenEndpoint:                    "https://example.com/token",
		JWKSUri:                          "https://example.com/jwks",
		ResponseTypesSupported:           []string{"code"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
	}

	t.Run("sets valid discovery document", func(t *testing.T) {
		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})

		err := dc.SetDiscovery(validDoc)
		if err != nil {
			t.Fatalf("SetDiscovery() error = %v", err)
		}

		cached := dc.GetCachedDiscovery()
		if cached != validDoc {
			t.Error("SetDiscovery() did not set document correctly")
		}
	})

	t.Run("rejects invalid discovery document", func(t *testing.T) {
		invalidDoc := &OIDCDiscoveryConfig{
			Issuer: "https://example.com",
		}

		dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})

		err := dc.SetDiscovery(invalidDoc)
		if err == nil {
			t.Error("SetDiscovery() should error on invalid document")
		}
	})
}

func TestDiscoveryClient_GetCachedDiscovery(t *testing.T) {
	dc := newDiscoveryClient(http.DefaultClient, &OIDCConfig{})

	t.Run("returns nil when no cache", func(t *testing.T) {
		cached := dc.GetCachedDiscovery()
		if cached != nil {
			t.Error("GetCachedDiscovery() should return nil when no cache")
		}
	})

	t.Run("returns cached document", func(t *testing.T) {
		validDoc := &OIDCDiscoveryConfig{
			Issuer:                           "https://example.com",
			AuthorizationEndpoint:            "https://example.com/authorize",
			TokenEndpoint:                    "https://example.com/token",
			JWKSUri:                          "https://example.com/jwks",
			ResponseTypesSupported:           []string{"code"},
			SubjectTypesSupported:            []string{"public"},
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
		}

		dc.SetDiscovery(validDoc)

		cached := dc.GetCachedDiscovery()
		if cached != validDoc {
			t.Error("GetCachedDiscovery() did not return cached document")
		}
	})
}
