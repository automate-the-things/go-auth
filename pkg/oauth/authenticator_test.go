package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestNewAuthenticator_Success(t *testing.T) {
	// Create a mock JWKS server
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	if auth == nil {
		t.Fatal("Expected non-nil authenticator")
	}

	if auth.config != config {
		t.Error("Config not set correctly")
	}

	if auth.validator == nil {
		t.Error("Expected validator to be initialized")
	}

	if auth.cache == nil {
		t.Error("Expected cache to be initialized")
	}
}

func TestNewAuthenticator_InvalidConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		{
			name:    "nil config",
			config:  nil,
			wantErr: true,
		},
		{
			name: "missing client ID",
			config: &Config{
				Provider: Google(),
				Flow:     FlowTokenValidation,
			},
			wantErr: true,
		},
		{
			name: "invalid flow",
			config: &Config{
				Provider: Google(),
				ClientID: "test-client",
				Flow:     "invalid",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := NewAuthenticator(tt.config)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewAuthenticator() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && auth == nil {
				t.Error("Expected non-nil authenticator")
			}
		})
	}
}

// discoveryStallAuthenticator returns an Authenticator whose OIDC discovery
// endpoint holds every request until its context ends, and a channel that
// receives one value per discovery request. The server's URL is the issuer.
func discoveryStallAuthenticator(t *testing.T) (*Authenticator, <-chan struct{}, string) {
	t.Helper()
	arrived := make(chan struct{}, 8)
	auth, issuer := discoveryAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	})
	return auth, arrived, issuer
}

// discoveryAuthenticator returns an Authenticator whose OIDC discovery
// endpoint is served by discovery, and the server's URL, which is the issuer.
func discoveryAuthenticator(t *testing.T, discovery http.HandlerFunc) (*Authenticator, string) {
	t.Helper()
	server := httptest.NewServer(discoveryOnly(discovery))
	t.Cleanup(server.Close)
	return authenticatorFor(t, server.URL, 0), server.URL
}

// discoveryOnly serves the discovery endpoint with discovery and answers 404
// at every other path.
func discoveryOnly(discovery http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", discovery)
	return mux
}

// authenticatorFor returns an Authenticator whose provider is at issuer, with
// timeout as the HTTP client's own timeout; 0 keeps the default.
func authenticatorFor(t *testing.T, issuer string, timeout time.Duration) *Authenticator {
	t.Helper()
	provider, err := CustomProvider(ProviderConfig{
		ProviderName:          "stall",
		TokenEndpoint:         issuer + "/token",
		IntrospectionEndpoint: issuer + "/introspect",
		IssuerURL:             issuer,
	})
	if err != nil {
		t.Fatalf("CustomProvider() failed: %v", err)
	}
	auth, err := NewAuthenticator(&Config{
		Provider:     provider,
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Timeout:      timeout,
		Validation: TokenValidationConfig{
			Method:           ValidationIntrospection,
			IntrospectionURL: issuer + "/introspect",
			Issuer:           issuer,
		},
		OIDC: &OIDCConfig{Enabled: true, UserInfo: UserInfoConfig{Enabled: true}},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	t.Cleanup(func() { auth.Close() })
	return auth
}

// TestDiscoveryIncompleteDocument covers a discovery reply with status 200
// that decodes but lacks a required member: the public calls that need
// discovery keep ErrOIDCInvalidDiscovery and the status.
func TestDiscoveryIncompleteDocument(t *testing.T) {
	calls := map[string]struct {
		call     func(ctx context.Context, auth *Authenticator, issuer string) error
		sentinel error
	}{
		"GetUserInfo": {func(ctx context.Context, auth *Authenticator, _ string) error {
			_, err := auth.GetUserInfo(ctx, sealedForTest(t, "access-token"))
			return err
		}, ErrOIDCUserInfoFailed},
		"ValidateIDToken": {func(ctx context.Context, auth *Authenticator, issuer string) error {
			idToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": issuer, "sub": "u"}).SignedString([]byte("test-key-for-hs256-at-least-32-bytes"))
			if err != nil {
				t.Fatalf("signing the ID token: %v", err)
			}
			_, err = auth.ValidateIDToken(ctx, sealedForTest(t, idToken), "", nil)
			return err
		}, ErrOIDCDiscoveryFailed},
	}
	for name, c := range calls {
		t.Run(name, func(t *testing.T) {
			auth, issuer := discoveryAuthenticator(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				// No jwks_uri.
				fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":"%[1]s/a","token_endpoint":"%[1]s/t","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`, "http://"+r.Host)
			})
			err := c.call(context.Background(), auth, issuer)
			if !errors.Is(err, c.sentinel) || !errors.Is(err, ErrOIDCInvalidDiscovery) || err == nil || !strings.HasSuffix(err.Error(), "oauth: invalid oidc discovery document: status 200") {
				t.Errorf("%s() error = %v, want %v and ErrOIDCInvalidDiscovery with status 200", name, err, c.sentinel)
			}
		})
	}
}

// replySequence answers the nth request with the nth handler, and every
// later one with the last. The HTTP transport may itself send a request again
// on a new connection after a hang-up, so a hang-up should come last.
func replySequence(steps ...http.HandlerFunc) http.HandlerFunc {
	var mu sync.Mutex
	n := 0
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		step := steps[min(n, len(steps)-1)]
		n++
		mu.Unlock()
		step(w, r)
	}
}

// statusReply answers with status and a JSON body.
func statusReply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}
}

// hangUp closes the connection without a reply: a network failure.
func hangUp(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("Hijack() failed: %v", err)
			return
		}
		conn.Close()
	}
}

// stallUntil answers no request: it holds each until the request or the test
// ends, the latter when done is closed.
func stallUntil(done <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}
}

// stallBody sends status and the start of a JSON body, then holds the rest
// until the request or the test ends, the latter when done is closed.
func stallBody(status int, done <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(`{"error":"temporarily_unavailable",`))
		w.(http.Flusher).Flush()
		stallUntil(done)(w, r)
	}
}

// bubbleTimeout is the HTTP client's own timeout in tests that run in a
// synctest bubble. The bubble's clock moves only while every goroutine waits,
// so the timeout ends a stall and never work that is still being done.
const bubbleTimeout = 10 * time.Second

// baseTransport returns the net/http transport of client, a default client.
func baseTransport(client HTTPClient) *http.Transport {
	return client.(*defaultHTTPClient).client.Transport.(*retryTransport).base.(*http.Transport)
}

// connectInMemory makes client, a default client, reach server, which
// httptest.NewTestServer made, at every address. A bubble needs it: its clock
// stands still while a goroutine waits for a real socket. When the test ends,
// and before the server's Close, it closes the client's idle connections: the
// server closes only those of its own client, and a connection still open at
// the end of the bubble makes synctest panic.
func connectInMemory(t *testing.T, client HTTPClient, server *httptest.Server) {
	t.Helper()
	transport := baseTransport(client)
	// The dial gets the request's host only without a proxy, which the default
	// transport would take from HTTP_PROXY or HTTPS_PROXY.
	transport.Proxy = nil
	transport.DialContext = server.Client().Transport.(*http.Transport).DialContext
	t.Cleanup(transport.CloseIdleConnections)
}

// bubbleDiscovery returns, for a test in a synctest bubble, an Authenticator
// whose HTTP client has bubbleTimeout and whose provider is in memory, and its
// issuer. The discovery replies are steps, given a channel that is closed when
// the test ends, and userInfo answers at the issuer's /userinfo. The channel is
// closed before the server is, so that no stalled handler outlives the test.
func bubbleDiscovery(t *testing.T, steps func(done <-chan struct{}) []http.HandlerFunc, userInfo http.HandlerFunc) (*Authenticator, string) {
	t.Helper()
	done := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", replySequence(steps(done)...))
	mux.HandleFunc("/userinfo", userInfo)
	server := httptest.NewTestServer(t, mux)
	t.Cleanup(func() { close(done) }) // runs before the server's Close
	const issuer = "http://127.0.0.1"
	auth := authenticatorFor(t, issuer, bubbleTimeout)
	connectInMemory(t, auth.discoveryClient.httpClient, server)
	return auth, issuer
}

// expiredDiscovery caches an expired discovery document for issuer whose
// userinfo endpoint is userInfo.
func expiredDiscovery(t *testing.T, auth *Authenticator, issuer, userInfo string) {
	t.Helper()
	if err := auth.discoveryClient.SetDiscovery(&OIDCDiscoveryConfig{
		Issuer:                           issuer,
		AuthorizationEndpoint:            issuer + "/authorize",
		TokenEndpoint:                    issuer + "/token",
		UserInfoEndpoint:                 userInfo,
		JWKSUri:                          issuer + "/jwks",
		ResponseTypesSupported:           []string{"code"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
		FetchedAt:                        time.Now().Add(-48 * time.Hour),
	}); err != nil {
		t.Fatalf("SetDiscovery() failed: %v", err)
	}
}

// TestDiscoveryExpiredCache covers a discovery fetch that fails while the
// cached document has expired. An explicit provider error, a 4xx as the
// newest reply before network failures, an oversized, undecodable or invalid
// document and an ended context reach the callers of GetUserInfo and
// ValidateIDToken, and the expired document's userinfo endpoint gets no
// request; a network
// failure and a 5xx, also as the newest reply before network failures, still
// fall back to the stale document.
func TestDiscoveryExpiredCache(t *testing.T) {
	calls := map[string]struct {
		call     func(ctx context.Context, auth *Authenticator, issuer string) error
		sentinel error
	}{
		"GetUserInfo": {func(ctx context.Context, auth *Authenticator, _ string) error {
			_, err := auth.GetUserInfo(ctx, sealedForTest(t, "access-token"))
			return err
		}, ErrOIDCUserInfoFailed},
		"ValidateIDToken": {func(ctx context.Context, auth *Authenticator, issuer string) error {
			idToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": issuer, "sub": "u"}).SignedString([]byte("test-key-for-hs256-at-least-32-bytes"))
			if err != nil {
				t.Fatalf("signing the ID token: %v", err)
			}
			_, err = auth.ValidateIDToken(ctx, sealedForTest(t, idToken), "", nil)
			return err
		}, ErrOIDCDiscoveryFailed},
	}
	reply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			w.Write([]byte(body))
		}
	}
	stall := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	cases := map[string]struct {
		discovery http.HandlerFunc
		// sequence, when set, stands for discovery: its replies in order.
		sequence []http.HandlerFunc
		context  func() (context.Context, context.CancelFunc)
		// want is nil when the stale document is used.
		want     []error
		wantText string
	}{
		"error in a 200 reply": {discovery: reply(http.StatusOK, `{"error":"temporarily_unavailable"}`),
			want: []error{ErrOIDCDiscoveryFailed}, wantText: "oauth: oidc discovery failed: status 200: temporarily_unavailable"},
		"400 reply": {discovery: reply(http.StatusBadRequest, `{"error":"invalid_request"}`),
			want: []error{ErrOIDCDiscoveryFailed}, wantText: "oauth: oidc discovery failed: status 400: invalid_request"},
		"canceled": {discovery: stall, context: func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(50*time.Millisecond, cancel)
			return ctx, cancel
		}, want: []error{ErrOIDCDiscoveryFailed, context.Canceled}},
		"deadline": {discovery: stall, context: func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 50*time.Millisecond)
		}, want: []error{ErrOIDCDiscoveryFailed, context.DeadlineExceeded}},
		"503 reply": {discovery: reply(http.StatusServiceUnavailable, `{"error":"server_error"}`)},
		"429 then network failures": {sequence: []http.HandlerFunc{statusReply(http.StatusTooManyRequests, `{"error":"temporarily_unavailable"}`), hangUp(t)},
			want: []error{ErrOIDCDiscoveryFailed}},
		"503 then network failures": {sequence: []http.HandlerFunc{statusReply(http.StatusServiceUnavailable, `{"error":"server_error"}`), hangUp(t)}},
		"429, 503, then network failures": {sequence: []http.HandlerFunc{
			statusReply(http.StatusTooManyRequests, `{"error":"temporarily_unavailable"}`),
			statusReply(http.StatusServiceUnavailable, `{"error":"server_error"}`), hangUp(t)}},
		"503, 429, then network failures": {sequence: []http.HandlerFunc{
			statusReply(http.StatusServiceUnavailable, `{"error":"server_error"}`),
			statusReply(http.StatusTooManyRequests, `{"error":"temporarily_unavailable"}`), hangUp(t)},
			want: []error{ErrOIDCDiscoveryFailed}},
		"200 reply with malformed JSON": {discovery: statusReply(http.StatusOK, `{"issuer":`),
			want: []error{ErrOIDCDiscoveryFailed, errUndecodableReply}},
		"200 reply without jwks_uri": {discovery: func(w http.ResponseWriter, r *http.Request) {
			issuer := "http://" + r.Host
			statusReply(http.StatusOK, `{"issuer":"`+issuer+`","authorization_endpoint":"`+issuer+`/authorize",`+
				`"token_endpoint":"`+issuer+`/token","response_types_supported":["code"],`+
				`"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`)(w, r)
		}, want: []error{ErrOIDCInvalidDiscovery}}, // ValidateIDToken adds ErrOIDCDiscoveryFailed
		"oversized 200 reply": {discovery: statusReply(http.StatusOK, `{"pad":"`+strings.Repeat("a", maxReply)+`"}`),
			want: []error{ErrOIDCDiscoveryFailed, errReplyTooLarge}},
		"network failure": {discovery: func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("Hijack() failed: %v", err)
				return
			}
			conn.Close()
		}},
	}
	for callName, c := range calls {
		for name, tt := range cases {
			t.Run(callName+"/"+name, func(t *testing.T) {
				discovery := tt.discovery
				if tt.sequence != nil {
					discovery = replySequence(tt.sequence...) // one count per subtest
				}
				var requests atomic.Int32
				userInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					statusReply(http.StatusOK, `{"sub":"u"}`)(w, r)
				}))
				defer userInfo.Close()
				auth, issuer := discoveryAuthenticator(t, discovery)
				expiredDiscovery(t, auth, issuer, userInfo.URL)
				ctx, cancel := context.Background(), context.CancelFunc(func() {})
				if tt.context != nil {
					ctx, cancel = tt.context()
				}
				defer cancel()

				err := c.call(ctx, auth, issuer)
				if tt.want == nil {
					// The stale document is used, so the call fails later,
					// never on discovery.
					if errors.Is(err, ErrOIDCDiscoveryFailed) {
						t.Errorf("%s() error = %v, want the stale document used", callName, err)
					}
					return
				}
				for _, want := range append(tt.want, c.sentinel) {
					if !errors.Is(err, want) {
						t.Errorf("%s() error = %v, want %v reachable", callName, err, want)
					}
				}
				if tt.wantText != "" && (err == nil || !strings.HasSuffix(err.Error(), tt.wantText)) {
					t.Errorf("%s() error = %v, want it to end with %q", callName, err, tt.wantText)
				}
				if n := requests.Load(); n != 0 {
					t.Errorf("the expired document's userinfo endpoint got %d requests, want none", n)
				}
			})
		}
	}
}

// TestDiscoveryExpiredCache_ClientTimeout covers a discovery fetch that the
// HTTP client's own timeout ends while the cached document has expired, with
// the real default client. net/http then replaces the transport's error with
// one that keeps only its text, yet a 4xx as the newest reply, also one whose
// body stalls, still reaches the caller; after a 503, or with no reply at
// all, the expired document is used.
func TestDiscoveryExpiredCache_ClientTimeout(t *testing.T) {
	calls := map[string]func(ctx context.Context, auth *Authenticator, issuer string) error{
		"GetUserInfo": func(ctx context.Context, auth *Authenticator, _ string) error {
			_, err := auth.GetUserInfo(ctx, sealedForTest(t, "access-token"))
			return err
		},
		"ValidateIDToken": func(ctx context.Context, auth *Authenticator, issuer string) error {
			idToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": issuer, "sub": "u"}).SignedString([]byte("test-key-for-hs256-at-least-32-bytes"))
			if err != nil {
				t.Fatalf("signing the ID token: %v", err)
			}
			_, err = auth.ValidateIDToken(ctx, sealedForTest(t, idToken), "", nil)
			return err
		},
	}
	cases := map[string]struct {
		steps    func(done <-chan struct{}) []http.HandlerFunc
		wantUsed bool
	}{
		"429 then a stalled retry": {steps: func(done <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{statusReply(http.StatusTooManyRequests, `{"error":"temporarily_unavailable"}`), stallUntil(done)}
		}},
		"429 whose body stalls": {steps: func(done <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{stallBody(http.StatusTooManyRequests, done)}
		}},
		"503 then a stalled retry": {steps: func(done <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{statusReply(http.StatusServiceUnavailable, `{"error":"server_error"}`), stallUntil(done)}
		}, wantUsed: true},
		"a stall with no earlier reply": {steps: func(done <-chan struct{}) []http.HandlerFunc {
			return []http.HandlerFunc{stallUntil(done)}
		}, wantUsed: true},
	}
	for callName, call := range calls {
		for name, tt := range cases {
			t.Run(callName+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					auth, issuer := bubbleDiscovery(t, tt.steps, http.NotFound)
					expiredDiscovery(t, auth, issuer, issuer+"/userinfo")

					err := call(context.Background(), auth, issuer)
					if tt.wantUsed {
						// The stale document is used, so the call fails later,
						// never on discovery.
						if errors.Is(err, ErrOIDCDiscoveryFailed) {
							t.Errorf("%s() error = %v, want the stale document used", callName, err)
						}
						return
					}
					// Whether net/http rewrites the error into its timeout text
					// races between the client's timer and the request's
					// deadline, so only the outcome is checked.
					if !errors.Is(err, ErrOIDCDiscoveryFailed) {
						t.Errorf("%s() error = %v, want ErrOIDCDiscoveryFailed", callName, err)
					}
				})
			})
		}
	}
}

// TestDiscoveryExpiredCache_NoBearerAfterA4xx checks that GetUserInfo, when
// discovery gets a 429 and then network failures or a retry that stalls until
// the HTTP client's own timeout, sends no request with the bearer token to the
// userinfo endpoint of the expired document. After a 503 the expired document
// is used, which shows that the recorder sees such a request.
func TestDiscoveryExpiredCache_NoBearerAfterA4xx(t *testing.T) {
	for name, tt := range map[string]struct {
		status   int
		stall    bool // the retry stalls until the HTTP client's timeout
		wantUsed bool
	}{
		"429 then network failures": {status: http.StatusTooManyRequests},
		"503 then network failures": {status: http.StatusServiceUnavailable, wantUsed: true},
		"429 then a stalled retry":  {status: http.StatusTooManyRequests, stall: true},
		"503 then a stalled retry":  {status: http.StatusServiceUnavailable, stall: true, wantUsed: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				var bearers []string
				userInfo := func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					bearers = append(bearers, r.Header.Get("Authorization"))
					mu.Unlock()
					statusReply(http.StatusOK, `{"sub":"u"}`)(w, r)
				}

				first := statusReply(tt.status, `{"error":"temporarily_unavailable"}`)
				auth, issuer := bubbleDiscovery(t, func(done <-chan struct{}) []http.HandlerFunc {
					if tt.stall {
						return []http.HandlerFunc{first, stallUntil(done)}
					}
					return []http.HandlerFunc{first, hangUp(t)}
				}, userInfo)
				expiredDiscovery(t, auth, issuer, issuer+"/userinfo")

				_, err := auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token-5e1d"))
				mu.Lock()
				defer mu.Unlock()
				if !tt.wantUsed {
					if !errors.Is(err, ErrOIDCDiscoveryFailed) {
						t.Errorf("GetUserInfo() error = %v, want ErrOIDCDiscoveryFailed", err)
					}
					if len(bearers) != 0 {
						t.Errorf("the expired document's userinfo endpoint got %d requests, want none", len(bearers))
					}
					return
				}
				if err != nil {
					t.Errorf("GetUserInfo() error = %v, want the expired document used", err)
				}
				if len(bearers) != 1 || bearers[0] != "Bearer access-token-5e1d" {
					t.Errorf("the expired document's userinfo endpoint got %q, want one request with the bearer token", bearers)
				}
			})
		})
	}
}

// TestDiscoveryContextEnd covers a context that ends while the discovery
// document is fetched: the public calls that need discovery keep the context
// error and ErrOIDCDiscoveryFailed reachable.
func TestDiscoveryContextEnd(t *testing.T) {
	calls := map[string]struct {
		call     func(ctx context.Context, auth *Authenticator, issuer string) error
		sentinel error
	}{
		"GetUserInfo": {func(ctx context.Context, auth *Authenticator, _ string) error {
			_, err := auth.GetUserInfo(ctx, sealedForTest(t, "access-token"))
			return err
		}, ErrOIDCUserInfoFailed},
		"ValidateIDToken": {func(ctx context.Context, auth *Authenticator, issuer string) error {
			idToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": issuer, "sub": "u"}).SignedString([]byte("test-key-for-hs256-at-least-32-bytes"))
			if err != nil {
				t.Fatalf("signing the ID token: %v", err)
			}
			_, err = auth.ValidateIDToken(ctx, sealedForTest(t, idToken), "", nil)
			return err
		}, ErrOIDCDiscoveryFailed},
	}
	for name, c := range calls {
		t.Run(name+"/canceled", func(t *testing.T) {
			auth, arrived, issuer := discoveryStallAuthenticator(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				<-arrived
				cancel()
			}()
			err := c.call(ctx, auth, issuer)
			if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrOIDCDiscoveryFailed) || !errors.Is(err, c.sentinel) {
				t.Errorf("%s() error = %v, want context.Canceled, ErrOIDCDiscoveryFailed and %v", name, err, c.sentinel)
			}
		})
		t.Run(name+"/deadline", func(t *testing.T) {
			auth, _, issuer := discoveryStallAuthenticator(t)
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			err := c.call(ctx, auth, issuer)
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrOIDCDiscoveryFailed) || !errors.Is(err, c.sentinel) {
				t.Errorf("%s() error = %v, want context.DeadlineExceeded, ErrOIDCDiscoveryFailed and %v", name, err, c.sentinel)
			}
		})
	}
}

func TestValidateToken_Success(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation: TokenValidationConfig{
			Method:   ValidationJWT,
			JWKSURL:  jwksServer.URL,
			Issuer:   "https://accounts.google.com",
			Audience: "test-client",
		},
		Cache: CacheConfig{
			Enabled: true,
			MaxSize: 100,
			TTL:     5 * time.Minute,
		},
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	defer auth.Close()

	// Generate a valid JWT
	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub":   "user123",
		"iss":   "https://accounts.google.com",
		"aud":   "test-client",
		"exp":   time.Now().Add(1 * time.Hour).Unix(),
		"iat":   time.Now().Unix(),
		"email": "test@example.com",
		"name":  "Test User",
	})

	ctx := context.Background()
	claims, err := auth.ValidateToken(ctx, sealedForTest(t, token))
	if err != nil {
		t.Fatalf("ValidateToken() failed: %v", err)
	}

	if claims.Subject != "user123" {
		t.Errorf("Expected subject 'user123', got '%s'", claims.Subject)
	}

	if claims.Email != "test@example.com" {
		t.Errorf("Expected email 'test@example.com', got '%s'", claims.Email)
	}

	// Second call should hit cache
	claims2, err := auth.ValidateToken(ctx, sealedForTest(t, token))
	if err != nil {
		t.Fatalf("ValidateToken() second call failed: %v", err)
	}

	if claims2.Subject != claims.Subject {
		t.Error("Cached claims don't match")
	}
}

func TestValidateToken_InvalidToken(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	defer auth.Close()

	tests := []struct {
		name    string
		token   string
		wantErr error
	}{
		{
			name:    "empty token",
			token:   "",
			wantErr: ErrMissingToken,
		},
		{
			name:    "malformed token",
			token:   "invalid.token.string",
			wantErr: ErrInvalidToken,
		},
		{
			name:    "expired token",
			token:   createTestJWT(t, privateKey, jwt.MapClaims{"exp": time.Now().Add(-1 * time.Hour).Unix()}),
			wantErr: ErrExpiredToken,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := auth.ValidateToken(context.Background(), sealedForTest(t, tt.token))
			if err == nil {
				t.Error("Expected error, got nil")
			}
			if tt.wantErr != nil && err != tt.wantErr && !containsError(err, tt.wantErr) {
				t.Errorf("Expected error containing %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestAuthenticatePassword_WrongFlow(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowClientCredentials,
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	_, err = auth.AuthenticatePassword(context.Background(), "testuser", sealedForTest(t, "testpass"))
	if err == nil {
		t.Error("Expected error for wrong flow")
	}
	if !containsError(err, ErrFlowNotSupported) {
		t.Errorf("Expected ErrFlowNotSupported, got %v", err)
	}
}

func TestAuthenticateClientCredentials_WrongFlow(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowPassword,
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	_, err = auth.AuthenticateClientCredentials(context.Background())
	if err == nil {
		t.Error("Expected error for wrong flow")
	}
	if !containsError(err, ErrFlowNotSupported) {
		t.Errorf("Expected ErrFlowNotSupported, got %v", err)
	}
}

func TestExchangeAuthorizationCode_WrongFlow(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowPassword,
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	_, err = auth.ExchangeAuthorizationCode(context.Background(), "code")
	if err == nil {
		t.Error("Expected error for wrong flow")
	}
	if !containsError(err, ErrFlowNotSupported) {
		t.Errorf("Expected ErrFlowNotSupported, got %v", err)
	}
}

func TestBuildAuthURL_WithPKCE(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowAuthorizationCode,
		RedirectURL:  "http://localhost:8080/callback",
		Scopes:       []string{"openid", "profile", "email"},
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	authURL, verifier, err := auth.BuildAuthURLPKCE("random-state", nil)
	if err != nil {
		t.Fatalf("BuildAuthURLPKCE() failed: %v", err)
	}
	defer verifier.Destroy()

	if authURL == "" {
		t.Error("Expected non-empty auth URL")
	}

	if verifier.Size() == 0 {
		t.Error("Expected non-empty code verifier")
	}

	// Verify URL contains required parameters
	if !contains(authURL, "client_id=test-client") {
		t.Error("Auth URL missing client_id")
	}

	if !contains(authURL, "state=random-state") {
		t.Error("Auth URL missing state")
	}

	if !contains(authURL, "code_challenge=") {
		t.Error("Auth URL missing code_challenge")
	}

	if !contains(authURL, "code_challenge_method=S256") {
		t.Error("Auth URL missing code_challenge_method")
	}
}

func TestBuildAuthURL_WithoutPKCE(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowAuthorizationCode,
		RedirectURL:  "http://localhost:8080/callback",
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	authURL, err := auth.BuildAuthURL("random-state", nil)
	if err != nil {
		t.Fatalf("BuildAuthURL() failed: %v", err)
	}

	if authURL == "" {
		t.Error("Expected non-empty auth URL")
	}

	if contains(authURL, "code_challenge=") {
		t.Error("Auth URL should not have code_challenge without PKCE")
	}
}

func TestBuildAuthURL_WrongFlow(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowPassword,
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	_, err = auth.BuildAuthURL("state", nil)
	if err == nil {
		t.Error("Expected error for wrong flow")
	}
	if !containsError(err, ErrFlowNotSupported) {
		t.Errorf("Expected ErrFlowNotSupported, got %v", err)
	}
}

func TestAuthenticate_DelegatesCorrectly(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation: TokenValidationConfig{
			Method:   ValidationJWT,
			JWKSURL:  jwksServer.URL,
			Issuer:   "https://accounts.google.com",
			Audience: "test-client",
		},
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	defer auth.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"iss": "https://accounts.google.com",
		"aud": "test-client",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	// Username is ignored for token validation
	sealedToken := sealedForTest(t, token)
	err = auth.Authenticate(context.Background(), "ignored", sealedToken)
	if err != nil {
		t.Errorf("Authenticate() failed: %v", err)
	}
	if !sealedToken.IsAlive() {
		t.Error("Authenticate destroyed a borrowed token")
	}
}

func TestClearCache(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
		Cache: CacheConfig{
			Enabled: true,
			MaxSize: 100,
			TTL:     5 * time.Minute,
		},
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	defer auth.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"iss": "https://accounts.google.com", // Google()'s issuer, the default
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	// Validate token to populate cache
	_, err = auth.ValidateToken(context.Background(), sealedForTest(t, token))
	if err != nil {
		t.Fatalf("ValidateToken() failed: %v", err)
	}

	// Clear cache
	auth.ClearCache()

	// Cache should be empty now - no way to verify directly without exposing internals
	// But calling again should work
	_, err = auth.ValidateToken(context.Background(), sealedForTest(t, token))
	if err != nil {
		t.Fatalf("ValidateToken() after cache clear failed: %v", err)
	}
}

func TestClose_CleansUpResources(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
		Cache: CacheConfig{
			Enabled: true,
		},
		OIDC: &OIDCConfig{
			Enabled:       true,
			ValidateNonce: true,
		},
	}

	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	err = auth.Close()
	if err != nil {
		t.Errorf("Close() failed: %v", err)
	}

	// Calling Close again should be safe
	err = auth.Close()
	if err != nil {
		t.Errorf("Second Close() failed: %v", err)
	}

	if nonce, err := auth.GenerateNonce(); !errors.Is(err, ErrOIDCNonceStoreClosed) || nonce != "" {
		t.Errorf("GenerateNonce() after Close = %q, %v, want ErrOIDCNonceStoreClosed", nonce, err)
	}
}

// TestClose_StopsTheBackgroundGoroutines identifies the goroutines an
// authenticator starts by their ID in the stack dump and by the function they
// run: the key refresh, the nonce sweep and the cache sweep. Other tests may
// leave their own goroutines, which may also end at any time, so only
// goroutines whose ID was not there before the authenticator was made count.
func TestClose_StopsTheBackgroundGoroutines(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	background := []string{"jwkset.NewStorageFromHTTP.func", "(*nonceStore).cleanupLoop(", "(*lruCache).cleanupExpired("}
	// goroutines maps the ID of every goroutine to its stack.
	goroutines := func() map[string]string {
		buf := make([]byte, 1<<20)
		for n := runtime.Stack(buf, true); ; n = runtime.Stack(buf, true) {
			if n < len(buf) {
				buf = buf[:n]
				break
			}
			buf = make([]byte, 2*len(buf))
		}
		stacks := make(map[string]string)
		for _, stack := range strings.Split(string(buf), "\n\n") {
			// Each stack starts with "goroutine <ID> [<state>...]:".
			fields := strings.Fields(stack)
			if len(fields) < 2 || fields[0] != "goroutine" {
				t.Fatalf("unexpected stack dump entry %q", stack)
			}
			stacks[fields[1]] = stack
		}
		return stacks
	}
	// poll calls done until it reports true or 5 seconds have passed: a
	// goroutine starts and ends a moment after it is told to.
	poll := func(done func() bool) bool {
		for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				return false
			}
		}
		return true
	}

	before := goroutines()
	auth, err := NewAuthenticator(&Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation:   TokenValidationConfig{Method: ValidationJWT, JWKSURL: jwksServer.URL},
		Cache:        CacheConfig{Enabled: true},
		OIDC:         &OIDCConfig{Enabled: true, ValidateNonce: true},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}

	// started maps each function to the IDs of the new goroutines that run it.
	var started map[string][]string
	if !poll(func() bool {
		started = make(map[string][]string)
		for id, stack := range goroutines() {
			if _, old := before[id]; old {
				continue
			}
			for _, name := range background {
				if strings.Contains(stack, name) {
					started[name] = append(started[name], id)
				}
			}
		}
		for _, name := range background {
			if len(started[name]) != 1 {
				return false
			}
		}
		return true
	}) {
		for _, name := range background {
			if len(started[name]) != 1 {
				t.Errorf("after NewAuthenticator: new goroutines %q run %s, want exactly one", started[name], name)
			}
		}
		auth.Close()
		return
	}

	if err := auth.Close(); err != nil {
		t.Errorf("Close() failed: %v", err)
	}
	var left []string
	if !poll(func() bool {
		left = nil
		now := goroutines()
		for _, name := range background {
			if _, alive := now[started[name][0]]; alive {
				left = append(left, name+" (goroutine "+started[name][0]+")")
			}
		}
		return len(left) == 0
	}) {
		t.Errorf("after Close: %q still run", left)
	}
}

// Helper functions

func createTestJWT(t *testing.T, privateKey *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key-id"

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("Failed to sign JWT: %v", err)
	}

	return tokenString
}

func createMockJWKSServer(t *testing.T, publicKey *rsa.PublicKey) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Create JWK representation of the public key
		jwks := map[string]interface{}{
			"keys": []map[string]interface{}{
				{
					"kty": "RSA",
					"kid": "test-key-id",
					"use": "sig",
					"alg": "RS256",
					"n":   base64EncodeUint(publicKey.N.Bytes()),
					"e":   base64EncodeUint(bigIntToBytes(int64(publicKey.E))),
				},
			},
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jwks)
	}))
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && findSubstring(s, substr)
}

func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func containsError(err, target error) bool {
	if err == nil || target == nil {
		return false
	}
	return contains(err.Error(), target.Error())
}

func base64EncodeUint(b []byte) string {
	return base64URLEncode(b)
}

func base64URLEncode(b []byte) string {
	// Remove padding
	encoded := ""
	const base64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	for len(b) > 0 {
		var chunk uint32
		chunkLen := len(b)
		if chunkLen > 3 {
			chunkLen = 3
		}

		for i := 0; i < chunkLen; i++ {
			chunk = (chunk << 8) | uint32(b[i])
		}

		if chunkLen < 3 {
			chunk <<= 8 * uint(3-chunkLen)
		}

		for i := 0; i < 4; i++ {
			if chunkLen*8 >= (i+1)*6 || i < 2 {
				encoded += string(base64URL[(chunk>>(18-6*uint(i)))&0x3F])
			}
		}

		b = b[chunkLen:]
	}

	return encoded
}

func bigIntToBytes(n int64) []byte {
	if n == 0 {
		return []byte{0}
	}

	var bytes []byte
	for n > 0 {
		bytes = append([]byte{byte(n & 0xFF)}, bytes...)
		n >>= 8
	}

	return bytes
}
