package oauth

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/golang-jwt/jwt/v5"
)

// discoveryDocument is a valid discovery document for the issuer of r.
func discoveryDocument(t *testing.T, r *http.Request) []byte {
	issuer := "http://" + r.Host
	doc, err := json.Marshal(&OIDCDiscoveryConfig{
		Issuer:                           issuer,
		AuthorizationEndpoint:            issuer + "/authorize",
		TokenEndpoint:                    issuer + "/token",
		UserInfoEndpoint:                 issuer + "/userinfo",
		JWKSUri:                          issuer + "/jwks",
		ResponseTypesSupported:           []string{"code"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
	})
	if err != nil {
		t.Errorf("json.Marshal() failed: %v", err)
	}
	return doc
}

// gzipped compresses b.
func gzipped(t *testing.T, b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Errorf("gzip Write() failed: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Errorf("gzip Close() failed: %v", err)
	}
	return buf.Bytes()
}

// gzipReply answers with status 200 and the gzip data that body makes of a
// valid discovery document.
func gzipReply(t *testing.T, body func(doc []byte) []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		w.Write(body(discoveryDocument(t, r)))
	}
}

// brokenReply sends status 200 with a Content-Length that body falls short
// of, then closes the connection.
func brokenReply(t *testing.T, encoding string, body func(doc []byte) []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data := body(discoveryDocument(t, r))
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("Hijack() failed: %v", err)
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n", encoding, len(data)+100)
		rw.Write(data)
		rw.Flush()
	}
}

// stalledReply sends status 200 and the first half of what body makes of a
// valid discovery document, then holds the rest until the request or the test
// ends.
func stalledReply(t *testing.T, encoding string, body func(doc []byte) []byte, done <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data := body(discoveryDocument(t, r))
		w.Header().Set("Content-Type", "application/json")
		if encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		w.WriteHeader(http.StatusOK)
		w.Write(data[:len(data)/2])
		w.(http.Flusher).Flush()
		stallUntil(done)(w, r)
	}
}

// gzipCases are discovery replies with status 200 for an expired cached
// document. cause is nil when the expired document is used, and otherwise
// reports whether the error keeps the decoder's cause reachable.
func gzipCases(t *testing.T) map[string]struct {
	reply func(done <-chan struct{}) http.HandlerFunc
	cause func(error) bool
} {
	plain := func(doc []byte) []byte { return doc }
	compressed := func(doc []byte) []byte { return gzipped(t, doc) }
	is := func(target error) func(error) bool {
		return func(err error) bool { return errors.Is(err, target) }
	}
	return map[string]struct {
		reply func(done <-chan struct{}) http.HandlerFunc
		cause func(error) bool
	}{
		"bad gzip header": {reply: func(<-chan struct{}) http.HandlerFunc {
			return gzipReply(t, func([]byte) []byte { return []byte("this is not gzip data") })
		}, cause: is(gzip.ErrHeader)},
		"bad gzip checksum": {reply: func(<-chan struct{}) http.HandlerFunc {
			return gzipReply(t, func(doc []byte) []byte {
				data := gzipped(t, doc)
				data[len(data)-8] ^= 0xff // the CRC-32 of the trailer
				return data
			})
		}, cause: is(gzip.ErrChecksum)},
		"corrupt deflate data": {reply: func(<-chan struct{}) http.HandlerFunc {
			return gzipReply(t, func([]byte) []byte {
				// A gzip header, then a final block of the reserved type 3.
				return []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 0x07, 0, 0, 0}
			})
		}, cause: func(err error) bool {
			var corrupt flate.CorruptInputError
			return errors.As(err, &corrupt)
		}},
		"truncated gzip stream": {reply: func(<-chan struct{}) http.HandlerFunc {
			return gzipReply(t, func(doc []byte) []byte {
				data := gzipped(t, doc)
				return data[:len(data)/2]
			})
		}, cause: is(io.ErrUnexpectedEOF)},
		"gzip reply whose connection breaks": {reply: func(<-chan struct{}) http.HandlerFunc {
			return brokenReply(t, "Content-Encoding: gzip\r\n", compressed)
		}, cause: is(io.ErrUnexpectedEOF)},
		"plain reply whose connection breaks": {reply: func(<-chan struct{}) http.HandlerFunc {
			return brokenReply(t, "", plain)
		}},
		"plain reply whose body stalls": {reply: func(done <-chan struct{}) http.HandlerFunc {
			return stalledReply(t, "", plain, done)
		}},
		"gzip reply whose body stalls": {reply: func(done <-chan struct{}) http.HandlerFunc {
			return stalledReply(t, "gzip", compressed, done)
		}},
	}
}

// TestDiscoveryExpiredCache_MalformedGzip covers a discovery reply with
// status 200 whose gzip data, which the transport decompresses, cannot be
// decoded, with the real default client: GetUserInfo and ValidateIDToken get
// ErrOIDCDiscoveryFailed and the decoder's cause, not the expired document.
// A plain body whose connection breaks, and a body that stalls until the HTTP
// client's own timeout, still count as network failures.
func TestDiscoveryExpiredCache_MalformedGzip(t *testing.T) {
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
	for callName, call := range calls {
		for name, tt := range gzipCases(t) {
			t.Run(callName+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					auth, issuer := bubbleDiscovery(t, func(done <-chan struct{}) []http.HandlerFunc {
						return []http.HandlerFunc{tt.reply(done)}
					}, http.NotFound)
					expiredDiscovery(t, auth, issuer, issuer+"/userinfo")

					err := call(context.Background(), auth, issuer)
					if tt.cause == nil {
						// The stale document is used, so the call fails later,
						// never on discovery.
						if errors.Is(err, ErrOIDCDiscoveryFailed) {
							t.Errorf("%s() error = %v, want the stale document used", callName, err)
						}
						return
					}
					if !errors.Is(err, ErrOIDCDiscoveryFailed) {
						t.Errorf("%s() error = %v, want ErrOIDCDiscoveryFailed", callName, err)
					}
					if !tt.cause(err) {
						t.Errorf("%s() error = %v, want the decoder's cause reachable", callName, err)
					}
				})
			})
		}
	}
}

// TestDiscoveryExpiredCache_NoBearerAfterMalformedGzip checks that GetUserInfo
// sends no request with the bearer token to the userinfo endpoint of the
// expired document when the newest discovery reply refuses the fetch: a bad
// gzip checksum, or a reply longer than the limit at any status, declared or
// not, also when refused connections follow it. A 5xx within the limit as the
// newest reply, one that breaks before the limit, and a followed redirect,
// whatever its length, leave the failure to the connection, and the expired
// document stands in. The discovery endpoint never gets the bearer token.
func TestDiscoveryExpiredCache_NoBearerAfterMalformedGzip(t *testing.T) {
	const serverError = `{"error":"server_error"}`
	// declaredLarge declares a length above the limit and sends only a code.
	declaredLarge := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(maxReply+1))
			w.WriteHeader(status)
			io.WriteString(w, serverError)
		}
	}
	// undeclared sends a code and n bytes of padding of unknown length, then
	// breaks the connection when broken is set.
	undeclared := func(status, n int, broken bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			io.WriteString(w, `{"error":"server_error","pad":"`+strings.Repeat("a", n)+`"}`)
			w.(http.Flusher).Flush()
			if broken {
				panic(http.ErrAbortHandler)
			}
		}
	}
	unavailable := statusReply(http.StatusServiceUnavailable, serverError)
	followed := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/.well-known/openid-configuration")
		w.WriteHeader(http.StatusFound)
		io.WriteString(w, strings.Repeat("a", maxReply+1))
	}
	cases := map[string]struct {
		steps []http.HandlerFunc
		// refuseAfter refuses every dial of the provider after that many.
		refuseAfter int
		wantUsed    bool // the expired document stands in
	}{
		"bad gzip checksum":                         {steps: []http.HandlerFunc{gzipCases(t)["bad gzip checksum"].reply(nil)}},
		"200 that declares more than the limit":     {steps: []http.HandlerFunc{declaredLarge(http.StatusOK)}},
		"200 above the limit of unknown length":     {steps: []http.HandlerFunc{undeclared(http.StatusOK, maxReply, false)}},
		"404 that declares more than the limit":     {steps: []http.HandlerFunc{declaredLarge(http.StatusNotFound)}},
		"600 that declares more than the limit":     {steps: []http.HandlerFunc{declaredLarge(600)}},
		"503 that declares more than the limit":     {steps: []http.HandlerFunc{declaredLarge(http.StatusServiceUnavailable)}},
		"503 above the limit of unknown length":     {steps: []http.HandlerFunc{undeclared(http.StatusServiceUnavailable, maxReply, false)}},
		"500 above the limit of unknown length":     {steps: []http.HandlerFunc{undeclared(http.StatusInternalServerError, maxReply, false)}},
		"429 that declares more, then refused":      {steps: []http.HandlerFunc{declaredLarge(http.StatusTooManyRequests)}, refuseAfter: 1},
		"503 that declares more, then refused":      {steps: []http.HandlerFunc{declaredLarge(http.StatusServiceUnavailable)}, refuseAfter: 1},
		"503 of unknown length above, then refused": {steps: []http.HandlerFunc{undeclared(http.StatusServiceUnavailable, maxReply, false)}, refuseAfter: 1},
		"503 that declares more, then a normal 503": {steps: []http.HandlerFunc{declaredLarge(http.StatusServiceUnavailable), unavailable}, wantUsed: true},
		"a normal 503, then one that declares more": {steps: []http.HandlerFunc{unavailable, declaredLarge(http.StatusServiceUnavailable)}},
		"503 just below the limit, then refused":    {steps: []http.HandlerFunc{undeclared(http.StatusServiceUnavailable, maxReply-64, false)}, refuseAfter: 1, wantUsed: true},
		"503 that breaks before the limit":          {steps: []http.HandlerFunc{undeclared(http.StatusServiceUnavailable, 128<<10, true)}, wantUsed: true},
		"503 with an error member, then refused":    {steps: []http.HandlerFunc{unavailable}, refuseAfter: 1, wantUsed: true},
		"a long followed redirect, then refused":    {steps: []http.HandlerFunc{followed}, refuseAfter: 1, wantUsed: true},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				userInfoRequests, discoveryBearers := 0, 0
				auth, issuer := bubbleDiscovery(t, func(<-chan struct{}) []http.HandlerFunc {
					steps := make([]http.HandlerFunc, len(tt.steps))
					for i, step := range tt.steps {
						steps[i] = func(w http.ResponseWriter, r *http.Request) {
							if r.Header.Get("Authorization") != "" {
								mu.Lock()
								discoveryBearers++
								mu.Unlock()
							}
							step(w, r)
						}
					}
					return steps
				}, func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					userInfoRequests++
					mu.Unlock()
					statusReply(http.StatusOK, `{"sub":"u"}`)(w, r)
				})
				// The expired document's userinfo endpoint is on another host,
				// which is never refused.
				transport := baseTransport(auth.discoveryClient.httpClient)
				inMemory := transport.DialContext
				var dials atomic.Int32
				transport.Proxy = nil // the dial must get the request's host
				transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr == "127.0.0.1:80" && tt.refuseAfter > 0 && int(dials.Add(1)) > tt.refuseAfter {
						return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
					}
					return inMemory(ctx, network, addr)
				}
				expiredDiscovery(t, auth, issuer, "http://userinfo.test/userinfo")

				_, err := auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token-9b2c"))
				mu.Lock()
				defer mu.Unlock()
				if discoveryBearers != 0 {
					t.Errorf("the discovery endpoint got the bearer token %d times", discoveryBearers)
				}
				if tt.wantUsed {
					if errors.Is(err, ErrOIDCDiscoveryFailed) || userInfoRequests != 1 {
						t.Errorf("GetUserInfo() error = %v with %d userinfo requests, want the expired document used once", err, userInfoRequests)
					}
					return
				}
				if !errors.Is(err, ErrOIDCDiscoveryFailed) {
					t.Errorf("GetUserInfo() error = %v, want ErrOIDCDiscoveryFailed", err)
				}
				if userInfoRequests != 0 {
					t.Errorf("the expired document's userinfo endpoint got %d requests, want none", userInfoRequests)
				}
			})
		})
	}
}

// TestDiscovery_ValidGzip checks that a valid gzip discovery document, which
// the transport decompresses, is still accepted.
func TestDiscovery_ValidGzip(t *testing.T) {
	auth, issuer := discoveryAuthenticator(t, gzipReply(t, func(doc []byte) []byte { return gzipped(t, doc) }))
	doc, err := auth.discoveryClient.fetchDiscovery(context.Background(), issuer)
	if err != nil {
		t.Fatalf("fetchDiscovery() error = %v, want the document", err)
	}
	if doc.Issuer != issuer {
		t.Errorf("fetchDiscovery() issuer = %q, want %q", doc.Issuer, issuer)
	}
}
