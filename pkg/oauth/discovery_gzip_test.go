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
	"net/http"
	"net/http/httptest"
	"sync"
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
// expired document when the discovery reply has a bad gzip checksum.
func TestDiscoveryExpiredCache_NoBearerAfterMalformedGzip(t *testing.T) {
	var mu sync.Mutex
	var bearers []string
	userInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bearers = append(bearers, r.Header.Get("Authorization"))
		mu.Unlock()
		statusReply(http.StatusOK, `{"sub":"u"}`)(w, r)
	}))
	defer userInfo.Close()

	auth, issuer := discoveryAuthenticator(t, gzipCases(t)["bad gzip checksum"].reply(nil))
	expiredDiscovery(t, auth, issuer, userInfo.URL)

	_, err := auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token-9b2c"))
	if !errors.Is(err, ErrOIDCDiscoveryFailed) || !errors.Is(err, gzip.ErrChecksum) {
		t.Errorf("GetUserInfo() error = %v, want ErrOIDCDiscoveryFailed and gzip.ErrChecksum", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bearers) != 0 {
		t.Errorf("the expired document's userinfo endpoint got %d requests, want none", len(bearers))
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
