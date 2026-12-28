package oauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// failingReader returns its data and, with the read that brings the last
// bytes, err.
type failingReader struct {
	data []byte
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		return n, r.err
	}
	return n, nil
}

// TestReadReply_TooLargeWithReadError checks that a read that brings byte
// maxReply+1 together with an error is refused as too large, with both causes
// reachable and the status named once.
func TestReadReply_TooLargeWithReadError(t *testing.T) {
	for _, cause := range []error{io.ErrUnexpectedEOF, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			r := &failingReader{data: bytes.Repeat([]byte(" "), maxReply+1), err: cause}
			body, _, err := readReply(ErrOIDCDiscoveryFailed, replyOf(http.StatusOK, r))
			if body != nil {
				t.Errorf("readReply() body has %d bytes, want nil", len(body))
			}
			if !errors.Is(err, errReplyTooLarge) || !errors.Is(err, cause) || !errors.Is(err, ErrOIDCDiscoveryFailed) {
				t.Fatalf("readReply() error = %v, want errReplyTooLarge and %v", err, cause)
			}
			if n := strings.Count(err.Error(), "status "); n != 1 || !strings.Contains(err.Error(), "status 200") {
				t.Errorf("readReply() error = %q, want status 200 named once", err)
			}
		})
	}
}

// declaredReply sends status 200 with a plain body that declares declared
// bytes, sends sent bytes of it and breaks the connection.
func declaredReply(t *testing.T, declared, sent int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("Hijack() failed: %v", err)
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", declared)
		rw.Write(bytes.Repeat([]byte(" "), sent))
		rw.Flush()
	}
}

// sizeCases are plain discovery replies with status 200 that break off, for
// an expired cached document. tooLarge is whether the reply must be refused as
// too large instead of the expired document being used.
func sizeCases(t *testing.T) map[string]struct {
	reply    http.HandlerFunc
	tooLarge bool
} {
	return map[string]struct {
		reply    http.HandlerFunc
		tooLarge bool
	}{
		"1 MiB plus one byte, then the connection breaks":    {declaredReply(t, maxReply+100, maxReply+1), true},
		"declares more than 1 MiB, breaks after a few bytes": {declaredReply(t, maxReply+100, 10), true},
		"declares a length within the limit, breaks off":     {declaredReply(t, 100, 10), false},
	}
}

// TestDiscoveryExpiredCache_OversizedReplyBreaksOff checks, with the real
// default client, that a 200 discovery reply that is longer than 1 MiB, or
// declares so, and breaks off is refused as too large and never leads to the
// expired document, while a reply within the limit that breaks off still does.
func TestDiscoveryExpiredCache_OversizedReplyBreaksOff(t *testing.T) {
	for name, tt := range sizeCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			auth, issuer := discoveryAuthenticator(t, tt.reply)
			expiredDiscovery(t, auth, issuer, issuer+"/userinfo")

			_, err := auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token"))
			if !tt.tooLarge {
				if errors.Is(err, ErrOIDCDiscoveryFailed) {
					t.Errorf("GetUserInfo() error = %v, want the stale document used", err)
				}
				return
			}
			if !errors.Is(err, ErrOIDCDiscoveryFailed) || !errors.Is(err, errReplyTooLarge) {
				t.Errorf("GetUserInfo() error = %v, want ErrOIDCDiscoveryFailed and errReplyTooLarge", err)
			}
			if err != nil && !strings.Contains(err.Error(), "status 200") {
				t.Errorf("GetUserInfo() error = %q, want status 200", err)
			}
		})
	}
}

// TestDiscoveryExpiredCache_NoBearerAfterDeclaredOversize checks that
// GetUserInfo sends no request with the bearer token to the expired
// document's userinfo endpoint when the discovery reply declares more than
// 1 MiB and breaks off.
func TestDiscoveryExpiredCache_NoBearerAfterDeclaredOversize(t *testing.T) {
	var mu sync.Mutex
	var bearers []string
	userInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bearers = append(bearers, r.Header.Get("Authorization"))
		mu.Unlock()
		statusReply(http.StatusOK, `{"sub":"u"}`)(w, r)
	}))
	defer userInfo.Close()

	auth, issuer := discoveryAuthenticator(t, sizeCases(t)["declares more than 1 MiB, breaks after a few bytes"].reply)
	expiredDiscovery(t, auth, issuer, userInfo.URL)

	_, err := auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token-5e1d"))
	if !errors.Is(err, ErrOIDCDiscoveryFailed) || !errors.Is(err, errReplyTooLarge) {
		t.Errorf("GetUserInfo() error = %v, want ErrOIDCDiscoveryFailed and errReplyTooLarge", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bearers) != 0 {
		t.Errorf("the expired document's userinfo endpoint got %d requests, want none", len(bearers))
	}
}
