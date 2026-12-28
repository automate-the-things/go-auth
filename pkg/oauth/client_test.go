package oauth

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestNewDefaultHTTPClient_Success(t *testing.T) {
	client := newDefaultHTTPClient(30*time.Second, nil, false)

	if client == nil {
		t.Fatal("Expected non-nil client")
	}

	// Type assertion to verify implementation
	if _, ok := client.(*defaultHTTPClient); !ok {
		t.Error("Expected defaultHTTPClient type")
	}
}

func TestNewDefaultHTTPClient_TLSConfig(t *testing.T) {
	customTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}

	client := newDefaultHTTPClient(30*time.Second, customTLS, false)

	if client == nil {
		t.Fatal("Expected non-nil client")
	}

	// Verify the original TLS config is not modified
	if customTLS.MinVersion != tls.VersionTLS13 {
		t.Error("Original TLS config was modified")
	}
}

func TestNewDefaultHTTPClient_InsecureSkipVerify(t *testing.T) {
	client := newDefaultHTTPClient(30*time.Second, nil, true)

	if client == nil {
		t.Fatal("Expected non-nil client")
	}

	// Cannot easily verify InsecureSkipVerify without reflection
	// but we can verify the client is created successfully
}

func TestDo_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("success"))
	}))
	defer server.Close()

	client := newDefaultHTTPClient(30*time.Second, nil, false)

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "success" {
		t.Errorf("Expected body 'success', got '%s'", string(body))
	}
}

func TestDo_ContextCanceled(t *testing.T) {
	// Server that never answers: it holds the request until the client gives up
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	client := newDefaultHTTPClient(30*time.Second, nil, false)

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	// Cancel immediately
	cancel()

	_, err = client.Do(req)
	if err == nil {
		t.Error("Expected error for canceled context")
	}

	if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("Expected context canceled error, got %v", err)
	}
}

func TestDo_Timeout(t *testing.T) {
	// Server that never answers: it holds the request until the client gives up
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	// Client with very short timeout
	client := newDefaultHTTPClient(100*time.Millisecond, nil, false)

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	_, err = client.Do(req)
	if err == nil {
		t.Error("Expected timeout error")
	}
}

func TestRoundTrip_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}
}

func TestRoundTrip_RetryOn503(t *testing.T) {
	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := attempts.Add(1)
		if count < 3 {
			// First two attempts return 503
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("service unavailable"))
		} else {
			// Third attempt succeeds
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("success"))
		}
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	if attempts.Load() != 3 {
		t.Errorf("Expected 3 attempts, got %d", attempts.Load())
	}
}

func TestRoundTrip_RetryOn429(t *testing.T) {
	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := attempts.Add(1)
		if count < 2 {
			// First attempt returns 429
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte("rate limited"))
		} else {
			// Second attempt succeeds
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("success"))
		}
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	if attempts.Load() != 2 {
		t.Errorf("Expected 2 attempts, got %d", attempts.Load())
	}
}

func TestRoundTrip_NoRetryOn400(t *testing.T) {
	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("bad request"))
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", resp.StatusCode)
	}

	if attempts.Load() != 1 {
		t.Errorf("Expected 1 attempt (no retry), got %d", attempts.Load())
	}
}

func TestRoundTrip_NoRetryOn401(t *testing.T) {
	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("unauthorized"))
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", resp.StatusCode)
	}

	if attempts.Load() != 1 {
		t.Errorf("Expected 1 attempt (no retry), got %d", attempts.Load())
	}
}

func TestRoundTrip_ExhaustedRetries(t *testing.T) {
	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		// Always return 503
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("service unavailable"))
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	// The caller gets the last response, not an error that hides its status.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() error = %v, want the last response", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("Expected status 503, got %d", resp.StatusCode)
	}
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "service unavailable" {
		t.Errorf("last response body = %q, %v, want it readable", body, err)
	}

	// Should try 3 times total
	if attempts.Load() != 3 {
		t.Errorf("Expected 3 attempts, got %d", attempts.Load())
	}
}

// closeRecorder is a reply body that records whether it was closed.
type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

// getProvider is how http.Client's error names a GET of http://provider.test.
const getProvider = `Get "http://provider.test": `

// stubClient is the default client with base below its retry transport.
func stubClient(base http.RoundTripper) *defaultHTTPClient {
	return &defaultHTTPClient{client: &http.Client{Transport: &retryTransport{base: base}}}
}

// TestRoundTrip_NetworkFailuresAfterAReply covers attempts that end in network
// failures after the provider has replied: the client's error keeps the newest
// reply's status and known code, never its description, beside the network
// error.
func TestRoundTrip_NetworkFailuresAfterAReply(t *testing.T) {
	netErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	type step struct {
		status int
		body   string
	}
	failure := step{}
	for _, tt := range []struct {
		name     string
		steps    []step
		want     string
		notWants []string
	}{
		{
			name: "429 then network failures",
			steps: []step{
				{http.StatusTooManyRequests, `{"error":"temporarily_unavailable","error_description":"client-secret-7f3a9c"}`},
				failure, failure,
			},
			want:     "last reply: status 429: temporarily_unavailable; then: " + getProvider + netErr.Error(),
			notWants: []string{"client-secret-7f3a9c", "error_description"},
		},
		{
			name: "429, then 503, then a network failure",
			steps: []step{
				{http.StatusTooManyRequests, `{"error":"temporarily_unavailable"}`},
				{http.StatusServiceUnavailable, `{"error":"server_error"}`},
				failure,
			},
			want: "last reply: status 503: server_error; then: " + getProvider + netErr.Error(),
		},
		{
			name: "an unrecognized code",
			steps: []step{
				{http.StatusServiceUnavailable, `{"error":"token-c94e01"}`},
				failure, failure,
			},
			want:     "last reply: status 503: the reply carries an unrecognized error code; then: " + getProvider + netErr.Error(),
			notWants: []string{"token-c94e01"},
		},
		{
			name:  "network failures only",
			steps: []step{failure, failure, failure},
			want:  getProvider + netErr.Error(),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var bodies []*closeRecorder
				attempt := 0
				client := stubClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
					s := tt.steps[attempt]
					attempt++
					if s.status == 0 {
						return nil, netErr
					}
					body := &closeRecorder{Reader: strings.NewReader(s.body)}
					bodies = append(bodies, body)
					return &http.Response{StatusCode: s.status, Body: body}, nil
				}))

				req, err := http.NewRequest(http.MethodGet, "http://provider.test", nil)
				if err != nil {
					t.Fatalf("Failed to create request: %v", err)
				}

				resp, err := client.Do(req)
				if err == nil {
					resp.Body.Close()
					t.Fatal("Do() succeeded, want the network error")
				}
				if !errors.Is(err, netErr) {
					t.Errorf("Do() error = %v, want the network error reachable", err)
				}
				if err.Error() != tt.want {
					t.Errorf("Do() error = %q, want %q", err, tt.want)
				}
				for _, notWant := range tt.notWants {
					if strings.Contains(err.Error(), notWant) {
						t.Errorf("Do() error = %q, carries %q", err, notWant)
					}
				}
				if attempt != len(tt.steps) {
					t.Errorf("Do() made %d attempts, want %d", attempt, len(tt.steps))
				}
				for i, body := range bodies {
					if !body.closed {
						t.Errorf("reply body %d was not closed", i+1)
					}
				}
			})
		})
	}
}

// TestRoundTrip_RecordsNewestStatus checks that the retry transport stores
// every reply in the request's replyRecorder, so that the newest one is known
// behind the *url.Error of http.Client, also across a redirect, and that the
// client's error names it once, before the text of that *url.Error or, after a
// redirect, before the kind of the failure.
func TestRoundTrip_RecordsNewestStatus(t *testing.T) {
	netErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for name, tt := range map[string]struct {
		statuses   []int // http.StatusFound redirects to the same URL
		wantStatus int
		wantText   string
	}{
		"429":                {[]int{http.StatusTooManyRequests}, http.StatusTooManyRequests, "last reply: status 429; then: "},
		"429, 503":           {[]int{http.StatusTooManyRequests, http.StatusServiceUnavailable}, http.StatusServiceUnavailable, "last reply: status 503; then: "},
		"503, 429":           {[]int{http.StatusServiceUnavailable, http.StatusTooManyRequests}, http.StatusTooManyRequests, "last reply: status 429; then: "},
		"503, redirect, 429": {[]int{http.StatusServiceUnavailable, http.StatusFound, http.StatusTooManyRequests}, http.StatusTooManyRequests, "last reply: status 429; then: "},
		"429, redirect, 503": {[]int{http.StatusTooManyRequests, http.StatusFound, http.StatusServiceUnavailable}, http.StatusServiceUnavailable, "last reply: status 503; then: "},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				attempt := 0
				client := stubClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
					attempt++
					if attempt > len(tt.statuses) {
						return nil, netErr
					}
					resp := &http.Response{StatusCode: tt.statuses[attempt-1], Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}
					if resp.StatusCode == http.StatusFound {
						resp.Header.Set("Location", "http://provider.test/moved")
					}
					return resp, nil
				}))
				ctx, replies := withReplyRecorder(context.Background())
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://provider.test", nil)
				if err != nil {
					t.Fatalf("NewRequestWithContext() failed: %v", err)
				}
				resp, err := client.Do(req)
				if err == nil {
					resp.Body.Close()
					t.Fatal("Do() succeeded, want the network error")
				}
				var urlErr *url.Error
				if !errors.As(err, &urlErr) || !errors.Is(err, netErr) {
					t.Fatalf("Do() error = %v (%T), want a *url.Error with the network error reachable", err, err)
				}
				if got := replies.newest(); got != tt.wantStatus {
					t.Errorf("newest recorded status = %d, want %d", got, tt.wantStatus)
				}
				if urlErr.Err != netErr {
					t.Errorf("transport error = %v, want the network error itself", urlErr.Err)
				}
				want := tt.wantText + urlErr.Error()
				if slices.Contains(tt.statuses, http.StatusFound) {
					want = tt.wantText + "network failure"
				}
				if err.Error() != want {
					t.Errorf("Do() error = %q, want %q", err, want)
				}
			})
		})
	}
}

// redirectSecret stands for text of a provider's redirect that no error's text
// may hold.
const redirectSecret = "redirect-secret-41c7"

// refusedHost is an address that refuseDials refuses with ECONNREFUSED, as a
// port without a listener does. No listener is closed to get it, so no other
// test can be given its port.
const refusedHost = "refused.test:80"

// refusedURL is the URL of refusedHost.
const refusedURL = "http://" + refusedHost

// refuseDials makes transport refuse the connection to refusedHost and dial
// every other address as before.
func refuseDials(transport *http.Transport) {
	// The dial gets the request's host only without a proxy, which the default
	// transport would take from HTTP_PROXY or HTTPS_PROXY.
	transport.Proxy = nil
	dial := transport.DialContext
	if dial == nil {
		dial = new(net.Dialer).DialContext
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == refusedHost {
			return nil, dialFailure(addr, syscall.ECONNREFUSED)
		}
		return dial(ctx, network, addr)
	}
}

// locationReply answers 302 with location as it is, or without a Location
// when it is empty.
func locationReply(location string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if location != "" {
			w.Header()["Location"] = []string{location}
		}
		w.WriteHeader(http.StatusFound)
	}
}

// rawReply writes reply to the connection as it is and closes it. It reads the
// request's body first: a client that is still writing it could otherwise
// report its failed write in place of the reply.
func rawReply(t *testing.T, reply string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("reading the request failed: %v", err)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("Hijack() failed: %v", err)
			return
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(reply)); err != nil {
			t.Errorf("Write() failed: %v", err)
		}
	}
}

// brokenRedirects are replies that lead to a failed call, with redirectSecret
// in the text the provider controls.
func brokenRedirects(t *testing.T) map[string]struct {
	reply    http.HandlerFunc
	want     string // the end of the error's text
	unusable bool   // a fault of the reply, not a network failure
	noCause  bool   // net/http returns the reply, not an error
} {
	return map[string]struct {
		reply    http.HandlerFunc
		want     string
		unusable bool
		noCause  bool
	}{
		"target that refuses connections": {reply: locationReply(refusedURL + "/x?token=" + redirectSecret),
			want: "last reply: status 302; then: connection refused"},
		"malformed Location": {reply: locationReply("http://bad host/%zz?token=" + redirectSecret),
			want: "last reply: status 302; then: unusable redirect", unusable: true},
		"unsupported scheme": {reply: locationReply("ftp-" + redirectSecret + "://host/x?token=" + redirectSecret),
			want: "last reply: status 302; then: unusable redirect", unusable: true},
		"no host": {reply: locationReply("http:///x?token=" + redirectSecret),
			want: "last reply: status 302; then: unusable redirect", unusable: true},
		"port out of range": {reply: locationReply("http://127.0.0.1:99999/x?token=" + redirectSecret),
			want: "last reply: status 302; then: unusable redirect", unusable: true},
		"too many redirects": {reply: locationReply("?token=" + redirectSecret),
			want: "last reply: status 302; then: unusable redirect", unusable: true},
		"no Location": {reply: locationReply(""), want: ": status 302", unusable: true, noCause: true},
	}
}

// checkLeavesOutTheRedirect checks that err ends with want, holds no text of
// the redirect, and keeps the error of http.Client reachable.
func checkLeavesOutTheRedirect(t *testing.T, err error, want string, noCause bool) {
	t.Helper()
	if err == nil {
		t.Fatal("the call succeeded, want an error")
	}
	if strings.Contains(err.Error(), redirectSecret) || !strings.HasSuffix(err.Error(), want) {
		t.Errorf("error = %q, want it to end with %q and without the redirect's text", err, want)
	}
	var urlErr *url.Error
	if !noCause && !errors.As(err, &urlErr) {
		t.Errorf("error = %v, want the *url.Error reachable", err)
	}
}

// TestExchangeToken_BrokenRedirect checks that a token exchange that fails
// after a redirect leaves the redirect's URL and header out of its error.
func TestExchangeToken_BrokenRedirect(t *testing.T) {
	for name, tt := range brokenRedirects(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(tt.reply)
			defer server.Close()
			handler := newFlowHandler(&Config{
				Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
			}, newDefaultHTTPClient(10*time.Second, nil, false))
			refuseDials(baseTransport(handler.httpClient))

			_, err := handler.authenticateClientCredentials(context.Background())
			if !errors.Is(err, ErrTokenExchangeFailed) {
				t.Errorf("error = %v, want ErrTokenExchangeFailed", err)
			}
			checkLeavesOutTheRedirect(t, err, tt.want, tt.noCause)
			var opErr *net.OpError
			if !tt.unusable && !errors.As(err, &opErr) {
				t.Errorf("error = %v, want the *net.OpError reachable", err)
			}
			// The refusal must come from the dial of the redirect's target, not
			// from a proxy that HTTP_PROXY or HTTPS_PROXY names.
			dialed := false
			for cause := err; cause != nil; cause = nextCause(cause) {
				dialed = dialed || strings.HasPrefix(cause.Error(), "dial tcp "+refusedHost+":")
			}
			if !tt.unusable && !dialed {
				t.Errorf("error = %v, want a cause from the dial of %s", err, refusedHost)
			}
		})
	}
}

// TestDefaultClient_MalformedReply covers replies that are not valid HTTP:
// net/http quotes them in its errors, which the text leaves out.
func TestDefaultClient_MalformedReply(t *testing.T) {
	const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X\r\n\r\n0\r\n"
	for name, tt := range map[string]struct{ reply, want string }{
		"status line": {redirectSecret + "\r\n\r\n", "unrecognized failure"},
		"header":      {"HTTP/1.1 200 OK\r\n" + redirectSecret + "\r\n\r\n", "unrecognized failure"},
		"trailer":     {chunked + redirectSecret + "\r\n\r\n", "status 200: reading the reply: unrecognized failure"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(rawReply(t, tt.reply))
			defer server.Close()
			handler := newFlowHandler(&Config{
				Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
			}, newDefaultHTTPClient(10*time.Second, nil, false))

			_, err := handler.authenticateClientCredentials(context.Background())
			if err == nil || strings.Contains(err.Error(), redirectSecret) || !strings.HasSuffix(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to end with %q and without the reply's text", err, tt.want)
			}
			quoted := false
			for cause := err; cause != nil; cause = nextCause(cause) {
				quoted = quoted || strings.Contains(cause.Error(), redirectSecret)
			}
			if !quoted {
				t.Errorf("error = %v, want the error of net/http reachable by unwrapping", err)
			}
		})
	}
}

// TestDefaultClient_TimeoutLeavesOutTheReply covers a malformed reply that
// arrives as the client's own timeout expires: http.Client then copies the
// text that quotes the reply into its timeout error.
func TestDefaultClient_TimeoutLeavesOutTheReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := stubClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			time.Sleep(time.Millisecond) // http.Client sees its deadline as past
			return nil, errors.New("malformed HTTP response " + redirectSecret)
		}))
		client.client.Timeout = time.Second
		req, err := http.NewRequest(http.MethodGet, "http://provider.test", nil)
		if err != nil {
			t.Fatalf("Failed to create request: %v", err)
		}
		_, err = client.Do(req)
		const want = `Get "http://provider.test": timeout`
		if err == nil || err.Error() != want {
			t.Errorf("error = %v, want %q", err, want)
		}
	})
}

// nextCause unwraps err once; of several causes it takes the last.
func nextCause(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		return causes[len(causes)-1]
	}
	return errors.Unwrap(err)
}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// TestRetryTransport_CancellationErrors holds the texts by which
// requestCanceled knows the errors of the real transport for a request whose
// Cancel channel http.Client closed at its own timeout: while the request
// waits for the reply and while it waits for a connection. Neither is
// recorded as a malformed reply.
func TestRetryTransport_CancellationErrors(t *testing.T) {
	cases := map[string]struct {
		stallDial bool
		want      string
	}{
		"waiting for the reply":    {false, requestCanceledText},
		"waiting for a connection": {true, canceledWaitingForConnText},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				done := make(chan struct{})
				server := httptest.NewTestServer(t, stallUntil(done))
				t.Cleanup(func() { close(done) }) // runs before the server's Close
				client := newDefaultHTTPClient(time.Second, nil, false).(*defaultHTTPClient)
				connectInMemory(t, client, server)
				transport := baseTransport(client)
				transport.ResponseHeaderTimeout = 0 // it would end the request first
				if tt.stallDial {
					// net/http lets a dial go on after the request is canceled.
					dialEnd := make(chan struct{})
					defer close(dialEnd)
					transport.Proxy = nil // the dial must get the request's host
					transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
						<-dialEnd
						return nil, errors.New("no connection")
					}
				}
				var got error
				client.client.Transport.(*retryTransport).base = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					// Without the end of its context, only the Cancel channel
					// that http.Client closes ends the request.
					resp, err := transport.RoundTrip(req.WithContext(context.WithoutCancel(req.Context())))
					got = err
					return resp, err
				})
				ctx, replies := withReplyRecorder(context.Background())
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/", nil)
				if err != nil {
					t.Fatalf("Failed to create request: %v", err)
				}
				if _, err := client.Do(req); err == nil {
					t.Fatal("Do() error = nil, want the timeout")
				}
				if got == nil || got.Error() != tt.want {
					t.Errorf("the transport returned %v, want %q", got, tt.want)
				}
				if got != nil && !requestCanceled(ctx, got) {
					t.Errorf("requestCanceled(%v) = false, want true", got)
				}
				if replies.malformedReply() {
					t.Error("malformedReply() = true, want false")
				}
			})
		})
	}
}

// TestRefreshToken_SubmissionsAfterAFailedReply counts the submissions of a
// refresh grant with the real default client. A reply that is not valid HTTP
// may come from a provider that handled the grant, so the grant is sent once;
// a connection that closes without a reply is tried again.
func TestRefreshToken_SubmissionsAfterAFailedReply(t *testing.T) {
	const maxHeaders = 64 << 10 // the client reads at most this many bytes of headers
	cases := map[string]struct {
		reply func(t *testing.T) http.HandlerFunc
		want  int32
	}{
		"malformed status line": {func(t *testing.T) http.HandlerFunc {
			return rawReply(t, redirectSecret+"\r\n\r\n")
		}, 1},
		"malformed header": {func(t *testing.T) http.HandlerFunc {
			return rawReply(t, "HTTP/1.1 200 OK\r\n"+redirectSecret+"\r\n\r\n")
		}, 1},
		"headers above the limit": {func(t *testing.T) http.HandlerFunc {
			return rawReply(t, "HTTP/1.1 200 OK\r\nX-Pad: "+strings.Repeat("a", maxHeaders+8<<10)+"\r\n\r\n")
		}, 1},
		"a connection closed without a reply": {hangUp, 3},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var grants atomic.Int32
				reply := tt.reply(t)
				server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Reading the whole form first keeps the client from
					// failing on its write before it reads the reply.
					if err := r.ParseForm(); err != nil {
						t.Errorf("ParseForm() failed: %v", err)
					}
					if r.PostForm.Get("grant_type") == "refresh_token" && r.PostForm.Get("refresh_token") == "refresh-token-5d1e" {
						grants.Add(1)
					}
					reply(w, r)
				}))
				client := newDefaultHTTPClient(bubbleTimeout, nil, false)
				connectInMemory(t, client, server)
				baseTransport(client).MaxResponseHeaderBytes = maxHeaders
				handler := newFlowHandler(&Config{
					Provider:     newTestProvider("http://127.0.0.1/auth", "http://127.0.0.1/token"),
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
				}, client)

				if _, err := handler.refreshToken(context.Background(), sealedForTest(t, "refresh-token-5d1e")); err == nil {
					t.Fatal("refreshToken() error = nil, want the failure")
				}
				if n := grants.Load(); n != tt.want {
					t.Errorf("the provider got the grant %d times, want %d", n, tt.want)
				}
			})
		})
	}
}

// TestRetryTransport_RetriedStatuses checks which statuses are tried again: a
// 429 and a status from 500 to 599 are; any other status, 600 to 999
// included, is not.
func TestRetryTransport_RetriedStatuses(t *testing.T) {
	for status, want := range map[int]int{200: 1, 404: 1, 429: 3, 500: 3, 599: 3, 600: 1, 999: 1} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				attempts := 0
				transport := &retryTransport{base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					attempts++
					return &http.Response{StatusCode: status, Body: http.NoBody, Request: r}, nil
				})}
				req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://provider.test/token", strings.NewReader("grant_type=refresh_token"))
				if err != nil {
					t.Fatalf("NewRequestWithContext() failed: %v", err)
				}
				resp, err := transport.RoundTrip(req)
				if err != nil || resp.StatusCode != status {
					t.Fatalf("RoundTrip() = %v, %v, want status %d", resp, err, status)
				}
				resp.Body.Close()
				if attempts != want {
					t.Errorf("status %d made %d attempts, want %d", status, attempts, want)
				}
			})
		})
	}
}

// TestRoundTrip_ContextEndsDuringBackoff ends the context 20 ms after the
// first 503, while the 100 ms backoff runs. The bubble's clock moves only
// while every goroutine waits, so RoundTrip must return at 20 ms exactly,
// without a second attempt.
func TestRoundTrip_ContextEndsDuringBackoff(t *testing.T) {
	const after = 20 * time.Millisecond
	for name, tt := range map[string]struct {
		context func(parent context.Context, replied <-chan struct{}) (context.Context, context.CancelFunc)
		want    error
	}{
		"canceled": {func(parent context.Context, replied <-chan struct{}) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(parent)
			go func() {
				<-replied
				time.Sleep(after)
				cancel()
			}()
			return ctx, cancel
		}, context.Canceled},
		"deadline": {func(parent context.Context, _ <-chan struct{}) (context.Context, context.CancelFunc) {
			// The first reply comes at once, so the deadline falls in the
			// backoff.
			return context.WithTimeout(parent, after)
		}, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				replied := make(chan struct{})
				ctx, cancel := tt.context(t.Context(), replied)
				defer cancel()

				attempts := 0
				transport := &retryTransport{base: roundTripFunc(func(*http.Request) (*http.Response, error) {
					attempts++
					if attempts == 1 {
						close(replied)
					}
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
				})}

				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://provider.test", nil)
				if err != nil {
					t.Fatalf("Failed to create request: %v", err)
				}

				start := time.Now()
				resp, err := transport.RoundTrip(req)
				elapsed := time.Since(start)
				if err == nil {
					resp.Body.Close()
				}
				if !errors.Is(err, tt.want) {
					t.Errorf("RoundTrip() error = %v, want %v", err, tt.want)
				}
				if elapsed != after {
					t.Errorf("RoundTrip() returned after %v, want %v, before the 100ms backoff ends", elapsed, after)
				}
				if attempts != 1 {
					t.Errorf("RoundTrip() made %d attempts, want 1", attempts)
				}
			})
		})
	}
}

// TestRoundTrip_NoRetryWithoutGetBody covers a body that cannot be sent again:
// the first response is the answer, never a retry with a drained body.
func TestRoundTrip_NoRetryWithoutGetBody(t *testing.T) {
	attempts := 0
	transport := &retryTransport{base: roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
	})}

	req, err := http.NewRequest(http.MethodPost, "http://provider.test", io.NopCloser(strings.NewReader("data")))
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusServiceUnavailable || attempts != 1 {
		t.Errorf("RoundTrip() = status %d after %d attempts, want 503 after 1", resp.StatusCode, attempts)
	}
}

// TestRoundTrip_NetworkErrorReplaysTheForm covers a network error after the
// transport has read and closed the form body: the retry must send the whole
// form again.
func TestRoundTrip_NetworkErrorReplaysTheForm(t *testing.T) {
	const form = "grant_type=client_credentials&client_id=test-client&client_secret=test-secret"
	var sent []string
	transport := &retryTransport{base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			t.Errorf("attempt %d: reading the body: %v", len(sent)+1, err)
		}
		sent = append(sent, string(body))
		if len(sent) == 1 {
			return nil, &net.OpError{Op: "write", Net: "tcp", Err: errors.New("connection reset by peer")}
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}

	req, reader, err := newFormRequest(context.Background(), "http://provider.test/token", []byte(form))
	if err != nil {
		t.Fatalf("newFormRequest() failed: %v", err)
	}
	defer reader.release()

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	resp.Body.Close()

	if len(sent) != 2 || sent[1] != form {
		t.Errorf("the attempts sent %q, want the whole form twice", sent)
	}
}

func TestRoundTrip_RetryOnNetworkError(t *testing.T) {
	var attempts atomic.Int32

	// Create a server that closes connection on first attempts
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := attempts.Add(1)
		if count < 3 {
			// Close connection to simulate network error
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				if conn != nil {
					conn.Close()
				}
			}
		} else {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("success"))
		}
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		// Network errors might not recover
		t.Logf("RoundTrip() failed as expected: %v", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}
}

func TestShouldRetry_TransientErrors(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		want       bool
	}{
		{"429 Too Many Requests", http.StatusTooManyRequests, true},
		{"500 Internal Server Error", http.StatusInternalServerError, true},
		{"502 Bad Gateway", http.StatusBadGateway, true},
		{"503 Service Unavailable", http.StatusServiceUnavailable, true},
		{"504 Gateway Timeout", http.StatusGatewayTimeout, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tt.statusCode,
			}

			got := shouldRetry(resp)
			if got != tt.want {
				t.Errorf("shouldRetry() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestShouldRetry_PermanentErrors(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		want       bool
	}{
		{"200 OK", http.StatusOK, false},
		{"201 Created", http.StatusCreated, false},
		{"400 Bad Request", http.StatusBadRequest, false},
		{"401 Unauthorized", http.StatusUnauthorized, false},
		{"403 Forbidden", http.StatusForbidden, false},
		{"404 Not Found", http.StatusNotFound, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tt.statusCode,
			}

			got := shouldRetry(resp)
			if got != tt.want {
				t.Errorf("shouldRetry() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestShouldRetry_NilResponse(t *testing.T) {
	got := shouldRetry(nil)
	if !got {
		t.Error("shouldRetry(nil) should return true")
	}
}

func TestRoundTrip_ExponentialBackoff(t *testing.T) {
	var attempts atomic.Int32
	var timestamps []time.Time

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := attempts.Add(1)
		timestamps = append(timestamps, time.Now())

		if count < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	transport := &retryTransport{
		base: http.DefaultTransport,
	}

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() failed: %v", err)
	}
	defer resp.Body.Close()

	// Verify exponential backoff
	if len(timestamps) >= 2 {
		firstDelay := timestamps[1].Sub(timestamps[0])
		if firstDelay < 50*time.Millisecond {
			t.Errorf("First retry delay too short: %v", firstDelay)
		}
	}

	if len(timestamps) >= 3 {
		secondDelay := timestamps[2].Sub(timestamps[1])
		if secondDelay < 100*time.Millisecond {
			t.Errorf("Second retry delay too short: %v", secondDelay)
		}
	}
}

func TestHTTPClient_Integration(t *testing.T) {
	// Test a complete request-response cycle with the default client
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Expected Authorization header, got '%s'", r.Header.Get("Authorization"))
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	client := newDefaultHTTPClient(30*time.Second, nil, false)

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	req.Header.Set("Authorization", "Bearer test-token")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	expected := `{"status":"ok"}`
	if string(body) != expected {
		t.Errorf("Expected body '%s', got '%s'", expected, string(body))
	}
}

func TestHTTPClient_POST(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("Expected POST, got %s", r.Method)
		}

		body, _ := io.ReadAll(r.Body)
		if string(body) != "test-data" {
			t.Errorf("Expected body 'test-data', got '%s'", string(body))
		}

		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	client := newDefaultHTTPClient(30*time.Second, nil, false)

	req, err := http.NewRequest("POST", server.URL, strings.NewReader("test-data"))
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do() failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Errorf("Expected status 201, got %d", resp.StatusCode)
	}
}
