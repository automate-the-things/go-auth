package oauth

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// replyEndpoint is an endpoint whose reply is read through readReply: call
// asks it at url with ctx through client; sentinel names its error for a
// reply with status other than 200, and okSentinel for one with status 200.
type replyEndpoint struct {
	call       func(t *testing.T, ctx context.Context, client HTTPClient, url string) error
	sentinel   error
	okSentinel error
}

// replyEndpoints are the endpoints that read a provider's reply.
func replyEndpoints() map[string]replyEndpoint {
	return map[string]replyEndpoint{
		"token exchange": {func(t *testing.T, ctx context.Context, client HTTPClient, url string) error {
			_, err := newFlowHandler(tokenConfig(t, url), client).exchangeAuthorizationCode(ctx, "code-1")
			return err
		}, ErrTokenExchangeFailed, ErrTokenExchangeFailed},
		"refresh": {func(t *testing.T, ctx context.Context, client HTTPClient, url string) error {
			_, err := newFlowHandler(tokenConfig(t, url), client).refreshToken(ctx, sealedForTest(t, "refresh-1"))
			return err
		}, ErrTokenExchangeFailed, ErrTokenExchangeFailed},
		"introspection": {func(t *testing.T, ctx context.Context, client HTTPClient, url string) error {
			validator, err := newTokenValidator(&Config{
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
				Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: url},
			}, client)
			if err != nil {
				t.Fatalf("newTokenValidator() failed: %v", err)
			}
			defer validator.Close()
			_, err = validator.introspectToken(ctx, sealedForTest(t, "test-token"))
			return err
		}, ErrIntrospectionFailed, ErrIntrospectionFailed},
		"userinfo": {func(t *testing.T, ctx context.Context, client HTTPClient, url string) error {
			_, err := newUserInfoClient(client, &Config{
				Provider: &mockUserInfoProvider{userInfoURL: url},
				OIDC:     &OIDCConfig{Enabled: true, UserInfo: UserInfoConfig{Enabled: true, Timeout: endpointTimeout}},
			}, nil).GetUserInfo(ctx, sealedForTest(t, "test-token"), "https://example.com")
			return err
		}, ErrOIDCUserInfoFailed, ErrOIDCInvalidUserInfo},
		"discovery": {func(t *testing.T, ctx context.Context, client HTTPClient, url string) error {
			_, err := newDiscoveryClient(client, &OIDCConfig{}).getDiscovery(ctx, url)
			return err
		}, ErrOIDCDiscoveryFailed, ErrOIDCDiscoveryFailed},
	}
}

// memoryClient is the default client with timeout, whose connections go to
// server in memory, one connection to each request. After the first dial,
// dials are refused when refuseAfterFirst is set.
func memoryClient(server *httptest.Server, timeout time.Duration, refuseAfterFirst bool) HTTPClient {
	client := newDefaultHTTPClient(timeout, nil, false)
	transport := baseTransport(client)
	transport.DisableKeepAlives = true
	transport.Proxy = nil // the dial must get the request's host
	dial := server.Client().Transport.(*http.Transport).DialContext
	var dials atomic.Int32
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if refuseAfterFirst && dials.Add(1) > 1 {
			return nil, dialFailure(addr, syscall.ECONNREFUSED)
		}
		return dial(ctx, network, addr)
	}
	return client
}

// replyStart opens every reply of these tests, so that a code read from the
// kept part shows.
const replyStart = `{"error":"invalid_request",`

// TestErrorReplySize covers an error reply with a known code at the start of
// its body at every endpoint, read through the default client in memory: one
// of exactly maxReply bytes, declared or chunked, is not too large and keeps
// its code, as the final reply or as one retried before network failures. A
// 503 of 2 MiB that is retried before network failures gives an error that
// says that the newest reply was too large, without its code. Replies above
// the limit as the final reply are in TestReadReply_Endings.
func TestErrorReplySize(t *testing.T) {
	type reply struct {
		size     int
		declared bool
	}
	cases := map[string]struct {
		status  int
		earlier bool // the reply is followed by network failures
		reply   reply
	}{
		"400 final/declared maxReply":   {http.StatusBadRequest, false, reply{maxReply, true}},
		"400 final/chunked maxReply":    {http.StatusBadRequest, false, reply{maxReply, false}},
		"503 final/declared maxReply":   {http.StatusServiceUnavailable, false, reply{maxReply, true}},
		"503 final/chunked maxReply":    {http.StatusServiceUnavailable, false, reply{maxReply, false}},
		"503 earlier/declared maxReply": {http.StatusServiceUnavailable, true, reply{maxReply, true}},
		"503 earlier/chunked maxReply":  {http.StatusServiceUnavailable, true, reply{maxReply, false}},
		"503 earlier/declared 2 MiB":    {http.StatusServiceUnavailable, true, reply{2 << 20, true}},
		"503 earlier/chunked 2 MiB":     {http.StatusServiceUnavailable, true, reply{2 << 20, false}},
	}
	for endpointName, e := range replyEndpoints() {
		for caseName, c := range cases {
			t.Run(endpointName+"/"+caseName, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					body := paddedJSON(t, replyStart, c.reply.size)
					server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						if c.reply.declared {
							w.Header().Set("Content-Length", strconv.Itoa(len(body)))
						}
						w.WriteHeader(c.status)
						w.Write([]byte(body))
					}))

					err := e.call(t, context.Background(), memoryClient(server, bubbleTimeout, c.earlier), "http://provider.test")
					status := "status " + strconv.Itoa(c.status)
					if err == nil || !errors.Is(err, e.sentinel) {
						t.Fatalf("error = %v, want %v", err, e.sentinel)
					}
					text := err.Error()
					if c.earlier && (!strings.Contains(text, "last reply: "+status) || !errors.Is(err, syscall.ECONNREFUSED)) {
						t.Errorf("error = %v, want the last reply's %s and the refused connection", err, status)
					}
					if c.reply.size > maxReply {
						if !strings.Contains(text, status+": the reply is too large") || strings.Contains(text, "invalid_request") {
							t.Errorf("error = %v, want %q and no code", err, status+": the reply is too large")
						}
						return
					}
					if !strings.Contains(text, status+": invalid_request") || errors.Is(err, errReplyTooLarge) {
						t.Errorf("error = %v, want %q and not too large", err, status+": invalid_request")
					}
				})
			})
		}
	}
}

// replyEnder ends the reading of a reply that stalls: end does it, if the
// test must act, and cause reports whether the call ended by it: err carries
// its cause, ctx is the caller's context and elapsed the time the call took
// on the bubble's clock, retries included. Every timeout runs from the start
// of the call.
type replyEnder struct {
	end   func(cancel context.CancelFunc, breakOff chan<- struct{})
	cause func(err error, ctx context.Context, elapsed time.Duration) bool
}

// replyEnders are the ways the reading of a reply ends before the reply does.
// The caller's deadline and the client's timeout pass on the bubble's clock
// and are told apart by the caller's context and by the time that passed, not
// by the text of the error: net/http's error for its own timeout matches
// context.DeadlineExceeded too, and context.DeadlineExceeded is a net.Error
// whose Timeout is true.
func replyEnders() map[string]replyEnder {
	return map[string]replyEnder{
		"the caller cancels": {
			end: func(cancel context.CancelFunc, _ chan<- struct{}) { cancel() },
			cause: func(err error, ctx context.Context, _ time.Duration) bool {
				return errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled)
			},
		},
		"the caller's deadline ends": {
			cause: func(err error, ctx context.Context, elapsed time.Duration) bool {
				return errors.Is(err, context.DeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded) && elapsed == time.Minute
			},
		},
		"the client's own timeout": {
			cause: func(err error, ctx context.Context, elapsed time.Duration) bool {
				var netErr net.Error
				return errors.As(err, &netErr) && netErr.Timeout() && ctx.Err() == nil && elapsed == time.Minute
			},
		},
		"the connection breaks": {
			end: func(_ context.CancelFunc, breakOff chan<- struct{}) { close(breakOff) },
			cause: func(err error, ctx context.Context, _ time.Duration) bool {
				return errors.Is(err, io.ErrUnexpectedEOF) && ctx.Err() == nil
			},
		},
	}
}

// endpointTimeout is the timeout of an endpoint's own, the UserInfo
// request's, in these tests: strictly longer than every timeout of
// enderSetup, so that it never ends a call before them.
const endpointTimeout = 48 * time.Hour

// enderSetup is the context and the client's timeout for ender: the caller's
// deadline and the client's timeout are a minute, the other a day.
func enderSetup(t *testing.T, ender string) (context.Context, context.CancelFunc, time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	timeout := 24 * time.Hour
	switch ender {
	case "the caller's deadline ends":
		ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
	case "the client's own timeout":
		timeout = time.Minute
	}
	t.Cleanup(cancel)
	return ctx, cancel, timeout
}

// stallingReply is a handler that sends the head of a reply with status and,
// when declared is not negative, that Content-Length, then sent bytes of its
// body, and stalls: it closes stalled and waits until the request ends, or
// breaks the connection once breakOff is closed. The body opens with
// replyStart. A handler for status 503 first replies twice with a short 503,
// so that the stalling reply is the final one.
func stallingReply(status, declared, sent int, stalled, breakOff chan struct{}) http.HandlerFunc {
	var requests atomic.Int32
	return func(w http.ResponseWriter, r *http.Request) {
		// Once the request is read, the server notices a closed connection.
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if status == http.StatusServiceUnavailable && requests.Add(1) < 3 {
			w.WriteHeader(status)
			io.WriteString(w, `{"error":"temporarily_unavailable"}`)
			return
		}
		if declared >= 0 {
			w.Header().Set("Content-Length", strconv.Itoa(declared))
		}
		w.WriteHeader(status)
		io.WriteString(w, replyStart+strings.Repeat("a", sent-len(replyStart)))
		w.(http.Flusher).Flush()
		close(stalled)
		select {
		case <-r.Context().Done():
		case <-breakOff:
			panic(http.ErrAbortHandler)
		}
	}
}

// TestReadReply_Endings covers the final reply of every endpoint, with status
// 200, 400 or 503, that is above the limit or stalls, and whose reading the
// caller ends, by canceling or by its deadline, or the client's timeout, or a
// broken connection. A reply above the limit is refused with
// errReplyTooLarge and its status, without its code and without the cause of
// the end, which comes after the reading stopped. A reply that stalls within
// the limit is refused with the status, its code unless it is 200, and the
// cause. The test acts once every goroutine waits, so that the client has
// read all that was sent.
//
// One kind of combination cannot occur and is left out: a reply that declares
// a length above the limit is refused before its body is read, so no context
// or timeout can end its reading; only its connection, which breaks off
// early, is part of it.
func TestReadReply_Endings(t *testing.T) {
	type shape struct {
		declared int // the declared length, or -1
		sent     int // the bytes sent before the stall
	}
	shapes := map[string]shape{
		"declared above 1 MiB, breaks off early": {maxReply + 1, 100},
		"undeclared above 1 MiB":                 {-1, maxReply + 1},
		"stalls before 64 KiB":                   {-1, 1 << 10},
		"stalls after 64 KiB":                    {-1, maxErrorReply + 1<<10},
	}
	statuses := []int{http.StatusOK, http.StatusBadRequest, http.StatusServiceUnavailable}
	for endpointName, e := range replyEndpoints() {
		for _, status := range statuses {
			for shapeName, sh := range shapes {
				for enderName, ender := range replyEnders() {
					if sh.declared > maxReply && enderName != "the connection breaks" {
						continue // refused before reading: nothing for the end to stop
					}
					t.Run(endpointName+"/"+strconv.Itoa(status)+"/"+shapeName+"/"+enderName, func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							stalled, breakOff := make(chan struct{}), make(chan struct{})
							server := httptest.NewTestServer(t, stallingReply(status, sh.declared, sh.sent, stalled, breakOff))
							ctx, cancel, timeout := enderSetup(t, enderName)
							start := time.Now()
							go func() {
								<-stalled
								synctest.Wait()
								if ender.end != nil {
									ender.end(cancel, breakOff)
								}
							}()

							err := e.call(t, ctx, memoryClient(server, timeout, false), "http://provider.test")
							elapsed := time.Since(start)
							sentinel := e.sentinel
							if status == http.StatusOK {
								sentinel = e.okSentinel
							}
							if err == nil || !errors.Is(err, sentinel) {
								t.Fatalf("error = %v, want %v", err, sentinel)
							}
							text, statusText := err.Error(), "status "+strconv.Itoa(status)
							if strings.Contains(text, "last reply") {
								t.Errorf("error = %v, names an earlier reply", err)
							}
							if sh.declared > maxReply || sh.sent > maxReply {
								if !errors.Is(err, errReplyTooLarge) || !strings.Contains(text, statusText+": the reply is too large") ||
									strings.Contains(text, "invalid_request") || ender.cause(err, ctx, elapsed) {
									t.Errorf("error = %v, want errReplyTooLarge, %q, no code and no cause", err, statusText)
								}
								return
							}
							if errors.Is(err, errReplyTooLarge) || !ender.cause(err, ctx, elapsed) {
								t.Errorf("error = %v after %v (caller's context: %v), want the cause of the end and not too large", err, elapsed, ctx.Err())
							}
							want := statusText + ": reading the reply: "
							if status != http.StatusOK {
								want = statusText + ": invalid_request; reading the reply: "
							}
							if !strings.Contains(text, want) {
								t.Errorf("error = %v, want %q", err, want)
							}
						})
					})
				}
			}
		}
	}
}

// TestReadReply_EndsWhileRetriedReplyIsRead covers a 503 that is to be
// retried and stalls while it is read: when the caller cancels, its deadline
// ends or the client's timeout passes, the call ends at once with that cause,
// after "last reply: status 503", without its code; when the connection
// breaks, the request is tried again and the newest reply, a short 503, is
// the final one.
func TestReadReply_EndsWhileRetriedReplyIsRead(t *testing.T) {
	for endpointName, e := range replyEndpoints() {
		for enderName, ender := range replyEnders() {
			t.Run(endpointName+"/"+enderName, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					stalled, breakOff := make(chan struct{}), make(chan struct{})
					var requests atomic.Int32
					server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						io.Copy(io.Discard, r.Body)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusServiceUnavailable)
						if requests.Add(1) > 1 {
							io.WriteString(w, `{"error":"temporarily_unavailable"}`)
							return
						}
						io.WriteString(w, replyStart+strings.Repeat("a", 1<<10))
						w.(http.Flusher).Flush()
						close(stalled)
						select {
						case <-r.Context().Done():
						case <-breakOff:
							panic(http.ErrAbortHandler)
						}
					}))
					ctx, cancel, timeout := enderSetup(t, enderName)
					start := time.Now()
					go func() {
						<-stalled
						synctest.Wait()
						if ender.end != nil {
							ender.end(cancel, breakOff)
						}
					}()

					err := e.call(t, ctx, memoryClient(server, timeout, false), "http://provider.test")
					elapsed := time.Since(start)
					if err == nil || !errors.Is(err, e.sentinel) || errors.Is(err, errReplyTooLarge) {
						t.Fatalf("error = %v, want %v and not too large", err, e.sentinel)
					}
					text := err.Error()
					if enderName == "the connection breaks" {
						if !strings.Contains(text, "status 503: temporarily_unavailable") || strings.Contains(text, "last reply") || requests.Load() != 3 {
							t.Errorf("error = %v after %d requests, want the final short 503 after 3", err, requests.Load())
						}
						return
					}
					if !strings.Contains(text, "last reply: status 503; then: ") || strings.Contains(text, "invalid_request") || !ender.cause(err, ctx, elapsed) {
						t.Errorf("error = %v after %v (caller's context: %v), want %q, no code and the cause", err, elapsed, ctx.Err(), "last reply: status 503; then: ")
					}
					if n := requests.Load(); n != 1 {
						t.Errorf("the endpoint got %d requests, want 1", n)
					}
				})
			})
		}
	}
}

// tokenConfig is a configuration whose token endpoint is url.
func tokenConfig(t *testing.T, url string) *Config {
	return &Config{
		Provider:     newTestProvider(url+"/auth", url),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "https://app.example/callback",
		Timeout:      time.Minute,
	}
}

// replyOf is a reply with status and body r, of unknown length.
func replyOf(status int, r io.Reader) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(r), ContentLength: -1}
}
