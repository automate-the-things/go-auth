package oauth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
)

// refusedTarget is the address of a redirect target that refuses every
// connection; refuseTarget makes a default client's dial refuse it.
const refusedTarget = "refused.test:80"

// refuseTarget makes client, a default client that connectInMemory prepared,
// refuse connections to refusedTarget.
func refuseTarget(client HTTPClient) {
	transport := baseTransport(client)
	// The dial gets the request's host only without a proxy, which the default
	// transport would take from HTTP_PROXY or HTTPS_PROXY.
	transport.Proxy = nil
	inMemory := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == refusedTarget {
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		}
		return inMemory(ctx, network, addr)
	}
}

// redirectWithBody replies status with a Location of location and body. A
// declared length is set only when declare is true.
func redirectWithBody(status int, location, body string, declare bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", location)
		w.Header().Set("Content-Type", "application/json")
		if declare {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
		if !declare {
			w.(http.Flusher).Flush() // the length stays unknown
		}
	}
}

// redirectCodeCases are redirects whose target refuses connections, and the
// description of the redirect the error must carry before "; then: ".
// secret, when set, must not appear in the error.
func redirectCodeCases() map[string]struct {
	reply  func(status int) http.HandlerFunc
	want   string // after "status N"
	secret string
} {
	const target = "http://" + refusedTarget + "/target"
	pad := strings.Repeat("a", redirectSlurp)
	return map[string]struct {
		reply  func(status int) http.HandlerFunc
		want   string
		secret string
	}{
		"a known code": {reply: func(status int) http.HandlerFunc {
			return redirectWithBody(status, target, `{"error":"temporarily_unavailable"}`, true)
		}, want: ": temporarily_unavailable"},
		"a known code before the limit, of an unknown length": {reply: func(status int) http.HandlerFunc {
			return redirectWithBody(status, target, `{"error":"temporarily_unavailable","pad":"`+pad+`"}`, false)
		}, want: ": temporarily_unavailable"},
		"an unknown code": {reply: func(status int) http.HandlerFunc {
			return redirectWithBody(status, target, `{"error":"code-secret-8f2e"}`, true)
		}, want: ": " + errUnrecognizedErrorCode.Error(), secret: "code-secret-8f2e"},
		"a declared length above the limit": {reply: func(status int) http.HandlerFunc {
			return redirectWithBody(status, target, `{"error":"temporarily_unavailable","pad":"`+pad+`"}`, true)
		}},
		"no JSON": {reply: func(status int) http.HandlerFunc {
			return redirectWithBody(status, target, "moved", true)
		}},
	}
}

// checkRedirectCode checks that err names the redirect as want describes it,
// then the refused connection, and not secret.
func checkRedirectCode(t *testing.T, call string, err error, status int, want, secret string) {
	t.Helper()
	text := "<nil>"
	if err != nil {
		text = err.Error()
	}
	if wantText := "last reply: status " + strconv.Itoa(status) + want + "; then: connection refused"; !strings.Contains(text, wantText) {
		t.Errorf("%s error = %q, want it to contain %q", call, text, wantText)
	}
	if secret != "" && strings.Contains(text, secret) {
		t.Errorf("%s error = %q, want it without %q", call, text, secret)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("%s error = %v, want ECONNREFUSED reachable", call, err)
	}
}

// TestRedirectCode_TargetRefused covers a 302 and a 307 whose target refuses
// connections, through a token exchange and a discovery fetch: the error names
// the redirect's status and its known error code, read before net/http
// discards the body, and never an unknown code.
func TestRedirectCode_TargetRefused(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		for name, tt := range redirectCodeCases() {
			t.Run(strconv.Itoa(status)+"/"+name, func(t *testing.T) {
				t.Parallel()
				t.Run("token exchange", func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						provider, err := CustomProvider(ProviderConfig{ProviderName: "redirect", TokenEndpoint: redirectBase + "/start"})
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
						connectInMemory(t, auth.flows.httpClient, redirectServer(t, func(<-chan struct{}) http.HandlerFunc { return tt.reply(status) }, func(<-chan struct{}) http.HandlerFunc { return notSentAgain(t) }))
						refuseTarget(auth.flows.httpClient)

						_, err = auth.AuthenticateClientCredentials(context.Background())
						if !errors.Is(err, ErrTokenExchangeFailed) {
							t.Errorf("AuthenticateClientCredentials() error = %v, want ErrTokenExchangeFailed", err)
						}
						checkRedirectCode(t, "AuthenticateClientCredentials()", err, status, tt.want, tt.secret)
					})
				})
				t.Run("discovery", func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						client := newDefaultHTTPClient(bubbleTimeout, nil, false)
						connectInMemory(t, client, redirectServer(t, func(<-chan struct{}) http.HandlerFunc { return tt.reply(status) }, func(<-chan struct{}) http.HandlerFunc { return notSentAgain(t) }))
						refuseTarget(client)
						dc := newDiscoveryClient(client, &OIDCConfig{Enabled: true, DiscoveryURL: redirectBase + "/start"})

						_, err := dc.fetchDiscovery(context.Background(), redirectBase)
						if !errors.Is(err, ErrOIDCDiscoveryFailed) {
							t.Errorf("fetchDiscovery() error = %v, want ErrOIDCDiscoveryFailed", err)
						}
						checkRedirectCode(t, "fetchDiscovery()", err, status, tt.want, tt.secret)
					})
				})
			})
		}
	}
}

// TestRedirectCode_FollowedRedirectWorks covers a redirect with a body, of a
// declared length and of an unknown one above what is read of it, whose
// target replies: the call succeeds with the target's reply.
func TestRedirectCode_FollowedRedirectWorks(t *testing.T) {
	pad := strings.Repeat("a", 3*redirectSlurp)
	for name, declare := range map[string]bool{"declared length": true, "unknown length": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := newDefaultHTTPClient(bubbleTimeout, nil, false)
				connectInMemory(t, client, redirectServer(t, func(<-chan struct{}) http.HandlerFunc {
					return redirectWithBody(http.StatusFound, "/target", `{"error":"temporarily_unavailable","pad":"`+pad+`"}`, declare)
				}, func(<-chan struct{}) http.HandlerFunc {
					return statusReply(http.StatusOK, `{"ok":true}`)
				}))
				req, err := http.NewRequest(http.MethodGet, redirectBase+"/start", nil)
				if err != nil {
					t.Fatalf("NewRequest() failed: %v", err)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("Do() error = %v, want the target's reply", err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
					t.Errorf("Do() = %d %q, %v, want 200 and the target's body", resp.StatusCode, body, err)
				}
			})
		})
	}
}

// closeTracker is a reply body that notes its Close.
type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error {
	c.closed = true
	return nil
}

// TestRedirectCode_ReturnedRedirectStaysWhole covers a redirect that reaches
// the caller of the transport instead of being followed: its body reads whole,
// what was read ahead first, and Close closes the original body. The code
// before the read-ahead limit is recorded.
func TestRedirectCode_ReturnedRedirectStaysWhole(t *testing.T) {
	body := `{"error":"temporarily_unavailable","pad":"` + strings.Repeat("a", 3*redirectSlurp) + `"}`
	cases := map[string]struct {
		status   int
		location string
		want     string
	}{
		"302 with a Location":  {http.StatusFound, "/target", "status 302: temporarily_unavailable"},
		"300 without Location": {http.StatusMultipleChoices, "", "status 300"},
		"304":                  {http.StatusNotModified, "/target", "status 304"},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			original := &closeTracker{Reader: strings.NewReader(body)}
			transport := &retryTransport{base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				header := http.Header{}
				if tt.location != "" {
					header.Set("Location", tt.location)
				}
				return &http.Response{StatusCode: tt.status, Header: header, ContentLength: -1, Body: original, Request: req}, nil
			})}
			ctx, replies := withReplyRecorder(context.Background())
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, redirectBase+"/start", nil)
			if err != nil {
				t.Fatalf("NewRequest() failed: %v", err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip() error = %v", err)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil || string(got) != body {
				t.Errorf("the body read %d bytes, %v, want the whole body of %d", len(got), err, len(body))
			}
			if err := resp.Body.Close(); err != nil || !original.closed {
				t.Errorf("Close() = %v, closed the original body: %v, want it closed", err, original.closed)
			}
			if replies.description != tt.want {
				t.Errorf("recorded %q, want %q", replies.description, tt.want)
			}
		})
	}
}

// recordingBody is a reply body that serves data, then err or the end, and
// keeps each slice of the reader's buffers it filled.
type recordingBody struct {
	data   []byte
	err    error
	filled [][]byte
	closed bool
}

func (b *recordingBody) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	b.filled = append(b.filled, p[:n])
	return n, nil
}

func (b *recordingBody) Close() error {
	b.closed = true
	return nil
}

// buffers groups the filled slices by the buffer they lie in, in the order
// the reader first used each: slices of one buffer end their capacity at the
// same byte.
func (b *recordingBody) buffers() [][][]byte {
	var groups [][][]byte
	var ends []*byte
	for _, p := range b.filled {
		end := &p[:cap(p)][cap(p)-1]
		i := slices.Index(ends, end)
		if i < 0 {
			ends = append(ends, end)
			groups = append(groups, nil)
			i = len(groups) - 1
		}
		groups[i] = append(groups[i], p)
	}
	return groups
}

// wiped reports whether every slice of group is all zero.
func wiped(group [][]byte) bool {
	for _, p := range group {
		if bytes.Count(p, []byte{0}) != len(p) {
			return false
		}
	}
	return true
}

// TestRedirectCode_WipesReadAhead covers a followed redirect of an unknown
// length whose body is longer than 512 bytes, so that the buffer it is read
// into grows, also one whose body then fails: each buffer outgrown is wiped at
// once, and the last one once the body was read or closed. Returned by the
// transport, the body still reads the same bytes, then the same end; followed
// by net/http, no buffer is left unwiped once the call returns.
func TestRedirectCode_WipesReadAhead(t *testing.T) {
	data := []byte(`{"error":"temporarily_unavailable","pad":"` + strings.Repeat("a", 1500) + `"}`)
	broken := errors.New("the connection broke")
	for name, cause := range map[string]error{"unknown length": nil, "fails after more than 512 bytes": broken} {
		redirect := func() *recordingBody {
			return &recordingBody{data: bytes.Clone(data), err: cause}
		}
		t.Run(name+"/returned by the transport", func(t *testing.T) {
			body := redirect()
			transport := &retryTransport{base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/target"}}, ContentLength: -1, Body: body, Request: req}, nil
			})}
			ctx, replies := withReplyRecorder(context.Background())
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, redirectBase+"/start", nil)
			if err != nil {
				t.Fatalf("NewRequest() failed: %v", err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip() error = %v", err)
			}
			groups := body.buffers()
			if len(groups) < 2 {
				t.Fatalf("the body was read into %d buffers, want it to grow", len(groups))
			}
			for i, group := range groups[:len(groups)-1] {
				if !wiped(group) {
					t.Errorf("buffer %d of %d, outgrown, is not wiped", i+1, len(groups))
				}
			}
			last := groups[len(groups)-1]
			if wiped(last) {
				t.Errorf("the last buffer is wiped before the body was read")
			}
			if want := "status 302: temporarily_unavailable"; replies.description != want {
				t.Errorf("recorded %q, want %q", replies.description, want)
			}
			got, err := io.ReadAll(resp.Body)
			if !bytes.Equal(got, data) || !errors.Is(err, cause) || (cause == nil) != (err == nil) {
				t.Errorf("the body read %d bytes, %v, want the %d bytes sent, then %v", len(got), err, len(data), cause)
			}
			if err := resp.Body.Close(); err != nil || !body.closed {
				t.Errorf("Close() = %v, closed the original body: %v", err, body.closed)
			}
			if !wiped(last) {
				t.Errorf("the last buffer is not wiped after the body was read and closed")
			}
		})
		t.Run(name+"/followed by net/http", func(t *testing.T) {
			var body *recordingBody
			client := &http.Client{Transport: &retryTransport{base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/target" {
					return &http.Response{StatusCode: http.StatusOK, ContentLength: 2, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
				}
				body = redirect()
				return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/target"}}, ContentLength: -1, Body: body, Request: req}, nil
			})}}
			resp, err := client.Get(redirectBase + "/start")
			if err != nil {
				t.Fatalf("Get() error = %v, want the target's reply", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || body == nil {
				t.Fatalf("Get() = %d, redirect sent: %v, want the target's 200 after the redirect", resp.StatusCode, body != nil)
			}
			groups := body.buffers()
			if len(groups) < 2 {
				t.Fatalf("the body was read into %d buffers, want it to grow", len(groups))
			}
			for i, group := range groups {
				if !wiped(group) {
					t.Errorf("buffer %d of %d is not wiped after the redirect was followed", i+1, len(groups))
				}
			}
			if len(body.data) != 0 || !body.closed {
				t.Errorf("net/http left %d bytes unread, closed: %v, want all read and closed", len(body.data), body.closed)
			}
		})
	}
}
