package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The credentials the echo tests send, each easy to find in an error text.
const (
	echoedSecret   = "client-secret-7f3a9c"
	echoedPassword = "password-51be2d"
	echoedToken    = "token-c94e01"
)

// echoServer answers every request with status and a reply that repeats what
// the client sent: the form, the password of HTTP Basic authentication and the
// Authorization header. shape says where the echo goes: "text" is the whole
// reply, "description" an RFC 6749 error_description beside a valid code,
// and "code" the error code itself.
func echoServer(t *testing.T, status int, shape string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		form, _ := io.ReadAll(r.Body)
		echo := string(form)
		if _, password, ok := r.BasicAuth(); ok {
			echo += " " + password
		}
		echo += " " + r.Header.Get("Authorization")

		reply := []byte(echo)
		switch shape {
		case "description":
			reply, _ = json.Marshal(map[string]string{"error": "invalid_request", "error_description": echo})
		case "code":
			reply, _ = json.Marshal(map[string]string{"error": echo})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write(reply)
	}))
	t.Cleanup(server.Close)
	return server
}

// replyCalls are the requests of pkg/oauth that send a credential, each
// returning its error.
var replyCalls = map[string]func(t *testing.T, serverURL string) error{
	"password grant": func(t *testing.T, serverURL string) error {
		handler := newFlowHandler(&Config{
			Provider:     newTestProvider(serverURL+"/auth", serverURL+"/token"),
			ClientID:     "test-client",
			ClientSecret: sealedForTest(t, echoedSecret),
		}, newDefaultHTTPClient(30*time.Second, nil, false))
		_, err := handler.authenticatePassword(context.Background(), "alice", sealedForTest(t, echoedPassword))
		return err
	},
	"refresh": func(t *testing.T, serverURL string) error {
		handler := newFlowHandler(&Config{
			Provider:     newTestProvider(serverURL+"/auth", serverURL+"/token"),
			ClientID:     "test-client",
			ClientSecret: sealedForTest(t, echoedSecret),
		}, newDefaultHTTPClient(30*time.Second, nil, false))
		_, err := handler.refreshToken(context.Background(), sealedForTest(t, echoedToken))
		return err
	},
	"introspection": func(t *testing.T, serverURL string) error {
		validator, err := newTokenValidator(&Config{
			ClientID:     "test-client",
			ClientSecret: sealedForTest(t, echoedSecret),
			Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: serverURL},
		}, newDefaultHTTPClient(30*time.Second, nil, false))
		if err != nil {
			t.Fatalf("newTokenValidator() failed: %v", err)
		}
		defer validator.Close()
		_, err = validator.introspectToken(context.Background(), sealedForTest(t, echoedToken))
		return err
	},
	"userinfo": func(t *testing.T, serverURL string) error {
		client := newUserInfoClient(http.DefaultClient, &Config{}, nil)
		_, err := client.fetchUserInfo(context.Background(), serverURL, sealedForTest(t, echoedToken))
		return err
	},
}

// TestReplyErrorsLeaveOutTheEcho covers a provider or a gateway that repeats
// the request in its reply: the error keeps the status and a valid RFC 6749
// error code, and none of the credentials.
func TestReplyErrorsLeaveOutTheEcho(t *testing.T) {
	for name, call := range replyCalls {
		for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			for _, shape := range []string{"text", "description", "code"} {
				t.Run(name+"/"+strconv.Itoa(status)+"/"+shape, func(t *testing.T) {
					t.Parallel()
					err := call(t, echoServer(t, status, shape).URL)
					if err == nil {
						t.Fatal("the call succeeded, want an error")
					}
					for _, credential := range []string{echoedSecret, echoedPassword, echoedToken} {
						if strings.Contains(err.Error(), credential) {
							t.Errorf("error = %q, carries %q", err, credential)
						}
					}
					if status != http.StatusOK && !strings.Contains(err.Error(), "status "+strconv.Itoa(status)) {
						t.Errorf("error = %q, want the status %d in it", err, status)
					}
					if shape == "description" && name != "userinfo" && !strings.Contains(err.Error(), "invalid_request") {
						t.Errorf("error = %q, want the error code invalid_request in it", err)
					}
				})
			}
		}
	}
}

// TestReplyErrorsLeaveOutTheDecoderText covers a reply that is not the JSON
// expected: encoding/json quotes parts of it in its errors.
func TestReplyErrorsLeaveOutTheDecoderText(t *testing.T) {
	const marker = "98765432123456789"
	for name, reply := range map[string]string{
		"a number for a string": `{"issuer":` + marker + `,"sub":` + marker + `,"active":` + marker + `,"access_token":` + marker + `}`,
		"not JSON":              marker + `x`,
	} {
		calls := map[string]func(t *testing.T, serverURL string) error{
			"discovery": func(t *testing.T, serverURL string) error {
				_, err := newDiscoveryClient(http.DefaultClient, &OIDCConfig{}).fetchDiscovery(context.Background(), serverURL)
				return err
			},
		}
		for callName, call := range replyCalls {
			calls[callName] = call
		}
		for callName, call := range calls {
			t.Run(name+"/"+callName, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(reply))
				}))
				defer server.Close()

				err := call(t, server.URL)
				if err == nil {
					t.Fatal("the call succeeded, want an error")
				}
				if strings.Contains(err.Error(), marker) {
					t.Errorf("error = %q, quotes the reply", err)
				}
			})
		}
	}
}

// endingContext is a context that a test ends, with err, by calling end.
type endingContext struct {
	context.Context
	done chan struct{}
	err  error
	once sync.Once
}

func newEndingContext(err error) *endingContext {
	return &endingContext{Context: context.Background(), done: make(chan struct{}), err: err}
}

func (c *endingContext) Done() <-chan struct{} { return c.done }

func (c *endingContext) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

func (c *endingContext) end() { c.once.Do(func() { close(c.done) }) }

// stalledServer answers with status, sends the headers and part of the body,
// marked with the header X-Stalled, then waits until the client goes away. The
// first quick requests get a complete reply, so that a retrying client reaches
// the stalled one.
func stalledServer(t *testing.T, status int, quick int32) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if requests.Add(1) <= quick {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("X-Stalled", "yes")
		w.WriteHeader(status)
		w.Write([]byte(`{"error":"temporarily_unavailable","access_token":"a`))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	return server
}

// headersTransport is a transport that closes the returned channel once it
// has the headers of a reply marked X-Stalled, so that a test can end the
// context while the body is read.
func headersTransport(t *testing.T) (http.RoundTripper, <-chan struct{}) {
	t.Helper()
	base := http.DefaultTransport.(*http.Transport).Clone()
	t.Cleanup(base.CloseIdleConnections)
	seen := make(chan struct{})
	var once sync.Once
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(r)
		if err == nil && resp.Header.Get("X-Stalled") != "" {
			once.Do(func() { close(seen) })
		}
		return resp, err
	}), seen
}

// TestReplyReadKeepsTheContextError ends the context while the body of a
// reply is read: the caller can match both the failure and the reason.
func TestReplyReadKeepsTheContextError(t *testing.T) {
	type call struct {
		sentinel []error // by status: 200, then any other
		retries  bool
		do       func(t *testing.T, ctx context.Context, serverURL string, rt http.RoundTripper) error
	}
	calls := map[string]call{
		"token exchange": {[]error{ErrTokenExchangeFailed, ErrTokenExchangeFailed}, true, func(t *testing.T, ctx context.Context, serverURL string, rt http.RoundTripper) error {
			handler := newFlowHandler(&Config{
				Provider:     newTestProvider(serverURL+"/auth", serverURL+"/token"),
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
			}, &defaultHTTPClient{client: &http.Client{Transport: &retryTransport{base: rt}}})
			_, err := handler.authenticateClientCredentials(ctx)
			return err
		}},
		"introspection": {[]error{ErrIntrospectionFailed, ErrIntrospectionFailed}, true, func(t *testing.T, ctx context.Context, serverURL string, rt http.RoundTripper) error {
			validator, err := newTokenValidator(&Config{
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
				Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: serverURL},
			}, &defaultHTTPClient{client: &http.Client{Transport: &retryTransport{base: rt}}})
			if err != nil {
				t.Fatalf("newTokenValidator() failed: %v", err)
			}
			defer validator.Close()
			_, err = validator.introspectToken(ctx, sealedForTest(t, "test-token"))
			return err
		}},
		"userinfo": {[]error{ErrOIDCInvalidUserInfo, ErrOIDCUserInfoFailed}, false, func(t *testing.T, ctx context.Context, serverURL string, rt http.RoundTripper) error {
			_, err := newUserInfoClient(&http.Client{Transport: rt}, &Config{}, nil).fetchUserInfo(ctx, serverURL, sealedForTest(t, "test-token"))
			return err
		}},
		"discovery": {[]error{ErrOIDCDiscoveryFailed, ErrOIDCDiscoveryFailed}, false, func(t *testing.T, ctx context.Context, serverURL string, rt http.RoundTripper) error {
			_, err := newDiscoveryClient(&http.Client{Transport: rt}, &OIDCConfig{}).fetchDiscovery(ctx, serverURL)
			return err
		}},
	}
	for name, c := range calls {
		for i, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
			for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
				t.Run(name+"/"+strconv.Itoa(status)+"/"+want.Error(), func(t *testing.T) {
					t.Parallel()
					quick := int32(0)
					if c.retries && status != http.StatusOK {
						quick = 2
					}
					server := stalledServer(t, status, quick)
					rt, seen := headersTransport(t)
					ctx := newEndingContext(want)
					go func() {
						<-seen
						ctx.end()
					}()

					err := c.do(t, ctx, server.URL, rt)
					if !errors.Is(err, c.sentinel[i]) || !errors.Is(err, want) {
						t.Errorf("error = %v, want %v and %v", err, c.sentinel[i], want)
					}
				})
			}
		}
	}
}

// TestReplyErrorCode pins which error members reach an error text.
func TestReplyErrorCode(t *testing.T) {
	for raw, want := range map[string]struct {
		code    string
		present bool
	}{
		``:                                  {"", false},
		`null`:                              {"", false},
		`""`:                                {"", false},
		`"invalid_grant"`:                   {"invalid_grant", true},
		`"authorization_pending"`:           {"authorization_pending", true},
		`"bad_verification_code"`:           {"bad_verification_code", true},
		`"interaction_required"`:            {"interaction_required", true},
		`"token-c94e01"`:                    {"", true},
		`"client-secret-7f3a9c"`:            {"", true},
		`"Invalid_Grant"`:                   {"", true},
		`"invalid_grant "`:                  {"", true},
		`"invalid\u005fgrant"`:              {"invalid_grant", true},
		`"invalid\u005Fgrant"`:              {"invalid_grant", true},
		`"\u0069nvalid_grant"`:              {"invalid_grant", true},
		`"invalid\/grant"`:                  {"", true},
		`"\u0049nvalid_grant"`:              {"", true},
		`"invalid\u00e9grant"`:              {"", true},
		`"invalid_grant\u0000"`:             {"", true},
		`"invalid grant"`:                   {"", true},
		`"a\\b"`:                            {"", true},
		"\"caf\xc3\xa9\"":                   {"", true},
		`7`:                                 {"", true},
		`["invalid_grant"]`:                 {"", true},
		`"` + strings.Repeat("a", 65) + `"`: {"", true},
	} {
		code, present := replyErrorCode(json.RawMessage(raw))
		if code != want.code || present != want.present {
			t.Errorf("replyErrorCode(%s) = %q, %v, want %q, %v", raw, code, present, want.code, want.present)
		}
	}
}

// TestReplyErrorsLeaveOutASingleEchoedCredential covers a provider that puts
// one submitted credential, alone, in the error member: it is short and made
// of the characters RFC 6749 allows, so only a list of known codes keeps it
// out of the error text.
func TestReplyErrorsLeaveOutASingleEchoedCredential(t *testing.T) {
	credentials := []string{echoedSecret, echoedPassword, echoedToken}
	for name, call := range replyCalls {
		for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			for _, echoed := range credentials {
				t.Run(name+"/"+strconv.Itoa(status)+"/"+echoed, func(t *testing.T) {
					t.Parallel()
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						reply, _ := json.Marshal(map[string]string{"error": echoed})
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(status)
						w.Write(reply)
					}))
					t.Cleanup(server.Close)

					err := call(t, server.URL)
					if err == nil {
						t.Fatal("the call succeeded, want an error")
					}
					for _, credential := range credentials {
						if strings.Contains(err.Error(), credential) {
							t.Errorf("error = %q, carries %q", err, credential)
						}
					}
					if name != "userinfo" && !strings.Contains(err.Error(), "status "+strconv.Itoa(status)) {
						t.Errorf("error = %q, want the status %d in it", err, status)
					}
				})
			}
		}
	}
}
