package oauth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/jeremyhahn/go-enclave"
)

// HTTPClient defines the interface for making HTTP requests.
// This abstraction allows for testing and custom implementations.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// defaultHTTPClient is a production HTTP client with sensible defaults.
type defaultHTTPClient struct {
	client *http.Client
}

// newDefaultHTTPClient creates an HTTP client optimized for OAuth operations.
func newDefaultHTTPClient(timeout time.Duration, tlsConfig *tls.Config, insecureSkipVerify bool) HTTPClient {
	// Create custom TLS config
	customTLS := tlsConfig
	if customTLS == nil {
		customTLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	} else {
		// Clone to avoid modifying the original
		customTLS = tlsConfig.Clone()
	}

	if customTLS.MinVersion < tls.VersionTLS12 {
		customTLS.MinVersion = tls.VersionTLS12
	}

	if insecureSkipVerify {
		customTLS.InsecureSkipVerify = true // #nosec G402 -- only when the caller sets Config.InsecureSkipVerify (off by default, documented as not recommended)
	}

	// Create transport with optimized settings
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       customTLS,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
	}

	return &defaultHTTPClient{
		client: &http.Client{
			Timeout:   timeout,
			Transport: &retryTransport{base: transport},
		},
	}
}

// Do executes the HTTP request. The request's context carries a
// replyRecorder, the one the caller put there or a new one, so that the newest
// provider reply is known across all retries and redirects of the call. An
// error that follows a reply names that reply here, and only here.
func (c *defaultHTTPClient) Do(req *http.Request) (*http.Response, error) {
	replies, ok := req.Context().Value(replyRecorderKey{}).(*replyRecorder)
	if !ok {
		var ctx context.Context
		ctx, replies = withReplyRecorder(req.Context())
		req = req.WithContext(ctx)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return resp, replies.afterReply(err)
	}
	return resp, nil
}

// retryTransport wraps an http.RoundTripper with retry logic for transient failures.
type retryTransport struct {
	base http.RoundTripper
}

// RoundTrip implements http.RoundTripper with retry logic. A network error, a
// 5xx and a 429 are tried again with the whole request body, unless the request
// has a body and no GetBody to replay it. When the attempts run out the caller
// gets the last response or error. Every reply is recorded in the replyRecorder
// of the request's context, if any; net/http calls RoundTrip again for each
// redirect, so the newest reply is kept there and not here, and the errors
// returned here do not name it. A context that ends during the wait ends the
// call at once.
func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	const maxAttempts = 3
	const initialBackoff = 100 * time.Millisecond

	ctx := req.Context()
	canReplay := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	backoff := initialBackoff

	for attempt := 1; ; attempt++ {
		resp, err := t.base.RoundTrip(req)
		if resp != nil {
			// Recorded before the reply is drained or returned, so that a
			// timeout while its body is read does not lose its status.
			recordReply(ctx, resp.StatusCode, fmt.Sprintf("status %d", resp.StatusCode))
		}
		if err == nil && !shouldRetry(resp) {
			return resp, nil
		}
		if attempt == maxAttempts || !canReplay || (err != nil && ctx.Err() != nil) {
			return resp, err
		}
		if resp != nil {
			// The same reply, now with its known error code.
			recordReply(ctx, resp.StatusCode, drainReply(resp))
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		backoff *= 2

		// The transport consumed and closed the body: send a fresh one, on a
		// copy, because a RoundTripper must not modify its request.
		if req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			req = req.Clone(ctx)
			req.Body = body
		}
	}
}

// drainReply reads and closes a reply that is about to be retried and returns
// its status and error code as replyStatus describes them; the rest of the
// body is left out. At most maxErrorReply bytes are read, and a known code
// before that cutoff is kept.
func drainReply(resp *http.Response) string {
	defer resp.Body.Close()
	body, cut, err := readErrorReply(errRetriedReply, resp.StatusCode, resp.Body)
	if err != nil {
		return fmt.Sprintf("status %d", resp.StatusCode)
	}
	defer enclave.Wipe(body)
	return replyStatus(resp.StatusCode, body, cut)
}

// errRetriedReply is the sentinel readErrorReply needs for a reply that is
// drained before a retry; its error is never returned.
var errRetriedReply = errors.New("oauth: retried reply")

// afterReplyError is the error of a client request that failed after the
// provider had replied to an earlier attempt or redirect of it. Its text names
// the newest reply once, by its status and known error code as replyStatus
// gives them, and it unwraps to the error of http.Client, so that errors.Is
// and errors.As reach the cause. A caller that must act on the newest status
// reads it from the replyRecorder.
type afterReplyError struct {
	description string
	err         error
}

func (e *afterReplyError) Error() string {
	return "last reply: " + e.description + "; then: " + e.err.Error()
}

func (e *afterReplyError) Unwrap() error { return e.err }

// replyRecorder keeps the newest reply that retryTransport received for a
// request whose context carries it, redirects and retries included: its
// status, and its description as replyStatus gives it, which has the known
// error code once a retried reply was drained. It is safe for concurrent use.
// A client that does not use retryTransport records nothing, and newest then
// returns 0.
type replyRecorder struct {
	mu          sync.Mutex
	status      int
	description string
}

// replyRecorderKey is the context key of a replyRecorder.
type replyRecorderKey struct{}

// withReplyRecorder returns a context that carries a new replyRecorder.
func withReplyRecorder(ctx context.Context) (context.Context, *replyRecorder) {
	rec := &replyRecorder{}
	return context.WithValue(ctx, replyRecorderKey{}, rec), rec
}

// recordReply stores a reply's status and description in the replyRecorder
// of ctx, if any.
func recordReply(ctx context.Context, status int, description string) {
	if rec, ok := ctx.Value(replyRecorderKey{}).(*replyRecorder); ok {
		rec.mu.Lock()
		rec.status = status
		rec.description = description
		rec.mu.Unlock()
	}
}

// afterReply adds the newest recorded reply, if any, to err.
func (r *replyRecorder) afterReply(err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status == 0 {
		return err
	}
	return &afterReplyError{description: r.description, err: err}
}

// newest returns the status of the newest recorded reply, or 0 when none was
// recorded.
func (r *replyRecorder) newest() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

// shouldRetry determines if an HTTP response indicates a transient failure.
func shouldRetry(resp *http.Response) bool {
	if resp == nil {
		return true
	}

	// Retry on server errors (5xx) and rate limiting (429)
	return resp.StatusCode == 429 || resp.StatusCode >= 500
}
