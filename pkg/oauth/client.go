package oauth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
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

// Do executes the HTTP request.
func (c *defaultHTTPClient) Do(req *http.Request) (*http.Response, error) {
	return c.client.Do(req)
}

// retryTransport wraps an http.RoundTripper with retry logic for transient failures.
type retryTransport struct {
	base http.RoundTripper
}

// RoundTrip implements http.RoundTripper with retry logic. A network error, a
// 5xx and a 429 are tried again with the whole request body, unless the request
// has a body and no GetBody to replay it. When the attempts run out the caller
// gets the last response or error. An error that follows a provider reply
// keeps the newest reply's status and its known error code, or says that the
// code is unrecognized. A context that ends during the wait ends the call at
// once.
func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	const maxAttempts = 3
	const initialBackoff = 100 * time.Millisecond

	ctx := req.Context()
	canReplay := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	backoff := initialBackoff
	// lastReply is the newest retried reply; its err is set only when returned.
	var lastReply *afterReplyError

	for attempt := 1; ; attempt++ {
		resp, err := t.base.RoundTrip(req)
		if err == nil && !shouldRetry(resp) {
			return resp, nil
		}
		if attempt == maxAttempts || !canReplay || (err != nil && ctx.Err() != nil) {
			return resp, afterReply(lastReply, err)
		}
		if resp != nil {
			lastReply = &afterReplyError{status: resp.StatusCode, description: drainReply(resp)}
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, afterReply(lastReply, ctx.Err())
		case <-timer.C:
		}
		backoff *= 2

		// The transport consumed and closed the body: send a fresh one, on a
		// copy, because a RoundTripper must not modify its request.
		if req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, afterReply(lastReply, err)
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

// afterReplyError is the error of a request whose last attempt failed after
// the provider had replied to an earlier one. It keeps the newest reply's
// status, so that a caller can tell a refusal (4xx) from a failure on the
// provider's side, and its description as replyStatus gives it; it unwraps to
// the cause of the last attempt. http.Client wraps it in a *url.Error, which
// errors.As passes through.
type afterReplyError struct {
	status      int
	description string
	err         error
}

func (e *afterReplyError) Error() string {
	return "last reply: " + e.description + "; then: " + e.err.Error()
}

func (e *afterReplyError) Unwrap() error { return e.err }

// afterReply adds the newest provider reply, if any, to err. err stays
// reachable with errors.Is.
func afterReply(lastReply *afterReplyError, err error) error {
	if err == nil || lastReply == nil {
		return err
	}
	return &afterReplyError{status: lastReply.status, description: lastReply.description, err: err}
}

// shouldRetry determines if an HTTP response indicates a transient failure.
func shouldRetry(resp *http.Response) bool {
	if resp == nil {
		return true
	}

	// Retry on server errors (5xx) and rate limiting (429)
	return resp.StatusCode == 429 || resp.StatusCode >= 500
}
