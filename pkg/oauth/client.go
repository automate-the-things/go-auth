package oauth

import (
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"syscall"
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
// error that follows a reply names that reply here, and only here. The text of
// an error holds nothing a provider's reply said beyond that.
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
// returned here do not name it. A redirect whose target cannot be requested is
// tried once. A context that ends during the wait ends the call at once.
func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	const maxAttempts = 3
	const initialBackoff = 100 * time.Millisecond

	ctx := req.Context()
	canReplay := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	backoff := initialBackoff

	// net/http sets Response on a request that follows a redirect.
	usable := req.Response == nil || usableTarget(req.URL)
	if usable {
		recordFollowed(ctx)
	}

	for attempt := 1; ; attempt++ {
		resp, err := t.base.RoundTrip(req)
		if resp != nil {
			// Recorded before the reply is drained or returned, so that a
			// timeout while its body is read does not lose its status.
			recordReply(ctx, resp.StatusCode, fmt.Sprintf("status %d", resp.StatusCode))
		}
		if err != nil {
			// Only a known failure of the connection is tried again. Any
			// other error that is not the end of the request means that the
			// provider sent bytes that are not a valid HTTP reply: it may
			// have handled the request, so it is not sent again. That is
			// decided from the error, not from the clock, so that a deadline
			// that passes as the reply arrives does not hide it.
			ended, connection := requestEnded(req), transportFailure(err)
			if !connection && !requestCanceled(ctx, err) {
				recordMalformed(ctx)
			}
			if ended || !connection {
				return resp, err
			}
		} else if !shouldRetry(resp) {
			if followedRedirect(req, resp) {
				recordRedirectCode(ctx, resp)
			}
			return resp, nil
		}
		if attempt == maxAttempts || !canReplay || !usable {
			return resp, err
		}
		if resp != nil {
			// The same reply, now with its known error code, or the fact
			// that it is too large.
			description, tooLarge := drainReply(resp, sizesReplies(ctx))
			recordReply(ctx, resp.StatusCode, description)
			if tooLarge {
				recordTooLarge(ctx)
			}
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

// redirectSlurp is the most of a redirect's body that net/http reads before it
// follows the redirect, and it reads it only when the declared length is
// unknown or at most that: maxBodySlurpSize in Client.do of net/http/client.go
// (Go 1.27). Reading no more keeps a working redirect as fast as before.
const redirectSlurp = 2 << 10

// followedRedirect reports whether net/http follows resp, the reply to req, as
// redirectBehavior and Client.do of net/http/client.go decide: a 301, 302 or
// 303, or a 307 or 308 whose request body can be sent again, with a Location.
// Any other redirect, such as a 304 or a 300, is returned to the caller.
func followedRedirect(req *http.Request, resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
	case http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		if req.GetBody == nil && req.Body != nil && req.Body != http.NoBody {
			return false
		}
	default:
		return false
	}
	return resp.Header.Get("Location") != ""
}

// recordRedirectCode records resp, a redirect that net/http is about to
// follow and then close, with its known error code, as replyStatus gives it.
// A redirect that is followed is not a document, so its size is not decided:
// a long one is not too large, it only leaves its code unread.
// It reads what net/http would read (redirectSlurp) and gives it back before
// the rest of the body; Close closes the original body. A read that fails is
// taken as a cut body, and nothing read leaves the plain status.
func recordRedirectCode(ctx context.Context, resp *http.Response) {
	if resp.ContentLength > redirectSlurp {
		return
	}
	start, err := io.ReadAll(io.LimitReader(resp.Body, redirectSlurp))
	resp.Body = &prefixedBody{start: start, rest: resp.Body}
	recordReply(ctx, resp.StatusCode, replyStatus(resp.StatusCode, start, err != nil || len(start) == redirectSlurp))
}

// prefixedBody is a reply body whose start was read ahead: it reads start,
// then rest, and wipes start once it was read or the body closed.
type prefixedBody struct {
	mu    sync.Mutex
	start []byte
	rest  io.ReadCloser
}

func (b *prefixedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if len(b.start) > 0 {
		n := copy(p, b.start)
		enclave.Wipe(b.start[:n])
		b.start = b.start[n:]
		b.mu.Unlock()
		return n, nil
	}
	b.mu.Unlock()
	return b.rest.Read(p)
}

func (b *prefixedBody) Close() error {
	b.mu.Lock()
	enclave.Wipe(b.start)
	b.start = nil
	b.mu.Unlock()
	return b.rest.Close()
}

// drainReply reads and closes a reply that is about to be retried and returns
// its status and error code as replyStatus describes them; the rest of the
// body is left out. At most maxErrorReply bytes are read, and a known code
// before that cutoff is kept. With measure, the reply's size is decided as
// readSizedErrorReply decides it, and a reply that is too large is described
// as such.
func drainReply(resp *http.Response, measure bool) (description string, tooLarge bool) {
	defer resp.Body.Close()
	body, cut, tooLarge, err := readSizedErrorReply(errRetriedReply, resp, measure)
	if tooLarge {
		return fmt.Sprintf("status %d: %v", resp.StatusCode, errReplyTooLarge), true
	}
	if err != nil {
		return fmt.Sprintf("status %d", resp.StatusCode), false
	}
	defer enclave.Wipe(body)
	return replyStatus(resp.StatusCode, body, cut), false
}

// errRetriedReply is the sentinel readErrorReply needs for a reply that is
// drained before a retry; its error is never returned.
var errRetriedReply = errors.New("oauth: retried reply")

// afterReplyError is the error of a client request that failed after the
// provider had replied to an earlier attempt or redirect of it. Its text names
// the newest reply once, by its status and known error code as replyStatus
// gives them, and what failed then. It unwraps to the error of http.Client, so
// that errors.Is and errors.As reach the cause. A caller that must act on the newest status
// reads it from the replyRecorder.
type afterReplyError struct {
	description string
	err         error
}

func (e *afterReplyError) Error() string {
	return "last reply: " + e.description + "; then: " + e.err.Error()
}

func (e *afterReplyError) Unwrap() error { return e.err }

// redactedError replaces the text of an error that can quote a provider's
// reply, such as the URL of a redirect or a malformed header. The error itself
// stays reachable by unwrapping.
type redactedError struct {
	text string
	err  error
}

func (e *redactedError) Error() string { return e.text }

func (e *redactedError) Unwrap() error { return e.err }

// redact gives err a text that names only the kind of its failure.
func redact(err error) error {
	kind, _, _ := failureKind(err)
	return &redactedError{text: kind, err: err}
}

// redactURL is redact for the error of a request whose URL came from a
// provider's reply, such as a userinfo endpoint of the discovery document: the
// text names only the kind of failure, in the fixed words of failureKind, and
// so no part of the URL, also not through a DNS, dial, TLS or proxy error. The
// newest reply that an afterReplyError names is kept. It works on the error of
// any HTTPClient, one that knows no replyRecorder too.
func redactURL(err error) error {
	var after *afterReplyError
	if errors.As(err, &after) {
		return &afterReplyError{description: after.description, err: redact(after.err)}
	}
	return redact(err)
}

// redactUnlessLocal keeps the text of err, an error of http.Client for a
// request that was not redirected, when the text comes from this side of the
// connection. Any other, such as one that quotes a malformed reply, is
// replaced by the request's method and URL and the kind of failure.
func redactUnlessLocal(err error) error {
	kind, local, _ := failureKind(err)
	if local {
		return err
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		kind = fmt.Sprintf("%s %q: %s", urlErr.Op, urlErr.URL, kind)
	}
	return &redactedError{text: kind, err: err}
}

// failureKind describes the kind of a failed request or read in fixed words.
// local reports whether the text of err, apart from a redirect's URL, is known
// to hold nothing of a reply. transport reports whether err is a known failure
// of the connection: refused or broken, a host name that cannot be resolved, a
// timeout or a TLS failure. A reply that is not valid HTTP, such as a malformed
// status line or header, gives an error that is neither.
func failureKind(err error) (kind string, local, transport bool) {
	var (
		netErr  net.Error
		dnsErr  *net.DNSError
		opErr   *net.OpError
		certErr *tls.CertificateVerificationError
		tlsErr  tls.RecordHeaderError
		corrupt flate.CorruptInputError
	)
	isOp := errors.As(err, &opErr)
	switch {
	case errors.Is(err, context.Canceled):
		return "context canceled", true, false
	case errors.As(err, &netErr) && netErr.Timeout():
		// The timeout of http.Client copies the text of the error it replaces.
		return "timeout", isOp, true
	case errors.As(err, &dnsErr):
		return "the host name cannot be resolved", true, true
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused", true, true
	case errors.As(err, &certErr), errors.As(err, &tlsErr), errors.Is(err, http.ErrSchemeMismatch):
		return "TLS failure", true, true
	case isOp:
		return "network failure", true, true
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection ended early", true, true
	case errors.Is(err, gzip.ErrHeader), errors.Is(err, gzip.ErrChecksum), errors.As(err, &corrupt):
		return "corrupt compressed data", true, false
	}
	return "unrecognized failure", false, false
}

// transportFailure reports whether err is a known failure of the connection,
// as failureKind describes it.
func transportFailure(err error) bool {
	_, _, transport := failureKind(err)
	return transport
}

// unusableRedirectText is the text of a failed call whose newest reply is a
// redirect that cannot be followed.
const unusableRedirectText = "unusable redirect"

// usableTarget reports whether a redirect's target can be requested at all:
// an http or https URL with a host and, if any, a valid port.
func usableTarget(target *url.URL) bool {
	if (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" {
		return false
	}
	if target.Port() == "" {
		return true
	}
	_, err := strconv.ParseUint(target.Port(), 10, 16)
	return err == nil
}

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
	redirected  bool // a redirect was among the replies
	unfollowed  bool // the newest reply is a redirect that led to no request
	malformed   bool // the newest reply is not valid HTTP
	tooLarge    bool // the newest reply is longer than maxReply
	// sized makes a retried reply be read as readSizedErrorReply reads it
	// with measure, so that tooLarge is known; set before the request starts.
	sized bool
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
		rec.unfollowed = status >= 300 && status < 400
		rec.malformed = false
		rec.tooLarge = false
		rec.redirected = rec.redirected || rec.unfollowed
		rec.mu.Unlock()
	}
}

// recordFollowed notes in the replyRecorder of ctx, if any, that a request is
// sent after the newest reply.
func recordFollowed(ctx context.Context) {
	if rec, ok := ctx.Value(replyRecorderKey{}).(*replyRecorder); ok {
		rec.mu.Lock()
		rec.unfollowed = false
		rec.mu.Unlock()
	}
}

// recordMalformed notes in the replyRecorder of ctx, if any, that the newest
// reply is not valid HTTP. It is a reply, so it decides as a 4xx does.
func recordMalformed(ctx context.Context) {
	if rec, ok := ctx.Value(replyRecorderKey{}).(*replyRecorder); ok {
		rec.mu.Lock()
		rec.malformed = true
		rec.mu.Unlock()
	}
}

// The errors of net/http for a request whose Cancel channel was closed, as
// http.Client does when its own timeout expires: while the request waits for
// a connection, and later. net/http does not export them, so only their exact
// text identifies them; TestRetryTransport_CancellationErrors holds both
// against the real transport.
const (
	requestCanceledText        = "net/http: request canceled"
	canceledWaitingForConnText = "net/http: request canceled while waiting for connection"
)

// requestCanceled reports whether err, as the transport returned it for a
// request with context ctx, is the end of the request and not a reply: the
// error of a context that was canceled or ran out of time, the cause the
// caller gave its context, or one of the errors net/http returns when the
// request's Cancel channel is closed.
func requestCanceled(ctx context.Context, err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if cause := context.Cause(ctx); cause != nil && errors.Is(err, cause) {
		return true
	}
	text := err.Error()
	return text == requestCanceledText || text == canceledWaitingForConnText
}

// requestEnded reports whether req was canceled or ran out of time, and so
// gets no other attempt. The HTTP client's own timeout can end the request
// just before its context, which has the same deadline, reports it, with an
// error that names neither. The deadline is thus compared with the time as
// well. It does not tell whether a failed attempt got a reply: see
// requestCanceled.
func requestEnded(req *http.Request) bool {
	ctx := req.Context()
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// afterReply adds the newest recorded reply, if any, to err, whose text is
// replaced where it can quote a reply.
func (r *replyRecorder) afterReply(err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.unfollowed:
		err = &redactedError{text: unusableRedirectText, err: err}
	case r.redirected:
		err = redact(err)
	default:
		err = redactUnlessLocal(err)
	}
	if r.status == 0 {
		return err
	}
	return &afterReplyError{description: r.description, err: err}
}

// unusableRedirect reports, for a request that failed, whether the newest
// reply is a redirect that could not be followed: its Location is malformed,
// its target cannot be requested, or it is one redirect too many.
func (r *replyRecorder) unusableRedirect() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unfollowed
}

// malformedReply reports, for a request that failed, whether the newest reply
// is not valid HTTP, also when network failures or the HTTP client's own
// timeout ended the later attempts.
func (r *replyRecorder) malformedReply() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.malformed
}

// tooLargeReply reports, for a request that failed, whether the newest reply
// was longer than maxReply, also when network failures or the HTTP client's
// own timeout ended the later attempts.
func (r *replyRecorder) tooLargeReply() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tooLarge
}

// sizesReplies reports whether the replyRecorder of ctx, if any, asks for the
// size of a retried reply.
func sizesReplies(ctx context.Context) bool {
	rec, ok := ctx.Value(replyRecorderKey{}).(*replyRecorder)
	if !ok {
		return false
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.sized
}

// recordTooLarge notes in the replyRecorder of ctx, if any, that the newest
// reply is longer than maxReply. It is a refusal, as a 4xx is.
func recordTooLarge(ctx context.Context) {
	if rec, ok := ctx.Value(replyRecorderKey{}).(*replyRecorder); ok {
		rec.mu.Lock()
		rec.tooLarge = true
		rec.mu.Unlock()
	}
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
	return resp.StatusCode == http.StatusTooManyRequests || serverError(resp.StatusCode)
}

// serverError reports whether status is a 5xx. net/http accepts any status
// of three digits, and one from 600 to 999 is not a server error.
func serverError(status int) bool {
	return status >= 500 && status <= 599
}
