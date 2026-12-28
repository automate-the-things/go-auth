package oauth

import (
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-enclave"
)

// discoveryClient handles OIDC discovery document fetching and caching.
type discoveryClient struct {
	mu         sync.RWMutex
	httpClient HTTPClient
	config     *OIDCConfig
	cache      *OIDCDiscoveryConfig
}

// newDiscoveryClient creates a new discovery client.
func newDiscoveryClient(httpClient HTTPClient, config *OIDCConfig) *discoveryClient {
	return &discoveryClient{
		httpClient: httpClient,
		config:     config,
	}
}

// getDiscovery fetches the OIDC discovery document, using cache if valid.
func (dc *discoveryClient) getDiscovery(ctx context.Context, issuer string) (*OIDCDiscoveryConfig, error) {
	// Check if discovery is disabled
	if dc.config != nil && dc.config.SkipDiscovery {
		if dc.config.Discovery != nil {
			return dc.config.Discovery, nil
		}
		return nil, fmt.Errorf("%w: discovery disabled but no manual configuration provided", ErrOIDCDiscoveryFailed)
	}

	// Check cache first
	dc.mu.RLock()
	cached := dc.cache
	dc.mu.RUnlock()

	ttl := 24 * time.Hour
	if dc.config != nil && dc.config.DiscoveryCacheTTL > 0 {
		ttl = dc.config.DiscoveryCacheTTL
	}

	if cached != nil && !cached.Expired(ttl) {
		return cached, nil
	}

	// Fetch new discovery document
	doc, err := dc.fetchDiscovery(ctx, issuer)
	if err != nil {
		// An expired document stands in only when the provider could not be
		// reached or failed on its side. An explicit provider error, an
		// invalid document and an ended context reach the caller.
		var transient *transientDiscoveryError
		if cached != nil && errors.As(err, &transient) {
			return cached, nil
		}
		return nil, err
	}

	if err := dc.storeDiscovery(doc); err != nil {
		return nil, err
	}

	return doc, nil
}

// storeDiscovery validates doc and makes it the cached discovery document. An
// invalid document leaves the cache as it was.
func (dc *discoveryClient) storeDiscovery(doc *OIDCDiscoveryConfig) error {
	if err := doc.Validate(); err != nil {
		return err
	}

	dc.mu.Lock()
	defer dc.mu.Unlock()
	dc.cache = doc

	return nil
}

// fetchDiscovery retrieves the OIDC discovery document from the provider and
// validates it.
func (dc *discoveryClient) fetchDiscovery(ctx context.Context, issuer string) (*OIDCDiscoveryConfig, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// Determine discovery URL
	discoveryURL := dc.config.DiscoveryURL
	if discoveryURL == "" {
		discoveryURL = buildDiscoveryURL(issuer)
	}

	// Create request
	// The retry transport records every reply here, and the default client
	// uses this recorder for the call, so that the newest reply is known
	// whatever error the HTTP client returns.
	reqCtx, replies := withReplyRecorder(ctx)
	replies.sized = true // a too large 5xx refuses the fetch, also before a retry
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to create discovery request: %v", ErrOIDCDiscoveryFailed, err)
	}

	req.Header.Set("Accept", "application/json")

	// Execute request
	resp, err := dc.httpClient.Do(req)
	if err != nil {
		err = fmt.Errorf("%w: failed to fetch discovery document: %w", ErrOIDCDiscoveryFailed, err)
		// The call failed after the provider had replied: a refusal (4xx) as
		// the newest reply is not transient, also when a network failure or
		// the HTTP client's own timeout ended a later attempt or the reading
		// of that reply. A redirect that cannot be followed is a fault of the
		// reply too, and so is a reply that is not valid HTTP or too large.
		// Only a 5xx or a redirect that was followed leaves the failure to
		// the connection.
		if !transientStatus(replies.newest()) || replies.unusableRedirect() || replies.malformedReply() || replies.tooLargeReply() {
			return nil, err
		}
		return nil, transientUnlessEnded(ctx, err, false)
	}
	defer resp.Body.Close()

	// Check status code
	if resp.StatusCode != http.StatusOK {
		// An oversized reply is a refusal at every status, a 5xx included.
		body, cut, tooLarge, err := readSizedErrorReply(ErrOIDCDiscoveryFailed, resp, true)
		if tooLarge {
			return nil, fmt.Errorf("%w: status %d: %w", ErrOIDCDiscoveryFailed, resp.StatusCode, errReplyTooLarge)
		}
		if err == nil {
			err = statusError(ErrOIDCDiscoveryFailed, resp.StatusCode, body, cut)
			enclave.Wipe(body)
		}
		if serverError(resp.StatusCode) {
			return nil, transientUnlessEnded(ctx, err, true)
		}
		return nil, err
	}

	// A declared length above the limit is refused before the body is read:
	// the provider announced a reply that is refused in any case, so a
	// connection that breaks before the limit does not make it transient.
	if resp.ContentLength > maxReply {
		return nil, fmt.Errorf("%w: status %d: %w", ErrOIDCDiscoveryFailed, resp.StatusCode, errReplyTooLarge)
	}
	body, err := readReply(ErrOIDCDiscoveryFailed, resp.StatusCode, resp.Body)
	if errors.Is(err, errReplyTooLarge) || malformedCompression(resp, err) {
		return nil, err // the provider sent it: not a network failure
	}
	if err != nil {
		return nil, transientUnlessEnded(ctx, err, false)
	}

	// An error member fails the fetch before the document is looked at. It is
	// read on its own, so that a malformed field cannot hide it.
	if err := errorInReply(ErrOIDCDiscoveryFailed, http.StatusOK, body); err != nil {
		return nil, err
	}

	// Parse response
	var doc OIDCDiscoveryConfig
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, undecodableError(ErrOIDCDiscoveryFailed, http.StatusOK)
	}

	// The document is validated here, where the status is still known.
	if err := doc.Validate(); err != nil {
		return nil, fmt.Errorf("%w: status %d", err, http.StatusOK)
	}

	// Set fetch time
	doc.FetchedAt = time.Now()

	return &doc, nil
}

// malformedCompression reports whether err, from reading the body of resp,
// comes from compressed data that cannot be decoded: a bad gzip header or
// checksum, or corrupt deflate data. When the transport decompressed the
// reply, an unexpected end counts too, because a truncated gzip stream cannot
// be told apart from a connection that broke.
func malformedCompression(resp *http.Response, err error) bool {
	var corrupt flate.CorruptInputError
	if errors.Is(err, gzip.ErrHeader) || errors.Is(err, gzip.ErrChecksum) || errors.As(err, &corrupt) {
		return true
	}
	return resp.Uncompressed && errors.Is(err, io.ErrUnexpectedEOF)
}

// transientDiscoveryError marks a failed fetch that an expired cached document
// may stand in for: a 5xx reply, or a known failure of the connection (refused
// or broken, a host name that cannot be resolved, a timeout, the HTTP client's
// own included, or a TLS failure) that no reply came before or whose newest
// earlier reply was a 5xx or a redirect that was followed, also while a 200
// reply within the size limit is read. Every other failure is not transient: a
// 4xx (429 included), a status from 600 to 999, a reply that is not valid HTTP,
// also either one followed by network failures or the client's timeout, a
// redirect that cannot be followed, an oversized reply at any status, 5xx
// included, also as the newest reply before network failures or the client's
// timeout (also one whose read failed with its last byte, or one that declares
// a length above the limit and breaks off before it; see readSizedErrorReply),
// a 200 reply with malformed compressed data, and any
// error that failureKind does not recognize as a failure of the connection.
// The newest reply comes from the replyRecorder of the request, not from the
// client's error. Its text and errors.Is are those of the error it carries.
type transientDiscoveryError struct {
	err error
}

func (e *transientDiscoveryError) Error() string { return e.err.Error() }

func (e *transientDiscoveryError) Unwrap() error { return e.err }

// transientStatus reports whether a discovery request that failed after status
// was its newest reply may still be transient: when no reply was recorded (0),
// after a 5xx, and after a redirect that was followed. A 429 or another 4xx
// refuses the request, and so does any other status, 600 to 999 included.
func transientStatus(status int) bool {
	return status == 0 || serverError(status) || status >= 300 && status <= 399
}

// transientUnlessEnded marks err as transient when ctx has not ended and err
// comes from a 5xx (serverFault) or is a known failure of the connection, as
// transportFailure tells; any other error, and the error of a caller that
// canceled or ran out of time, is returned as it is. The HTTP client's own
// timeout leaves ctx alive and counts as a failure of the connection; the
// caller must first rule out, as the newest reply, a status that
// transientStatus refuses, a reply that is not valid HTTP and an unusable
// redirect.
func transientUnlessEnded(ctx context.Context, err error, serverFault bool) error {
	if ctx.Err() != nil || !serverFault && !transportFailure(err) {
		return err
	}
	return &transientDiscoveryError{err: err}
}

// buildDiscoveryURL constructs the standard OIDC discovery URL from an issuer.
func buildDiscoveryURL(issuer string) string {
	issuer = strings.TrimSpace(issuer)
	issuer = strings.TrimSuffix(issuer, "/")
	return issuer + "/.well-known/openid-configuration"
}

// RefreshDiscovery forces a refresh of the cached discovery document.
func (dc *discoveryClient) RefreshDiscovery(ctx context.Context, issuer string) error {
	doc, err := dc.fetchDiscovery(ctx, issuer)
	if err != nil {
		return err
	}

	return dc.storeDiscovery(doc)
}

// GetCachedDiscovery returns the cached discovery document without fetching.
func (dc *discoveryClient) GetCachedDiscovery() *OIDCDiscoveryConfig {
	dc.mu.RLock()
	defer dc.mu.RUnlock()
	return dc.cache
}

// SetDiscovery manually sets the discovery document (for testing or manual configuration).
func (dc *discoveryClient) SetDiscovery(doc *OIDCDiscoveryConfig) error {
	return dc.storeDiscovery(doc)
}
