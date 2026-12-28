package oauth

import (
	"context"
	"errors"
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

// TestErrorReplySize covers an error reply with a known code at the start of
// its body at every endpoint, read through the default client in memory: a
// 400 or a 503 of 2 MiB, declared or chunked, is refused with the endpoint's
// sentinel, the status and errReplyTooLarge, and its code is not named; one
// of exactly maxReply bytes is not too large and keeps its code. A 503 is
// also the earlier reply before network failures, and the error then says
// that the newest reply was too large, again without its code.
func TestErrorReplySize(t *testing.T) {
	endpoints := map[string]struct {
		call     func(t *testing.T, client HTTPClient, url string) error
		sentinel error
	}{
		"token exchange": {func(t *testing.T, client HTTPClient, url string) error {
			_, err := newFlowHandler(tokenConfig(t, url), client).exchangeAuthorizationCode(context.Background(), "code-1")
			return err
		}, ErrTokenExchangeFailed},
		"refresh": {func(t *testing.T, client HTTPClient, url string) error {
			_, err := newFlowHandler(tokenConfig(t, url), client).refreshToken(context.Background(), sealedForTest(t, "refresh-1"))
			return err
		}, ErrTokenExchangeFailed},
		"introspection": {func(t *testing.T, client HTTPClient, url string) error {
			validator, err := newTokenValidator(&Config{
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
				Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: url},
			}, client)
			if err != nil {
				t.Fatalf("newTokenValidator() failed: %v", err)
			}
			defer validator.Close()
			_, err = validator.introspectToken(context.Background(), sealedForTest(t, "test-token"))
			return err
		}, ErrIntrospectionFailed},
		"userinfo": {func(t *testing.T, client HTTPClient, url string) error {
			_, err := newUserInfoClient(client, &Config{
				Provider: &mockUserInfoProvider{userInfoURL: url},
				OIDC:     &OIDCConfig{Enabled: true, UserInfo: UserInfoConfig{Enabled: true}},
			}, nil).GetUserInfo(context.Background(), sealedForTest(t, "test-token"), "https://example.com")
			return err
		}, ErrOIDCUserInfoFailed},
		"discovery": {func(t *testing.T, client HTTPClient, url string) error {
			_, err := newDiscoveryClient(client, &OIDCConfig{}).getDiscovery(context.Background(), url)
			return err
		}, ErrOIDCDiscoveryFailed},
	}
	const start = `{"error":"invalid_request",`
	type reply struct {
		size     int
		declared bool
	}
	replies := map[string]reply{
		"declared 2 MiB":    {2 << 20, true},
		"chunked 2 MiB":     {2 << 20, false},
		"declared maxReply": {maxReply, true},
		"chunked maxReply":  {maxReply, false},
	}
	cases := map[string]struct {
		status  int
		earlier bool // the reply is followed by network failures
	}{
		"400 final":   {http.StatusBadRequest, false},
		"503 final":   {http.StatusServiceUnavailable, false},
		"503 earlier": {http.StatusServiceUnavailable, true},
	}
	for endpointName, e := range endpoints {
		for caseName, c := range cases {
			for replyName, r := range replies {
				t.Run(endpointName+"/"+caseName+"/"+replyName, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						body := paddedJSON(t, start, r.size)
						server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
							w.Header().Set("Content-Type", "application/json")
							if r.declared {
								w.Header().Set("Content-Length", strconv.Itoa(len(body)))
							}
							w.WriteHeader(c.status)
							w.Write([]byte(body))
						}))
						client := newDefaultHTTPClient(bubbleTimeout, nil, false)
						transport := baseTransport(client)
						transport.DisableKeepAlives = true
						dial := server.Client().Transport.(*http.Transport).DialContext
						var dials atomic.Int32
						transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
							if c.earlier && dials.Add(1) > 1 {
								return nil, dialFailure(addr, syscall.ECONNREFUSED)
							}
							return dial(ctx, network, addr)
						}

						err := e.call(t, client, "http://provider.test")
						status := "status " + strconv.Itoa(c.status)
						if err == nil || !errors.Is(err, e.sentinel) {
							t.Fatalf("error = %v, want %v", err, e.sentinel)
						}
						text := err.Error()
						if c.earlier && (!strings.Contains(text, "last reply: "+status) || !errors.Is(err, syscall.ECONNREFUSED)) {
							t.Errorf("error = %v, want the last reply's %s and the refused connection", err, status)
						}
						if r.size > maxReply {
							if !strings.Contains(text, status+": the reply is too large") || strings.Contains(text, "invalid_request") {
								t.Errorf("error = %v, want %q and no code", err, status+": the reply is too large")
							}
							if !c.earlier && !errors.Is(err, errReplyTooLarge) {
								t.Errorf("error = %v, want errReplyTooLarge", err)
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
