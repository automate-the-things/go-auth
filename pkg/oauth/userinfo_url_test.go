package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
)

// discoveredUserInfoHost is the host and port of a userinfo endpoint that a
// discovery document gives; discoveredUserInfoURL carries a secret in its user
// info, path and query. discoveredUserInfoSecrets are the parts that no error
// may show.
const (
	discoveredUserInfoHost = "host-secret.test:8443"
	discoveredUserInfoURL  = "http://user-secret:pw-secret@" + discoveredUserInfoHost + "/path-secret?q=query-secret"
)

var discoveredUserInfoSecrets = []string{"user-secret", "pw-secret", "host-secret", "8443", "path-secret", "query-secret"}

// dialFailure is a dial of addr that fails with cause, in a text that names
// addr as the errors of a real dial do.
func dialFailure(addr string, cause error) error {
	return fmt.Errorf("dial tcp %s: %w", addr, &net.OpError{Op: "dial", Net: "tcp", Err: cause})
}

// TestGetUserInfo_DiscoveredURLStaysOut covers a userinfo endpoint from the
// discovery document whose request fails: the error names the kind of failure
// and the newest reply in fixed words and no part of the URL, and errors.Is
// and errors.As reach the cause. It holds for the default client and for a
// caller's own client, which knows no reply recorder.
func TestGetUserInfo_DiscoveredURLStaysOut(t *testing.T) {
	cases := map[string]struct {
		endpoint string
		// fail is the dial of the userinfo host after n earlier dials of it.
		fail      func(n int, addr string) error
		ownClient bool // also with a caller's own client
		want      string
		reach     func(err error) bool
	}{
		"refused": {
			endpoint:  discoveredUserInfoURL,
			fail:      func(_ int, addr string) error { return dialFailure(addr, syscall.ECONNREFUSED) },
			ownClient: true,
			want:      "request failed: connection refused",
			reach:     func(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) },
		},
		"a host name that cannot be resolved": {
			endpoint: discoveredUserInfoURL,
			fail: func(_ int, addr string) error {
				host, _, _ := net.SplitHostPort(addr)
				return dialFailure(addr, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true})
			},
			ownClient: true,
			want:      "request failed: the host name cannot be resolved",
			reach: func(err error) bool {
				var dnsErr *net.DNSError
				return errors.As(err, &dnsErr)
			},
		},
		"malformed": {
			endpoint:  discoveredUserInfoURL + "\x01",
			ownClient: true,
			want:      "failed to create request: the discovery document's userinfo endpoint is not a valid URL",
			reach: func(err error) bool {
				var urlErr *url.Error
				return errors.As(err, &urlErr)
			},
		},
		"after a 503": {
			endpoint: discoveredUserInfoURL,
			fail: func(n int, addr string) error {
				if n == 0 {
					return nil // the first attempt reaches the server
				}
				return dialFailure(addr, syscall.ECONNREFUSED)
			},
			want:  "request failed: last reply: status 503: temporarily_unavailable; then: connection refused",
			reach: func(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) },
		},
	}
	for name, c := range cases {
		for _, own := range []bool{false, true} {
			if own && !c.ownClient {
				continue
			}
			label := name
			if own {
				label += " with a caller's own client"
			}
			t.Run(label, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					err := discoveredUserInfoError(t, c.endpoint, c.fail, own)
					if err == nil || !errors.Is(err, ErrOIDCUserInfoFailed) || !strings.HasSuffix(err.Error(), c.want) {
						t.Fatalf("GetUserInfo() error = %v, want ErrOIDCUserInfoFailed ending in %q", err, c.want)
					}
					for _, secret := range discoveredUserInfoSecrets {
						if strings.Contains(err.Error(), secret) {
							t.Errorf("GetUserInfo() error = %v, shows %q of the discovered URL", err, secret)
						}
					}
					if !c.reach(err) {
						t.Errorf("GetUserInfo() error = %v, does not reach its cause", err)
					}
				})
			})
		}
	}
}

// discoveredUserInfoError runs GetUserInfo with a discovery document whose
// userinfo endpoint is endpoint, and returns its error. The provider is in
// memory; a dial of the userinfo host fails with fail, or reaches the provider
// when fail gives nil, where the userinfo path answers 503 and closes the
// connection. own makes the userinfo request go through a caller's own client.
func discoveredUserInfoError(t *testing.T, endpoint string, fail func(n int, addr string) error, own bool) error {
	t.Helper()
	const issuer = "http://127.0.0.1"
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(&OIDCDiscoveryConfig{
			Issuer:                           issuer,
			AuthorizationEndpoint:            issuer + "/authorize",
			TokenEndpoint:                    issuer + "/token",
			UserInfoEndpoint:                 endpoint,
			JWKSUri:                          issuer + "/jwks",
			ResponseTypesSupported:           []string{"code"},
			SubjectTypesSupported:            []string{"public"},
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
		})
	})
	mux.HandleFunc("/path-secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		statusReply(http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`)(w, r)
	})
	server := httptest.NewTestServer(t, mux)
	auth := authenticatorFor(t, issuer, bubbleTimeout)
	connectInMemory(t, auth.discoveryClient.httpClient, server)
	inMemory := server.Client().Transport.(*http.Transport).DialContext
	var mu sync.Mutex
	dials := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != discoveredUserInfoHost {
			return inMemory(ctx, network, addr)
		}
		mu.Lock()
		n := dials
		dials++
		mu.Unlock()
		if err := fail(n, addr); err != nil {
			return nil, err
		}
		return inMemory(ctx, network, addr)
	}
	if own {
		auth.userInfoClient.httpClient = &http.Client{Transport: &http.Transport{DialContext: dial}}
	} else {
		transport := baseTransport(auth.userInfoClient.httpClient)
		transport.Proxy = nil // the dial must get the request's host
		transport.DialContext = dial
	}
	_, err := auth.GetUserInfo(context.Background(), sealedForTest(t, "access-token"))
	return err
}

// TestFetchUserInfo_ConfiguredURLKeepsItsText covers the same failure for a
// userinfo endpoint of the caller's configuration: its error keeps today's
// text, which names the URL.
func TestFetchUserInfo_ConfiguredURLKeepsItsText(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := newDefaultHTTPClient(bubbleTimeout, nil, false)
		transport := baseTransport(client)
		transport.Proxy = nil // the dial must get the request's host
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, dialFailure(addr, syscall.ECONNREFUSED)
		}
		_, err := newUserInfoClient(client, &Config{}, nil).fetchUserInfo(context.Background(), discoveredUserInfoURL, false, sealedForTest(t, "access-token"))
		if err == nil || !strings.Contains(err.Error(), "/path-secret?q=query-secret") || !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("fetchUserInfo() error = %v, want the configured URL in its text", err)
		}
	})
}
