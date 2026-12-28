package oauth

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// paddedJSON completes the JSON object that start opens with a "pad" string
// member, so that the reply is exactly size bytes long.
func paddedJSON(t *testing.T, start string, size int) string {
	t.Helper()
	const open, end = `"pad":"`, `"}`
	n := size - len(start) - len(open) - len(end)
	if n < 0 {
		t.Fatalf("paddedJSON: %d bytes are too few for %q", size, start)
	}
	return start + open + strings.Repeat("a", n) + end
}

// TestReplySizeLimit covers a reply with status 200 at each endpoint: one of
// exactly maxReply bytes is read, and one of maxReply+1 bytes that would be
// valid JSON is refused with the endpoint's sentinel, the status and
// errReplyTooLarge.
func TestReplySizeLimit(t *testing.T) {
	endpoints := map[string]struct {
		// start opens a valid reply; host is the server's host.
		start    func(host string) string
		call     func(t *testing.T, url string) error
		sentinel error
	}{
		"token exchange": {
			start: func(string) string { return `{"access_token":"a","token_type":"Bearer",` },
			call: func(t *testing.T, url string) error {
				handler := newFlowHandler(&Config{
					Provider:     newTestProvider(url+"/auth", url+"/token"),
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
				}, newDefaultHTTPClient(30*time.Second, nil, false))
				token, err := handler.authenticateClientCredentials(context.Background())
				if token != nil {
					if derr := token.Destroy(); derr != nil {
						t.Errorf("Destroy() failed: %v", derr)
					}
				}
				return err
			},
			sentinel: ErrTokenExchangeFailed,
		},
		"introspection": {
			start: func(string) string { return `{"active":true,"sub":"u",` },
			call: func(t *testing.T, url string) error {
				validator, err := newTokenValidator(&Config{
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
					Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: url},
				}, newDefaultHTTPClient(30*time.Second, nil, false))
				if err != nil {
					t.Fatalf("newTokenValidator() failed: %v", err)
				}
				defer validator.Close()
				_, err = validator.introspectToken(context.Background(), sealedForTest(t, "test-token"))
				return err
			},
			sentinel: ErrIntrospectionFailed,
		},
		"userinfo": {
			start: func(string) string { return `{"sub":"u",` },
			call: func(t *testing.T, url string) error {
				client := newUserInfoClient(http.DefaultClient, &Config{
					Provider: &mockUserInfoProvider{userInfoURL: url},
					OIDC:     &OIDCConfig{Enabled: true, UserInfo: UserInfoConfig{Enabled: true}},
				}, nil)
				_, err := client.GetUserInfo(context.Background(), sealedForTest(t, "test-token"), "https://example.com")
				return err
			},
			sentinel: ErrOIDCInvalidUserInfo,
		},
		"discovery": {
			start: func(host string) string {
				issuer := "http://" + host
				return `{"issuer":"` + issuer + `","authorization_endpoint":"` + issuer + `/authorize",` +
					`"token_endpoint":"` + issuer + `/token","jwks_uri":"` + issuer + `/jwks",` +
					`"response_types_supported":["code"],"subject_types_supported":["public"],` +
					`"id_token_signing_alg_values_supported":["RS256"],`
			},
			call: func(t *testing.T, url string) error {
				_, err := newDiscoveryClient(http.DefaultClient, &OIDCConfig{}).getDiscovery(context.Background(), url)
				return err
			},
			sentinel: ErrOIDCDiscoveryFailed,
		},
	}
	for name, e := range endpoints {
		for _, size := range []int{maxReply, maxReply + 1} {
			t.Run(name+"/"+map[bool]string{true: "limit", false: "limit+1"}[size == maxReply], func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(paddedJSON(t, e.start(r.Host), size)))
				}))
				defer server.Close()

				err := e.call(t, server.URL)
				if size == maxReply {
					if err != nil {
						t.Errorf("a reply of %d bytes: error = %v, want success", size, err)
					}
					return
				}
				if !errors.Is(err, e.sentinel) || !errors.Is(err, errReplyTooLarge) || !strings.Contains(err.Error(), "status 200") {
					t.Errorf("a reply of %d bytes: error = %v, want %v, errReplyTooLarge and status 200", size, err, e.sentinel)
				}
			})
		}
	}
}

// TestReadReply_TooLarge checks that an oversized reply is refused before it
// is parsed and that the bytes read are wiped.
func TestReadReply_TooLarge(t *testing.T) {
	body, err := readReply(ErrOIDCDiscoveryFailed, http.StatusOK, strings.NewReader(strings.Repeat(" ", maxReply)+"{}"))
	if body != nil {
		t.Errorf("readReply() body has %d bytes, want nil", len(body))
	}
	const want = "oauth: oidc discovery failed: status 200: the reply is too large"
	if !errors.Is(err, errReplyTooLarge) || err == nil || err.Error() != want {
		t.Errorf("readReply() error = %v, want %q", err, want)
	}
}

// cutReplies are error replies longer than maxErrorReply, read only to that
// cutoff, with the code each must report.
func cutReplies() map[string]struct{ body, want string } {
	pad := func(n int) string { return strings.Repeat("a", n) }
	big := maxErrorReply + 100
	return map[string]struct{ body, want string }{
		"error first": {
			body: `{"error":"invalid_request","pad":"` + pad(big) + `"}`,
			want: "invalid_request",
		},
		"error first, spaced and escaped": {
			body: "{ \"\\u0065rror\" :\n\"invalid\\u005frequest\" , \"pad\":\"" + pad(big) + `"}`,
			want: "invalid_request",
		},
		"error after a nested object": {
			body: `{"x":{"error":"server_error","y":[1,{"z":"}"}]},"error":"invalid_request","pad":"` + pad(big) + `"}`,
			want: "invalid_request",
		},
		"the last complete duplicate": {
			body: `{"error":"server_error","error":"invalid_request","pad":"` + pad(big) + `"}`,
			want: "invalid_request",
		},
		"an unrecognized code": {
			body: `{"error":"token-c94e01","pad":"` + pad(big) + `"}`,
			want: "the reply carries an unrecognized error code",
		},
		"error after the cutoff": {
			body: `{"pad":"` + pad(big) + `","error":"invalid_request"}`,
		},
		"error nested before the cutoff": {
			body: `{"x":{"error":"invalid_request"},"pad":"` + pad(big) + `"}`,
		},
		"error inside a string before the cutoff": {
			body: `{"x":"\"error\":\"invalid_request\"","pad":"` + pad(big) + `"}`,
		},
		"error member cut in the middle": {
			body: `{"pad":"` + pad(maxErrorReply-len(`{"pad":"","error":"invalid_re`)) + `","error":"invalid_request"}` + pad(100),
		},
		"error key cut in the middle": {
			body: `{"pad":"` + pad(maxErrorReply-len(`{"pad":"","er`)) + `","error":"invalid_request"}` + pad(100),
		},
		"malformed before the cutoff": {
			body: `{"error":"invalid_request",]"pad":"` + pad(big) + `"}`,
		},
		"a bad escape before the cutoff": {
			body: `{"error":"invalid_request","x":"\q","pad":"` + pad(big) + `"}`,
		},
		"a bad literal before the cutoff": {
			body: `{"error":"invalid_request","x":tru,"pad":"` + pad(big) + `"}`,
		},
		"not an object": {
			body: `["error","invalid_request","` + pad(big) + `"]`,
		},
	}
}

// TestCutErrorReply_StatusError covers a 400 reply cut at maxErrorReply: a
// complete top-level error member before the cutoff keeps its code; anything
// else reports the status only.
func TestCutErrorReply_StatusError(t *testing.T) {
	for name, tt := range cutReplies() {
		t.Run(name, func(t *testing.T) {
			if len(tt.body) <= maxErrorReply {
				t.Fatalf("the reply has %d bytes, want more than %d", len(tt.body), maxErrorReply)
			}
			err := readStatusError(ErrOIDCUserInfoFailed, &http.Response{
				StatusCode: http.StatusBadRequest,
				Body:       io.NopCloser(strings.NewReader(tt.body)),
			})
			want := "oauth: userinfo request failed: status 400"
			if tt.want != "" {
				want += ": " + tt.want
			}
			if !errors.Is(err, ErrOIDCUserInfoFailed) || err == nil || err.Error() != want {
				t.Errorf("readStatusError() error = %v, want %q", err, want)
			}
		})
	}
}

// TestCutErrorReply_Retried covers a 503 reply over maxErrorReply that is
// retried and followed by network failures: its code is kept as for a 400.
func TestCutErrorReply_Retried(t *testing.T) {
	netErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for name, tt := range cutReplies() {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				attempts := 0
				transport := &retryTransport{base: roundTripFunc(func(*http.Request) (*http.Response, error) {
					attempts++
					if attempts > 1 {
						return nil, netErr
					}
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(tt.body))}, nil
				})}
				req, err := http.NewRequest(http.MethodGet, "http://provider.test", nil)
				if err != nil {
					t.Fatalf("Failed to create request: %v", err)
				}
				_, err = transport.RoundTrip(req)
				want := "last reply: status 503"
				if tt.want != "" {
					want += ": " + tt.want
				}
				want += "; then: " + netErr.Error()
				if err == nil || err.Error() != want {
					t.Errorf("RoundTrip() error = %v, want %q", err, want)
				}
			})
		})
	}
}

// TestCutErrorMember_CompleteReply checks that a reply within the cutoff is
// decoded as a whole, as before: the last duplicate counts, and malformed
// JSON gives no code.
func TestCutErrorMember_CompleteReply(t *testing.T) {
	for name, tt := range map[string]struct{ body, want string }{
		"duplicate":        {`{"error":"server_error","error":"invalid_request"}`, "status 400: invalid_request"},
		"malformed":        {`{"error":"invalid_request",]`, "status 400"},
		"nested":           {`{"x":{"error":"invalid_request"}}`, "status 400"},
		"trailing garbage": {`{"error":"invalid_request"}x`, "status 400"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := replyStatus(http.StatusBadRequest, []byte(tt.body), false); got != tt.want {
				t.Errorf("replyStatus() = %q, want %q", got, tt.want)
			}
		})
	}
}
