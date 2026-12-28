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
// exactly maxReply bytes is read. One byte more is refused, as
// TestReadReply_Endings shows.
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
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(paddedJSON(t, e.start(r.Host), maxReply)))
			}))
			defer server.Close()

			if err := e.call(t, server.URL); err != nil {
				t.Errorf("a reply of %d bytes: error = %v, want success", maxReply, err)
			}
		})
	}
}

// keepingReader gives data in reads, then err, or the end when err is nil,
// and keeps every slice it was given to read into.
type keepingReader struct {
	data  []byte
	err   error
	given [][]byte
}

func (r *keepingReader) Read(p []byte) (int, error) {
	r.given = append(r.given, p)
	if len(r.data) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// unwiped is the number of bytes that are not zero in the slices r was given.
func (r *keepingReader) unwiped() int {
	n := 0
	for _, p := range r.given {
		for _, b := range p {
			if b != 0 {
				n++
			}
		}
	}
	return n
}

// TestReadReply_WipesRejected checks that every byte of a refused reply is
// wiped once it is refused: one above the limit, one whose read failed, and an
// error reply whose rest after the kept part is read on and discarded. The
// reader keeps every buffer it filled, the smaller ones that a growing buffer
// leaves behind included.
func TestReadReply_WipesRejected(t *testing.T) {
	pad := func(n int) []byte { return []byte(replyStart + strings.Repeat("a", n-len(replyStart))) }
	for name, tt := range map[string]struct {
		status int
		data   []byte
		err    error
		want   error
	}{
		"200 above the limit":                    {http.StatusOK, pad(maxReply + 1), nil, errReplyTooLarge},
		"200 above the limit with a failed read": {http.StatusOK, pad(maxReply + 1), io.ErrUnexpectedEOF, errReplyTooLarge},
		"200 whose read fails":                   {http.StatusOK, pad(100 << 10), io.ErrUnexpectedEOF, io.ErrUnexpectedEOF},
		"400 above the limit":                    {http.StatusBadRequest, pad(2 << 20), nil, errReplyTooLarge},
		"400 whose read fails before 64 KiB":     {http.StatusBadRequest, pad(1 << 10), io.ErrUnexpectedEOF, io.ErrUnexpectedEOF},
		"400 whose read fails after 64 KiB":      {http.StatusBadRequest, pad(100 << 10), io.ErrUnexpectedEOF, io.ErrUnexpectedEOF},
		"400 whose rest is discarded":            {http.StatusBadRequest, pad(200 << 10), nil, ErrOIDCUserInfoFailed},
	} {
		t.Run(name, func(t *testing.T) {
			r := &keepingReader{data: tt.data, err: tt.err}
			var err error
			if tt.status == http.StatusOK {
				var body []byte
				body, _, err = readReply(ErrOIDCInvalidUserInfo, replyOf(tt.status, r))
				if body != nil {
					t.Errorf("readReply() body has %d bytes, want nil", len(body))
				}
			} else {
				err = readStatusError(ErrOIDCUserInfoFailed, replyOf(tt.status, r))
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if len(r.given) < 2 {
				t.Fatalf("the reply was read in %d reads, want several", len(r.given))
			}
			if n := r.unwiped(); n != 0 {
				t.Errorf("%d bytes of the reply are not wiped", n)
			}
		})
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
				client := stubClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
					attempts++
					if attempts > 1 {
						return nil, netErr
					}
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(tt.body))}, nil
				}))
				req, err := http.NewRequest(http.MethodGet, "http://provider.test", nil)
				if err != nil {
					t.Fatalf("Failed to create request: %v", err)
				}
				_, err = client.Do(req)
				want := "last reply: status 503"
				if tt.want != "" {
					want += ": " + tt.want
				}
				want += "; then: " + getProvider + netErr.Error()
				if err == nil || err.Error() != want {
					t.Errorf("Do() error = %v, want %q", err, want)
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
