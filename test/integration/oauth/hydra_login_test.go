//go:build integration

package oauth_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-auth/pkg/oauth"
)

const (
	// hydraCallbackURL is a redirect URI of test-auth-code-client. Nothing
	// listens there: the login stops at the redirect to it.
	hydraCallbackURL = "http://127.0.0.1:8080/callback"
	hydraStepTimeout = 10 * time.Second
)

// hydraUser is the user a login at Hydra is accepted for, with the claims given
// at consent. Hydra puts them in the ID token and in the UserInfo reply.
type hydraUser struct {
	subject string
	claims  map[string]any
}

// getAuthCodeClientCredentials returns the test-auth-code-client credentials
// setup-hydra.sh writes. It has no fixed values: Hydra generates the ID.
func getAuthCodeClientCredentials(t *testing.T) (clientID, clientSecret string) {
	t.Helper()
	clientID = os.Getenv("TEST_OAUTH_AUTHCODE_CLIENT_ID")
	clientSecret = os.Getenv("TEST_OAUTH_AUTHCODE_CLIENT_SECRET")
	if clientID == "" || clientSecret == "" {
		t.Fatal("TEST_OAUTH_AUTHCODE_CLIENT_ID and TEST_OAUTH_AUTHCODE_CLIENT_SECRET are not set: run setup-hydra.sh and source /tmp/oauth-test-env.sh")
	}
	return clientID, clientSecret
}

// newAuthCodeAuthenticator returns an authenticator for the authorization code
// flow of test-auth-code-client, with the nonce and at_hash checks on. change,
// when not nil, edits the configuration first.
func newAuthCodeAuthenticator(t *testing.T, change func(*oauth.Config)) *oauth.Authenticator {
	t.Helper()
	clientID, clientSecret := getAuthCodeClientCredentials(t)

	provider, err := oauth.CustomProvider(oauth.ProviderConfig{
		ProviderName:     "hydra",
		AuthEndpoint:     hydraPublicURL + "/oauth2/auth",
		TokenEndpoint:    hydraPublicURL + "/oauth2/token",
		JWKSEndpoint:     hydraPublicURL + "/.well-known/jwks.json",
		UserInfoEndpoint: hydraPublicURL + "/userinfo",
		IssuerURL:        hydraPublicURL + "/",
	})
	if err != nil {
		t.Fatalf("CustomProvider: %v", err)
	}

	cfg := &oauth.Config{
		Provider:     provider,
		Flow:         oauth.FlowAuthorizationCode,
		ClientID:     clientID,
		ClientSecret: sealForTest(t, clientSecret),
		RedirectURL:  hydraCallbackURL,
		Scopes:       []string{"openid", "profile", "email"},
		Timeout:      hydraStepTimeout,
		OIDC: &oauth.OIDCConfig{
			Enabled:        true,
			ValidateNonce:  true,
			NonceLifetime:  10 * time.Minute,
			ValidateAtHash: true,
			UserInfo:       oauth.UserInfoConfig{Enabled: true, Timeout: hydraStepTimeout},
		},
		Validation: oauth.TokenValidationConfig{
			Method:    oauth.ValidationJWT,
			JWKSURL:   hydraPublicURL + "/.well-known/jwks.json",
			Issuer:    hydraPublicURL + "/",
			ClockSkew: 60 * time.Second,
		},
	}
	if change != nil {
		change(cfg)
	}

	authenticator, err := oauth.NewAuthenticator(cfg)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	t.Cleanup(func() {
		if err := authenticator.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return authenticator
}

// loginPKCE logs user in through BuildAuthURLPKCE and
// ExchangeAuthorizationCodePKCE. It returns the token, which has an ID token,
// and the nonce that was sent.
func loginPKCE(t *testing.T, authenticator *oauth.Authenticator, user hydraUser) (token *oauth.Token, nonce string) {
	t.Helper()
	nonce, err := authenticator.GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	if nonce == "" {
		t.Fatal("GenerateNonce returned no nonce")
	}

	state := rand.Text()
	authURL, verifier, err := authenticator.BuildAuthURLPKCE(state, map[string]string{"nonce": nonce})
	if err != nil {
		t.Fatalf("BuildAuthURLPKCE: %v", err)
	}
	defer verifier.Destroy()

	code := authorizeAtHydra(t, authURL, state, user)
	token, err = authenticator.ExchangeAuthorizationCodePKCE(t.Context(), code, verifier)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCodePKCE: %v", err)
	}
	t.Cleanup(func() {
		if err := token.Destroy(); err != nil {
			t.Errorf("Token.Destroy: %v", err)
		}
	})
	if token.IDToken() == nil {
		t.Fatal("the token response has no ID token")
	}
	return token, nonce
}

// authorizeAtHydra completes the login and the consent for authURL as user,
// with every requested scope granted, and returns the authorization code. It
// plays the browser and, over the admin API, the login and consent app. It
// calls neither that app's URLs nor the callback: it reads what it needs from
// the redirect to each. Failures name the step, the HTTP status and
// the kind of failure only, because the URLs, headers and bodies hold codes and
// challenges.
func authorizeAtHydra(t *testing.T, authURL, state string, user hydraUser) (code string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	browser := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	requested, err := url.Parse(authURL)
	if err != nil {
		t.Fatal("the authorization URL is not a valid URL")
	}

	login := followToRedirect(t, browser, "open the authorization URL", authURL, "login_challenge")
	next := acceptAtHydra(t, "login", login.Query().Get("login_challenge"), map[string]any{
		"subject": user.subject,
	})
	consent := followToRedirect(t, browser, "return from the login", next, "consent_challenge")
	next = acceptAtHydra(t, "consent", consent.Query().Get("consent_challenge"), map[string]any{
		"grant_scope": strings.Fields(requested.Query().Get("scope")),
		"session":     map[string]any{"id_token": user.claims},
	})
	callback := followToRedirect(t, browser, "return from the consent", next, "code")

	query := callback.Query()
	callback.RawQuery = ""
	if callback.String() != hydraCallbackURL {
		t.Fatal("return from the consent: the redirect does not go to the callback URL")
	}
	if query.Get("state") != state {
		t.Fatal("return from the consent: the callback has another state than the authorization URL")
	}
	return query.Get("code")
}

// followToRedirect opens target and returns where the reply redirects to. It
// fails the test unless that URL has the query parameter want.
func followToRedirect(t *testing.T, browser *http.Client, step, target, want string) *url.URL {
	t.Helper()
	status, header, _ := hydraRequest(t, browser, step, http.MethodGet, target, nil)
	if status != http.StatusFound && status != http.StatusSeeOther {
		t.Fatalf("%s: status %d, want a redirect", step, status)
	}
	location, err := url.Parse(header.Get("Location"))
	if err != nil {
		t.Fatalf("%s: status %d with a Location that is not a valid URL", step, status)
	}
	if location.Query().Get(want) == "" {
		t.Fatalf("%s: status %d, but the redirect has no %s", step, status, want)
	}
	return location
}

// acceptAtHydra accepts the login or consent request (kind) of challenge at the
// admin API and returns the URL the browser goes to next.
func acceptAtHydra(t *testing.T, kind, challenge string, body map[string]any) (redirectTo string) {
	t.Helper()
	step := "accept the " + kind
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	target := hydraAdminURL + "/admin/oauth2/auth/requests/" + kind + "/accept?" +
		url.Values{kind + "_challenge": {challenge}}.Encode()
	status, _, reply := hydraRequest(t, http.DefaultClient, step, http.MethodPut, target, payload)
	if status != http.StatusOK {
		t.Fatalf("%s: status %d, want %d", step, status, http.StatusOK)
	}
	var accepted struct {
		RedirectTo string `json:"redirect_to"`
	}
	if err := json.Unmarshal(reply, &accepted); err != nil || accepted.RedirectTo == "" {
		t.Fatalf("%s: status %d, but the reply has no redirect_to", step, status)
	}
	return accepted.RedirectTo
}

// hydraRequest sends one request with a deadline and reads the whole reply. A
// failure ends the test with the text of sendToHydra's error.
func hydraRequest(t *testing.T, client *http.Client, step, method, target string, body []byte) (status int, header http.Header, reply []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), hydraStepTimeout)
	defer cancel()

	status, header, reply, err := sendToHydra(ctx, client, step, method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, header, reply
}

// sendToHydra sends one request and reads the whole reply. Its error names the
// step, the HTTP status when there is one, and the kind of failure. It does not
// wrap the cause: net/http quotes the URL, a malformed Location and a malformed
// trailer, and each can hold a challenge or a code.
func sendToHydra(ctx context.Context, client *http.Client, step, method, target string, body []byte) (status int, header http.Header, reply []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s: the request URL is not valid", step)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s: no usable reply: %s", step, failureKind(err))
	}
	defer resp.Body.Close()
	reply, err = io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s: status %d: reading the reply: %s", step, resp.StatusCode, failureKind(err))
	}
	return resp.StatusCode, resp.Header, reply, nil
}

// failureKind returns a fixed text for the kind of failure err is, with nothing
// from the text of err.
func failureKind(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "deadline exceeded"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	default:
		return "neither a deadline nor a refused connection"
	}
}

// TestHydraRequest_FailureText checks that a failed request is reported with
// its step and kind only. It needs no Hydra.
func TestHydraRequest_FailureText(t *testing.T) {
	const marker = "marker-challenge"

	tests := []struct {
		name    string
		handler http.HandlerFunc // nil: nothing listens at the URL
		timeout time.Duration
		want    string
	}{
		{
			name: "redirect with a malformed Location",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "/%zz?login_challenge="+marker)
				w.WriteHeader(http.StatusFound)
			},
			timeout: hydraStepTimeout,
			want:    "open: no usable reply: neither a deadline nor a refused connection",
		},
		{
			name: "reply with a malformed trailer",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Errorf("Hijack: %v", err)
					return
				}
				defer conn.Close()
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"+marker+"\r\n\r\n"); err != nil {
					t.Errorf("write the reply: %v", err)
				}
			},
			timeout: hydraStepTimeout,
			want:    "open: status 200: reading the reply: neither a deadline nor a refused connection",
		},
		{
			name:    "no reply before the deadline",
			handler: func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
			timeout: 100 * time.Millisecond,
			want:    "open: no usable reply: deadline exceeded",
		},
		{
			name:    "connection refused",
			timeout: hydraStepTimeout,
			want:    "open: no usable reply: connection refused",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			if tc.handler == nil {
				server.Close()
			}
			ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
			defer cancel()

			_, _, _, err := sendToHydra(ctx, server.Client(), "open", http.MethodGet, server.URL+"/?login_challenge="+marker, nil)
			if err == nil {
				t.Fatal("the request did not fail")
			}
			if strings.Contains(err.Error(), marker) {
				t.Errorf("the failure text quotes the URL or the peer: %q", err)
			}
			if err.Error() != tc.want {
				t.Errorf("failure text = %q, want %q", err, tc.want)
			}
		})
	}
}
