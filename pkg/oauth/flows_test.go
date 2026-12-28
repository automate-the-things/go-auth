package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestExchangeAuthorizationCode_Success(t *testing.T) {
	tokenResponse := map[string]interface{}{
		"access_token":  "test-access-token",
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": "test-refresh-token",
		"id_token":      "test-id-token",
		"scope":         "openid profile email",
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("Expected POST, got %s", r.Method)
		}

		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}

		if r.FormValue("grant_type") != "authorization_code" {
			t.Errorf("Expected grant_type 'authorization_code', got '%s'", r.FormValue("grant_type"))
		}

		if r.FormValue("code") != "test-code" {
			t.Errorf("Expected code 'test-code', got '%s'", r.FormValue("code"))
		}

		if r.FormValue("client_id") != "test-client" {
			t.Errorf("Expected client_id 'test-client', got '%s'", r.FormValue("client_id"))
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenResponse)
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	token, err := handler.exchangeAuthorizationCode(context.Background(), "test-code")
	if err != nil {
		t.Fatalf("exchangeAuthorizationCode() failed: %v", err)
	}

	if openedForTest(t, token.AccessToken()) != "test-access-token" {
		t.Errorf("Expected access token 'test-access-token', got '%s'", openedForTest(t, token.AccessToken()))
	}

	if openedForTest(t, token.RefreshToken()) != "test-refresh-token" {
		t.Errorf("Expected refresh token 'test-refresh-token', got '%s'", openedForTest(t, token.RefreshToken()))
	}

	if openedForTest(t, token.IDToken()) != "test-id-token" {
		t.Errorf("Expected ID token 'test-id-token', got '%s'", openedForTest(t, token.IDToken()))
	}

	if len(token.Scopes) != 3 {
		t.Errorf("Expected 3 scopes, got %d", len(token.Scopes))
	}
}

// testPKCEVerifier is a verifier of the shortest length RFC 7636 admits.
const testPKCEVerifier = "abcdefghijklmnopqrstuvwxyz0123456789-._~ABC"

func TestExchangeAuthorizationCode_WithPKCE(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}

		if r.FormValue("code_verifier") != testPKCEVerifier {
			t.Errorf("Expected code_verifier %q, got '%s'", testPKCEVerifier, r.FormValue("code_verifier"))
		}

		response := map[string]interface{}{
			"access_token": "test-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	verifier := sealedForTest(t, testPKCEVerifier)
	token, err := handler.exchangeAuthorizationCodePKCE(context.Background(), "test-code", verifier)
	if err != nil {
		t.Fatalf("exchangeAuthorizationCode() failed: %v", err)
	}

	if openedForTest(t, token.AccessToken()) != "test-token" {
		t.Errorf("Expected access token 'test-token', got '%s'", openedForTest(t, token.AccessToken()))
	}
}

func TestExchangeAuthorizationCode_InvalidCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid authorization code"}`))
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.exchangeAuthorizationCode(context.Background(), "invalid-code")
	if err == nil {
		t.Error("Expected error for invalid code")
	}

	if !containsError(err, ErrTokenExchangeFailed) {
		t.Errorf("Expected ErrTokenExchangeFailed, got %v", err)
	}
}

func TestExchangeAuthorizationCode_NetworkError(t *testing.T) {
	config := &Config{
		Provider:     newTestProvider("http://localhost:1/auth", "http://invalid-url.local/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
	}

	httpClient := newDefaultHTTPClient(1*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.exchangeAuthorizationCode(context.Background(), "test-code")
	if err == nil {
		t.Error("Expected error for network failure")
	}
}

func TestExchangeAuthorizationCode_EmptyCode(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.exchangeAuthorizationCode(context.Background(), "")
	if err == nil {
		t.Error("Expected error for empty code")
	}
}

func TestAuthenticateClientCredentials_Success(t *testing.T) {
	tokenResponse := map[string]interface{}{
		"access_token": "client-access-token",
		"token_type":   "Bearer",
		"expires_in":   7200,
		"scope":        "api.read api.write",
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}

		if r.FormValue("grant_type") != "client_credentials" {
			t.Errorf("Expected grant_type 'client_credentials', got '%s'", r.FormValue("grant_type"))
		}

		if r.FormValue("client_id") != "test-client" {
			t.Errorf("Expected client_id 'test-client', got '%s'", r.FormValue("client_id"))
		}

		if r.FormValue("client_secret") != "test-secret" {
			t.Errorf("Expected client_secret 'test-secret', got '%s'", r.FormValue("client_secret"))
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenResponse)
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Scopes:       []string{"api.read", "api.write"},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	token, err := handler.authenticateClientCredentials(context.Background())
	if err != nil {
		t.Fatalf("authenticateClientCredentials() failed: %v", err)
	}

	if openedForTest(t, token.AccessToken()) != "client-access-token" {
		t.Errorf("Expected access token 'client-access-token', got '%s'", openedForTest(t, token.AccessToken()))
	}

	if len(token.Scopes) != 2 {
		t.Errorf("Expected 2 scopes, got %d", len(token.Scopes))
	}
}

func TestAuthenticateClientCredentials_InvalidClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid_client","error_description":"Invalid client credentials"}`))
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "invalid-client",
		ClientSecret: sealedForTest(t, "invalid-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.authenticateClientCredentials(context.Background())
	if err == nil {
		t.Error("Expected error for invalid client")
	}
}

func TestAuthenticatePassword_Success(t *testing.T) {
	tokenResponse := map[string]interface{}{
		"access_token":  "password-access-token",
		"token_type":    "Bearer",
		"expires_in":    1800,
		"refresh_token": "password-refresh-token",
		"scope":         "openid profile",
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}

		if r.FormValue("grant_type") != "password" {
			t.Errorf("Expected grant_type 'password', got '%s'", r.FormValue("grant_type"))
		}

		if r.FormValue("username") != "testuser" {
			t.Errorf("Expected username 'testuser', got '%s'", r.FormValue("username"))
		}

		if r.FormValue("password") != "testpass" {
			t.Errorf("Expected password 'testpass', got '%s'", r.FormValue("password"))
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenResponse)
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Scopes:       []string{"openid", "profile"},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	token, err := handler.authenticatePassword(context.Background(), "testuser", sealedForTest(t, "testpass"))
	if err != nil {
		t.Fatalf("authenticatePassword() failed: %v", err)
	}

	if openedForTest(t, token.AccessToken()) != "password-access-token" {
		t.Errorf("Expected access token 'password-access-token', got '%s'", openedForTest(t, token.AccessToken()))
	}

	if openedForTest(t, token.RefreshToken()) != "password-refresh-token" {
		t.Errorf("Expected refresh token 'password-refresh-token', got '%s'", openedForTest(t, token.RefreshToken()))
	}
}

func TestAuthenticatePassword_InvalidCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid username or password"}`))
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.authenticatePassword(context.Background(), "wronguser", sealedForTest(t, "wrongpass"))
	if err == nil {
		t.Error("Expected error for invalid credentials")
	}
}

func TestAuthenticatePassword_EmptyCredentials(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	tests := []struct {
		name     string
		username string
		password string
	}{
		{"empty username", "", "password"},
		{"empty password", "username", ""},
		{"both empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := handler.authenticatePassword(context.Background(), tt.username, sealedForTest(t, tt.password))
			if err == nil {
				t.Error("Expected error for empty credentials")
			}
		})
	}
}

func TestRefreshToken_Success(t *testing.T) {
	tokenResponse := map[string]interface{}{
		"access_token":  "new-access-token",
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": "new-refresh-token",
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}

		if r.FormValue("grant_type") != "refresh_token" {
			t.Errorf("Expected grant_type 'refresh_token', got '%s'", r.FormValue("grant_type"))
		}

		if r.FormValue("refresh_token") != "old-refresh-token" {
			t.Errorf("Expected refresh_token 'old-refresh-token', got '%s'", r.FormValue("refresh_token"))
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenResponse)
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	token, err := handler.refreshToken(context.Background(), sealedForTest(t, "old-refresh-token"))
	if err != nil {
		t.Fatalf("refreshToken() failed: %v", err)
	}

	if openedForTest(t, token.AccessToken()) != "new-access-token" {
		t.Errorf("Expected access token 'new-access-token', got '%s'", openedForTest(t, token.AccessToken()))
	}
}

func TestRefreshToken_InvalidRefreshToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid refresh token"}`))
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.refreshToken(context.Background(), sealedForTest(t, "invalid-refresh-token"))
	if err == nil {
		t.Error("Expected error for invalid refresh token")
	}
}

func TestRefreshToken_EmptyToken(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.refreshToken(context.Background(), nil)
	if err == nil {
		t.Error("Expected error for empty refresh token")
	}
}

func TestExchangeToken_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"server_error","error_description":"Internal server error"}`))
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.authenticateClientCredentials(context.Background())
	if err == nil {
		t.Error("Expected error for server error")
	}
}

// TestExchangeToken_RetrySendsTheFullBody pins the retry of a token request: a
// 429, a 503 or a network error followed by a 200 succeeds, and both attempts
// carry the same form.
func TestExchangeToken_RetrySendsTheFullBody(t *testing.T) {
	firstReplies := map[string]http.HandlerFunc{
		"a 429":           func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) },
		"a 503":           func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"a network error": hangUp(t),
	}
	for name, first := range firstReplies {
		t.Run(name, func(t *testing.T) {
			bodies := make(chan string, 3)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("reading the request body: %v", err)
				}
				bodies <- string(body)
				if len(bodies) == 1 {
					first(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"access_token":"test-access-token"}`))
			}))
			defer server.Close()

			config := &Config{
				Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
			}
			handler := newFlowHandler(config, newDefaultHTTPClient(30*time.Second, nil, false))

			token, err := handler.authenticateClientCredentials(context.Background())
			if err != nil {
				t.Fatalf("authenticateClientCredentials() failed: %v", err)
			}
			if err := token.Destroy(); err != nil {
				t.Errorf("Destroy: %v", err)
			}

			if len(bodies) != 2 {
				t.Fatalf("the token endpoint got %d requests, want 2", len(bodies))
			}
			first, second := <-bodies, <-bodies
			if first != second {
				t.Errorf("the retry sent %q, want %q", second, first)
			}
			if !strings.Contains(second, "client_secret=test-secret") {
				t.Errorf("the retry sent %q, want the client secret in it", second)
			}
		})
	}
}

// TestExchangeToken_ExhaustedRetriesReportTheStatus pins what the caller sees
// when the provider never recovers.
func TestExchangeToken_ExhaustedRetriesReportTheStatus(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusServiceUnavailable: "oauth: token exchange failed: status 503",
		http.StatusTooManyRequests:    "oauth: token exchange failed: status 429",
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				w.Write([]byte("try later"))
			}))
			defer server.Close()

			config := &Config{
				Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
			}
			handler := newFlowHandler(config, newDefaultHTTPClient(30*time.Second, nil, false))

			// The status stays; the reply body, which is not an error code, does not.
			_, err := handler.authenticateClientCredentials(context.Background())
			if !errors.Is(err, ErrTokenExchangeFailed) || err.Error() != want {
				t.Errorf("error = %v, want %q", err, want)
			}
		})
	}
}

// unavailableClient returns, for a test in a synctest bubble, a default client
// whose every request is answered with 503 by a server in memory. The returned
// channel is closed once the first reply has been sent, and the counter holds
// the number of requests.
func unavailableClient(t *testing.T) (HTTPClient, <-chan struct{}, *atomic.Int32) {
	t.Helper()
	replied := make(chan struct{})
	var once sync.Once
	var requests atomic.Int32
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer once.Do(func() { close(replied) })
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	client := newDefaultHTTPClient(30*time.Second, nil, false)
	connectInMemory(t, client, server)
	return client, replied, &requests
}

// contextEndingInBackoff returns a context that ends with want, canceled or
// past its deadline, while the retry transport waits after the first reply.
// The first wait is 100ms, on the clock of the test's synctest bubble.
func contextEndingInBackoff(t *testing.T, want error, replied <-chan struct{}) context.Context {
	t.Helper()
	if want == context.DeadlineExceeded {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		select {
		case <-replied:
			time.Sleep(20 * time.Millisecond)
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx
}

// TestExchangeToken_ContextEndsDuringBackoff checks that a caller can match
// both the exchange failure and the reason the context ended.
func TestExchangeToken_ContextEndsDuringBackoff(t *testing.T) {
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(want.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				httpClient, replied, requests := unavailableClient(t)
				config := &Config{
					Provider:     newTestProvider("http://127.0.0.1/auth", "http://127.0.0.1/token"),
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
				}
				handler := newFlowHandler(config, httpClient)

				_, err := handler.exchangeAuthorizationCode(contextEndingInBackoff(t, want, replied), "test-code")
				if !errors.Is(err, ErrTokenExchangeFailed) || !errors.Is(err, want) {
					t.Errorf("error = %v, want ErrTokenExchangeFailed and %v", err, want)
				}
				if err != nil && strings.Contains(err.Error(), "test-secret") {
					t.Errorf("error = %v, carries the client secret", err)
				}
				if n := requests.Load(); n != 1 {
					t.Errorf("the token endpoint got %d requests, want 1", n)
				}
			})
		})
	}
}

// TestGetUserInfo_ContextEndsDuringBackoff checks that a userinfo request whose
// context ends keeps the context error beside ErrOIDCUserInfoFailed.
func TestGetUserInfo_ContextEndsDuringBackoff(t *testing.T) {
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(want.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				httpClient, replied, _ := unavailableClient(t)
				client := newUserInfoClient(httpClient, &Config{
					Provider: &mockUserInfoProvider{userInfoURL: "http://127.0.0.1"},
					OIDC:     &OIDCConfig{Enabled: true, UserInfo: UserInfoConfig{Enabled: true}},
				}, nil)

				_, err := client.GetUserInfo(contextEndingInBackoff(t, want, replied), sealedForTest(t, "test-token"), "https://example.com")
				if !errors.Is(err, ErrOIDCUserInfoFailed) || !errors.Is(err, want) {
					t.Errorf("error = %v, want ErrOIDCUserInfoFailed and %v", err, want)
				}
			})
		})
	}
}

// TestReplyLimits_DocumentedSizes pins the documented limits in bytes: 1 MiB
// for a reply and 64 KiB for one with an error status.
func TestReplyLimits_DocumentedSizes(t *testing.T) {
	const mib, kib64 = 1048576, 65536
	if body, _, err := readReply(ErrTokenExchangeFailed, replyOf(http.StatusOK, strings.NewReader(strings.Repeat("a", mib)))); err != nil || len(body) != mib {
		t.Errorf("a reply of 1 MiB: %d bytes, error %v, want all of it", len(body), err)
	}
	if _, _, err := readReply(ErrTokenExchangeFailed, replyOf(http.StatusOK, strings.NewReader(strings.Repeat("a", mib+1)))); !errors.Is(err, errReplyTooLarge) {
		t.Errorf("a reply of 1 MiB and a byte: error = %v, want errReplyTooLarge", err)
	}
	for size, wantCut := range map[int]bool{kib64: false, kib64 + 1: true} {
		body, cut, err := readReply(ErrTokenExchangeFailed, replyOf(http.StatusBadRequest, strings.NewReader(strings.Repeat("a", size))))
		if err != nil || len(body) != kib64 || cut != wantCut {
			t.Errorf("an error reply of %d bytes: %d bytes, cut %v, error %v, want %d bytes, cut %v", size, len(body), cut, err, kib64, wantCut)
		}
	}
}

// TestStatusError_KnownCodes checks that the error names every registered code
// and every code of a preset provider.
func TestStatusError_KnownCodes(t *testing.T) {
	for source, codes := range map[string]string{
		"RFC 6749":       "invalid_request unauthorized_client access_denied unsupported_response_type invalid_scope server_error temporarily_unavailable invalid_client invalid_grant unsupported_grant_type",
		"RFC 6750":       "invalid_token insufficient_scope",
		"RFC 7009":       "unsupported_token_type",
		"RFC 8628":       "authorization_pending slow_down expired_token",
		"RFC 8707":       "invalid_target",
		"RFC 9449":       "invalid_dpop_proof use_dpop_nonce",
		"OpenID Connect": "interaction_required login_required account_selection_required consent_required invalid_request_uri invalid_request_object request_not_supported request_uri_not_supported registration_not_supported",
		"GitHub":         "bad_verification_code incorrect_client_credentials redirect_uri_mismatch unverified_user_email incorrect_device_code device_flow_disabled",
		"Microsoft":      "invalid_resource",
		"Google":         "admin_policy_enforced org_internal deleted_client",
		"Auth0":          "mfa_required too_many_attempts",
	} {
		for _, code := range strings.Fields(codes) {
			err := statusError(ErrTokenExchangeFailed, http.StatusBadRequest, []byte(`{"error":"`+code+`"}`), false)
			if want := ErrTokenExchangeFailed.Error() + ": status 400: " + code; err.Error() != want {
				t.Errorf("%s: error = %q, want %q", source, err, want)
			}
		}
	}
}

// TestExchangeToken_ErrorInA200Reply covers a provider that reports a failure
// with status 200, as GitHub does.
func TestExchangeToken_ErrorInA200Reply(t *testing.T) {
	for name, tt := range map[string]struct{ reply, want string }{
		"code only":            {`{"error":"bad_verification_code"}`, "oauth: token exchange failed: status 200: bad_verification_code"},
		"with description":     {`{"error":"invalid_grant","error_description":"code expired"}`, "oauth: token exchange failed: status 200: invalid_grant"},
		"beside a token":       {`{"error":"server_error","access_token":"a"}`, "oauth: token exchange failed: status 200: server_error"},
		"unrecognized code":    {`{"error":"invalid grant"}`, "oauth: token exchange failed: status 200: the reply carries an unrecognized error code"},
		"an echoed credential": {`{"error":"token-c94e01"}`, "oauth: token exchange failed: status 200: the reply carries an unrecognized error code"},
		"code not a string":    {`{"error":7}`, "oauth: token exchange failed: status 200: the reply carries an unrecognized error code"},
		"escaped code":         {`{"error":"invalid\u005fgrant"}`, "oauth: token exchange failed: status 200: invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			token, err := parseTokenResponse([]byte(tt.reply))
			if token != nil {
				t.Errorf("parseTokenResponse() token = %v, want nil", token)
			}
			if !errors.Is(err, ErrTokenExchangeFailed) || err == nil || err.Error() != tt.want {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestExchangeToken_EscapedCodeInAnErrorStatus covers a provider that writes
// its error code with JSON escapes: the code is reported as it decodes.
func TestExchangeToken_EscapedCodeInAnErrorStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"\u0069nvalid\u005fgrant"}`))
	}))
	defer server.Close()

	handler := newFlowHandler(&Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}, newDefaultHTTPClient(30*time.Second, nil, false))

	_, err := handler.authenticateClientCredentials(context.Background())
	const want = "oauth: token exchange failed: status 400: invalid_grant"
	if !errors.Is(err, ErrTokenExchangeFailed) || err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// TestExchangeToken_NetworkFailuresAfterA429 covers a token request whose
// first reply is a 429 and whose retries fail in the network: the error keeps
// the 429 and its code, and the network error stays reachable.
func TestExchangeToken_NetworkFailuresAfterA429(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netErr := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		attempts := 0
		httpClient := &defaultHTTPClient{client: &http.Client{Transport: &retryTransport{
			base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts++
				if attempts > 1 {
					return nil, netErr
				}
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"error":"temporarily_unavailable","error_description":"slow down"}`)),
					Request:    r,
				}, nil
			}),
		}}}

		handler := newFlowHandler(&Config{
			Provider:     newTestProvider("http://provider.test/auth", "http://provider.test/token"),
			ClientID:     "test-client",
			ClientSecret: sealedForTest(t, "test-secret"),
		}, httpClient)

		_, err := handler.authenticateClientCredentials(context.Background())
		if !errors.Is(err, ErrTokenExchangeFailed) || !errors.Is(err, netErr) {
			t.Fatalf("error = %v, want ErrTokenExchangeFailed and the network error", err)
		}
		if !strings.Contains(err.Error(), "status 429: temporarily_unavailable") {
			t.Errorf("error = %q, want the last status and code in it", err)
		}
		if strings.Contains(err.Error(), "slow down") {
			t.Errorf("error = %q, carries the description", err)
		}
		if attempts != 3 {
			t.Errorf("the request made %d attempts, want 3", attempts)
		}
	})
}

func TestExchangeToken_MalformedJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{invalid json`))
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.authenticateClientCredentials(context.Background())
	if err == nil {
		t.Error("Expected error for malformed JSON")
	}
}

func TestExchangeToken_NoAccessToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := map[string]interface{}{
			"token_type": "Bearer",
			"expires_in": 3600,
			// Missing access_token
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	config := &Config{
		Provider:     newTestProvider(server.URL+"/auth", server.URL+"/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	_, err := handler.authenticateClientCredentials(context.Background())
	if err == nil {
		t.Error("Expected error for missing access token")
	}
}

func TestBuildAuthURL_Complete(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
		Scopes:       []string{"openid", "profile", "email"},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	// Test with PKCE
	authURL, err := handler.buildAuthURL("random-state", "test-challenge", nil)
	if err != nil {
		t.Fatalf("buildAuthURL() failed: %v", err)
	}

	if !contains(authURL, "client_id=test-client") {
		t.Error("Auth URL missing client_id")
	}

	if !contains(authURL, "redirect_uri=") {
		t.Error("Auth URL missing redirect_uri")
	}

	if !contains(authURL, "response_type=code") {
		t.Error("Auth URL missing response_type")
	}

	if !contains(authURL, "state=random-state") {
		t.Error("Auth URL missing state")
	}

	if !contains(authURL, "code_challenge=test-challenge") {
		t.Error("Auth URL missing code_challenge")
	}

	if !contains(authURL, "code_challenge_method=S256") {
		t.Error("Auth URL missing code_challenge_method")
	}

	if !contains(authURL, "scope=") {
		t.Error("Auth URL missing scope")
	}
}

func TestBuildAuthURL_WithAdditionalParams(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	additionalParams := map[string]string{
		"prompt":                 "consent",
		"access_type":            "offline",
		"include_granted_scopes": "true",
	}

	authURL, err := handler.buildAuthURL("random-state", "", additionalParams)
	if err != nil {
		t.Fatalf("buildAuthURL() failed: %v", err)
	}

	if !contains(authURL, "prompt=consent") {
		t.Error("Auth URL missing prompt parameter")
	}

	if !contains(authURL, "access_type=offline") {
		t.Error("Auth URL missing access_type parameter")
	}

	if !contains(authURL, "include_granted_scopes=true") {
		t.Error("Auth URL missing include_granted_scopes parameter")
	}
}

// TestBuildAuthURL_MaxAgeAndACRValues pins the OIDC request parameters: they
// are sent when OIDC is enabled and they are configured, and not otherwise.
func TestBuildAuthURL_MaxAgeAndACRValues(t *testing.T) {
	for name, tt := range map[string]struct {
		oidc      *OIDCConfig
		extra     map[string]string
		maxAge    string
		acrValues string
	}{
		"configured": {oidc: &OIDCConfig{Enabled: true, MaxAge: 300, ACRValues: []string{"silver", "gold"}}, maxAge: "300", acrValues: "silver gold"},
		"overridden": {oidc: &OIDCConfig{Enabled: true, MaxAge: 300}, extra: map[string]string{"max_age": "0"}, maxAge: "0"},
		"acr_values overridden": {oidc: &OIDCConfig{Enabled: true, MaxAge: 300, ACRValues: []string{"silver", "gold"}},
			extra: map[string]string{"acr_values": "platinum"}, maxAge: "300", acrValues: "platinum"},
		"not set":       {oidc: &OIDCConfig{Enabled: true}},
		"OIDC disabled": {oidc: &OIDCConfig{MaxAge: 300, ACRValues: []string{"gold"}}},
		"no OIDC":       {},
	} {
		t.Run(name, func(t *testing.T) {
			handler := newFlowHandler(&Config{Provider: Google(), ClientID: "test-client", OIDC: tt.oidc}, nil)

			authURL, err := handler.buildAuthURL("random-state", "", tt.extra)
			if err != nil {
				t.Fatalf("buildAuthURL() failed: %v", err)
			}
			parsed, err := url.Parse(authURL)
			if err != nil {
				t.Fatalf("url.Parse: %v", err)
			}

			for param, want := range map[string]string{"max_age": tt.maxAge, "acr_values": tt.acrValues} {
				got := parsed.Query()[param]
				if want == "" && len(got) == 0 {
					continue
				}
				if len(got) != 1 || got[0] != want {
					t.Errorf("%s = %q, want %q once", param, got, want)
				}
			}
		})
	}
}

// TestBuildAuthURL_EndpointQuery covers an authorization endpoint with its own
// query: a parameter that this package, the configuration or additionalParams
// sets replaces every occurrence of the same decoded name there, and every
// other part stays byte for byte, before the added parameters. want holds the
// endpoint's parameters that remain; the full parsed query must be them plus
// what the same call gives for an endpoint without a query. keptRaw, when set,
// must start the raw query.
func TestBuildAuthURL_EndpointQuery(t *testing.T) {
	const base = "https://idp.test/authorize"
	maxAge := &OIDCConfig{Enabled: true, MaxAge: 300}
	acr := &OIDCConfig{Enabled: true, ACRValues: []string{"gold"}}
	for name, tt := range map[string]struct {
		query     string
		oidc      *OIDCConfig
		extra     map[string]string
		challenge string
		scopes    []string
		want      url.Values
		keptRaw   string
	}{
		"max_age in the endpoint and the configuration":    {query: "?max_age=3600", oidc: maxAge},
		"max_age in the endpoint and additionalParams":     {query: "?max_age=3600", oidc: maxAge, extra: map[string]string{"max_age": "0"}},
		"max_age in the endpoint only":                     {query: "?max_age=3600", oidc: &OIDCConfig{Enabled: true}, want: url.Values{"max_age": {"3600"}}},
		"acr_values in the endpoint and the configuration": {query: "?acr_values=silver", oidc: acr},
		"acr_values in the endpoint and additionalParams":  {query: "?acr_values=silver", oidc: acr, extra: map[string]string{"acr_values": "platinum"}},
		"acr_values in the endpoint only":                  {query: "?acr_values=silver", want: url.Values{"acr_values": {"silver"}}},
		"reserved parameters in the endpoint": {query: "?client_id=other&redirect_uri=https%3A%2F%2Fevil.test&response_type=token&state=x&scope=admin&code_challenge=c&code_challenge_method=plain",
			challenge: "test-challenge", scopes: []string{"openid"}},
		"a reserved parameter that nobody sets": {query: "?scope=admin", want: url.Values{"scope": {"admin"}}, keptRaw: "scope=admin&"},
		"a repeated name":                       {query: "?max_age=1&max_age=2", oidc: maxAge},
		"an encoded name":                       {query: "?max%5Fage=1&client%5Fid=other&acr+values=x", oidc: maxAge, want: url.Values{"acr values": {"x"}}, keptRaw: "acr+values=x&"},
		"an additionalParams name":              {query: "?prompt=none", extra: map[string]string{"prompt": "login"}},
		"an unrelated parameter": {query: "?tenant=a%2Fb&x=1&max_age=9", oidc: maxAge,
			want: url.Values{"tenant": {"a/b"}, "x": {"1"}}, keptRaw: "tenant=a%2Fb&x=1&"},
		"an endpoint that ends in ?":    {query: "?"},
		"an endpoint that ends in &":    {query: "?x=1&", want: url.Values{"x": {"1"}}, keptRaw: "x=1&"},
		"a name that cannot be decoded": {query: "?%zz=1&state=x", keptRaw: "%zz=1&"},
	} {
		t.Run(name, func(t *testing.T) {
			build := func(endpoint string) *url.URL {
				t.Helper()
				handler := newFlowHandler(&Config{
					Provider:    newTestProvider(endpoint, "https://idp.test/token"),
					ClientID:    "test-client",
					RedirectURL: "http://localhost:8080/callback",
					Scopes:      tt.scopes,
					OIDC:        tt.oidc,
				}, nil)
				authURL, err := handler.buildAuthURL("random-state", tt.challenge, tt.extra)
				if err != nil {
					t.Fatalf("buildAuthURL() failed: %v", err)
				}
				parsed, err := url.Parse(authURL)
				if err != nil {
					t.Fatalf("buildAuthURL() = %q, not a valid URL: %v", authURL, err)
				}
				return parsed
			}
			got, plain := build(base+tt.query), build(base)
			want := plain.Query()
			for key, values := range tt.want {
				want[key] = values
			}
			gotQuery, _ := url.ParseQuery(got.RawQuery) // the undecodable part is dropped here
			if !reflect.DeepEqual(gotQuery, want) {
				t.Errorf("query = %v, want %v", gotQuery, want)
			}
			if !strings.HasPrefix(got.RawQuery, tt.keptRaw) {
				t.Errorf("raw query = %q, want it to start with %q", got.RawQuery, tt.keptRaw)
			}
			if got.Scheme+"://"+got.Host+got.Path != base {
				t.Errorf("URL = %q, want it at %q", got, base)
			}
		})
	}
}

// TestBuildAuthURL_EndpointWithAFragment covers an authorization endpoint with
// a fragment, behind which the parameters would land: the configuration
// check and buildAuthURL refuse it.
func TestBuildAuthURL_EndpointWithAFragment(t *testing.T) {
	config := &Config{
		Provider:     newTestProvider("https://idp.test/authorize#x", "https://idp.test/token"),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
		Flow:         FlowAuthorizationCode,
	}
	if err := config.validateAuthorizationCode(); !errors.Is(err, ErrInvalidConfiguration) {
		t.Errorf("validateAuthorizationCode() error = %v, want ErrInvalidConfiguration", err)
	}
	if _, err := newFlowHandler(config, nil).buildAuthURL("random-state", "", nil); !errors.Is(err, ErrInvalidConfiguration) {
		t.Errorf("buildAuthURL() error = %v, want ErrInvalidConfiguration", err)
	}
}

func TestFlowHandler_BuildAuthURL_WithoutPKCE(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		RedirectURL:  "http://localhost:8080/callback",
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	handler := newFlowHandler(config, httpClient)

	authURL, err := handler.buildAuthURL("random-state", "", nil)
	if err != nil {
		t.Fatalf("buildAuthURL() failed: %v", err)
	}

	if contains(authURL, "code_challenge=") {
		t.Error("Auth URL should not have code_challenge without PKCE")
	}

	if contains(authURL, "code_challenge_method=") {
		t.Error("Auth URL should not have code_challenge_method without PKCE")
	}
}

// Helper function for creating test providers
func newTestProvider(authURL, tokenURL string) Provider {
	prov, _ := CustomProvider(ProviderConfig{
		ProviderName:  "test",
		AuthEndpoint:  authURL,
		TokenEndpoint: tokenURL,
	})
	return prov
}
