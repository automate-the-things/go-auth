package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestNewTokenValidator_Success(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}

	if validator == nil {
		t.Fatal("Expected non-nil validator")
	}

	if validator.jwks == nil {
		t.Error("Expected JWKS to be initialized")
	}

	validator.Close()
}

// TestNewTokenValidator_InvalidJWKS pins what an unreachable JWKS URL does: the
// failed first fetch is logged, not returned, so construction succeeds with an
// empty key set, and a token that is otherwise valid is refused.
func TestNewTokenValidator_InvalidJWKS(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	// A server that hangs up fails the fetch at once. The key set fetches with
	// a client of its own, so no dial can be injected; the server stays open,
	// so that no other test can be given its port.
	jwksServer := httptest.NewServer(hangUp(t))
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	// Validate one token only: the JWKS client refetches for an unknown key and
	// rate-limits the next refetch, which would block.
	claims, err := validator.validate(context.Background(), sealedForTest(t, token))
	if !errors.Is(err, ErrInvalidToken) {
		t.Errorf("validate() error = %v, want ErrInvalidToken", err)
	}
	if claims != nil {
		t.Errorf("validate() claims = %+v, want nil", claims)
	}
}

func TestValidate_JWT(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	claims, err := validator.validate(context.Background(), sealedForTest(t, token))
	if err != nil {
		t.Fatalf("validate() failed: %v", err)
	}

	if claims.Subject != "user123" {
		t.Errorf("Expected subject 'user123', got '%s'", claims.Subject)
	}
}

func TestValidate_Introspection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/introspect" {
			t.Errorf("Unexpected path: %s", r.URL.Path)
		}

		response := map[string]interface{}{
			"active":   true,
			"sub":      "user456",
			"aud":      []string{"test-client"},
			"iss":      "https://issuer.example.com",
			"exp":      time.Now().Add(1 * time.Hour).Unix(),
			"iat":      time.Now().Unix(),
			"scope":    "openid profile email",
			"email":    "user@example.com",
			"username": "user456",
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:           ValidationIntrospection,
			IntrospectionURL: server.URL + "/introspect",
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	claims, err := validator.validate(context.Background(), sealedForTest(t, "opaque-token"))
	if err != nil {
		t.Fatalf("validate() failed: %v", err)
	}

	if claims.Subject != "user456" {
		t.Errorf("Expected subject 'user456', got '%s'", claims.Subject)
	}

	if claims.Email != "user@example.com" {
		t.Errorf("Expected email 'user@example.com', got '%s'", claims.Email)
	}

	if len(claims.Scopes) != 3 {
		t.Errorf("Expected 3 scopes, got %d", len(claims.Scopes))
	}
}

func TestValidate_Hybrid(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	introspectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := map[string]interface{}{
			"active": true,
			"sub":    "user789",
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}))
	defer introspectServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:           ValidationHybrid,
			JWKSURL:          jwksServer.URL,
			IntrospectionURL: introspectServer.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	// Test with JWT - should validate with JWT
	jwtToken := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	claims, err := validator.validate(context.Background(), sealedForTest(t, jwtToken))
	if err != nil {
		t.Fatalf("validate() with JWT failed: %v", err)
	}

	if claims.Subject != "user123" {
		t.Errorf("Expected subject 'user123', got '%s'", claims.Subject)
	}

	// Test with opaque token - should fall back to introspection
	claims, err = validator.validate(context.Background(), sealedForTest(t, "opaque-token"))
	if err != nil {
		t.Fatalf("validate() with opaque token failed: %v", err)
	}

	if claims.Subject != "user789" {
		t.Errorf("Expected subject 'user789', got '%s'", claims.Subject)
	}
}

func TestValidateJWT_ValidToken(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:   ValidationJWT,
			JWKSURL:  jwksServer.URL,
			Issuer:   "https://accounts.google.com",
			Audience: "test-client",
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub":   "user123",
		"iss":   "https://accounts.google.com",
		"aud":   "test-client",
		"exp":   time.Now().Add(1 * time.Hour).Unix(),
		"iat":   time.Now().Unix(),
		"email": "test@example.com",
		"name":  "Test User",
	})

	claims, err := validator.validateJWT(context.Background(), sealedForTest(t, token))
	if err != nil {
		t.Fatalf("validateJWT() failed: %v", err)
	}

	if claims.Subject != "user123" {
		t.Errorf("Expected subject 'user123', got '%s'", claims.Subject)
	}

	if claims.Issuer != "https://accounts.google.com" {
		t.Errorf("Expected issuer 'https://accounts.google.com', got '%s'", claims.Issuer)
	}

	if len(claims.Audience) != 1 || claims.Audience[0] != "test-client" {
		t.Errorf("Expected audience ['test-client'], got %v", claims.Audience)
	}
}

func TestValidateJWT_ExpiredToken(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"exp": time.Now().Add(-1 * time.Hour).Unix(),
		"iat": time.Now().Add(-2 * time.Hour).Unix(),
	})

	_, err = validator.validateJWT(context.Background(), sealedForTest(t, token))
	if err == nil {
		t.Error("Expected error for expired token")
	}

	if err != ErrExpiredToken && !containsError(err, ErrExpiredToken) {
		t.Errorf("Expected ErrExpiredToken, got %v", err)
	}
}

func TestValidateJWT_InvalidSignature(t *testing.T) {
	privateKey1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	privateKey2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	// JWKS server has key1, but we sign with key2
	jwksServer := createMockJWKSServer(t, &privateKey1.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey2, jwt.MapClaims{
		"sub": "user123",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	_, err = validator.validateJWT(context.Background(), sealedForTest(t, token))
	if err == nil {
		t.Error("Expected error for invalid signature")
	}
}

func TestValidateJWT_WrongIssuer(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: jwksServer.URL,
			Issuer:  "https://expected-issuer.com",
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"iss": "https://wrong-issuer.com",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	_, err = validator.validateJWT(context.Background(), sealedForTest(t, token))
	// A JWT is judged without an HTTP reply, so its error names no status.
	if !errors.Is(err, ErrInvalidToken) || err.Error() != "oauth: invalid token: invalid issuer" {
		t.Errorf("validateJWT() error = %v, want ErrInvalidToken, invalid issuer", err)
	}
}

func TestValidateJWT_WrongAudience(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:   ValidationJWT,
			JWKSURL:  jwksServer.URL,
			Audience: "expected-audience",
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"aud": "wrong-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})

	_, err = validator.validateJWT(context.Background(), sealedForTest(t, token))
	if err == nil {
		t.Error("Expected error for wrong audience")
	}
}

// TestValidateJWT_EmptyAudience checks that a JWT refuses the empty audiences
// introspection refuses when an audience is configured.
func TestValidateJWT_EmptyAudience(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	validator, err := newTokenValidator(&Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation:   TokenValidationConfig{Method: ValidationJWT, JWKSURL: jwksServer.URL, Audience: "api"},
	}, newDefaultHTTPClient(30*time.Second, nil, false))
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	for name, aud := range map[string]any{
		"empty array":              []any{},
		"empty string":             "",
		"array of an empty string": []any{""},
		"null":                     nil,
	} {
		t.Run(name, func(t *testing.T) {
			token := createTestJWT(t, privateKey, jwt.MapClaims{
				"sub": "user123",
				"aud": aud,
				"exp": time.Now().Add(time.Hour).Unix(),
				"iat": time.Now().Unix(),
			})
			if _, err := validator.validateJWT(context.Background(), sealedForTest(t, token)); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("validateJWT() error = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestValidateJWT_MissingRequiredClaims(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:         ValidationJWT,
			JWKSURL:        jwksServer.URL,
			RequiredClaims: []string{"email", "email_verified"},
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	token := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
		// Missing email claim
	})

	_, err = validator.validateJWT(context.Background(), sealedForTest(t, token))
	if err == nil {
		t.Error("Expected error for missing required claims")
	}
}

func TestIntrospectToken_Active(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("Expected POST, got %s", r.Method)
		}

		response := map[string]interface{}{
			"active":         true,
			"sub":            "user123",
			"aud":            []string{"test-client"},
			"iss":            "https://issuer.example.com",
			"exp":            time.Now().Add(1 * time.Hour).Unix(),
			"iat":            time.Now().Unix(),
			"scope":          "openid profile email",
			"email":          "user@example.com",
			"email_verified": true,
			"name":           "Test User",
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:           ValidationIntrospection,
			IntrospectionURL: server.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	claims, err := validator.introspectToken(context.Background(), sealedForTest(t, "test-token"))
	if err != nil {
		t.Fatalf("introspectToken() failed: %v", err)
	}

	if claims.Subject != "user123" {
		t.Errorf("Expected subject 'user123', got '%s'", claims.Subject)
	}

	if claims.Email != "user@example.com" {
		t.Errorf("Expected email 'user@example.com', got '%s'", claims.Email)
	}

	if !claims.EmailVerified {
		t.Error("Expected email_verified to be true")
	}
}

func TestIntrospectToken_Inactive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := map[string]interface{}{
			"active": false,
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:           ValidationIntrospection,
			IntrospectionURL: server.URL,
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	_, err = validator.introspectToken(context.Background(), sealedForTest(t, "test-token"))
	if err == nil {
		t.Error("Expected error for inactive token")
	}

	if !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Expected ErrInvalidToken, got %v", err)
	}
}

// TestIntrospectToken_Replies covers the forms a 200 introspection reply can
// take: RFC 7662 section 2.2 allows aud to be a string or an array, and an
// error in place of a verdict is a failed introspection, not a refused token.
func TestIntrospectToken_Replies(t *testing.T) {
	for name, tt := range map[string]struct {
		reply    string
		audience []string
		wantErr  error
		wantText string
	}{
		"string audience": {reply: `{"active":true,"aud":"api"}`, audience: []string{"api"}},
		"array audience":  {reply: `{"active":true,"aud":["api","web"]}`, audience: []string{"api", "web"}},
		"null audience":   {reply: `{"active":true,"aud":null}`},
		"no audience":     {reply: `{"active":true}`},
		"number audience": {reply: `{"active":true,"aud":42}`, wantErr: ErrIntrospectionFailed,
			wantText: "oauth: introspection failed: status 200: the reply could not be decoded"},
		"error, no verdict": {reply: `{"error":"invalid_client","error_description":"unknown client"}`, wantErr: ErrIntrospectionFailed, wantText: "oauth: introspection failed: status 200: invalid_client"},
		"error and active":  {reply: `{"active":true,"error":"server_error"}`, wantErr: ErrIntrospectionFailed, wantText: "oauth: introspection failed: status 200: server_error"},
		"error, inactive":   {reply: `{"active":false,"error":"invalid_token"}`, wantErr: ErrInvalidToken, wantText: "oauth: invalid token: status 200: invalid_token"},
		"unknown error, inactive": {reply: `{"active":false,"error":"token-c94e01"}`, wantErr: ErrInvalidToken,
			wantText: "oauth: invalid token: status 200: the reply carries an unrecognized error code"},
		"inactive": {reply: `{"active":false}`, wantErr: ErrInvalidToken, wantText: "oauth: invalid token: status 200: the token is not active"},
		"error, inactive, wrong-typed aud": {reply: `{"active":false,"error":"invalid_token","aud":42}`, wantErr: ErrInvalidToken,
			wantText: "oauth: invalid token: status 200: invalid_token"},
		"inactive, wrong-typed claims": {reply: `{"active":false,"aud":42,"exp":"soon","iss":7}`, wantErr: ErrInvalidToken,
			wantText: "oauth: invalid token: status 200: the token is not active"},
		"wrong-typed verdict": {reply: `{"active":"no"}`, wantErr: ErrIntrospectionFailed,
			wantText: "oauth: introspection failed: status 200: the reply could not be decoded"},
		"no verdict": {reply: `{"sub":"u"}`, wantErr: ErrInvalidToken, wantText: "oauth: invalid token: status 200: the token is not active"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tt.reply))
			}))
			defer server.Close()

			validator, err := newTokenValidator(&Config{
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
				Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: server.URL},
			}, newDefaultHTTPClient(30*time.Second, nil, false))
			if err != nil {
				t.Fatalf("newTokenValidator() failed: %v", err)
			}
			defer validator.Close()

			claims, err := validator.introspectToken(context.Background(), sealedForTest(t, "test-token"))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || tt.wantText != "" && err.Error() != tt.wantText {
					t.Errorf("introspectToken() error = %v, want %v with %q", err, tt.wantErr, tt.wantText)
				}
				return
			}
			if err != nil {
				t.Fatalf("introspectToken() failed: %v", err)
			}
			if !slices.Equal(claims.Audience, tt.audience) {
				t.Errorf("Audience = %q, want %q", claims.Audience, tt.audience)
			}
		})
	}
}

// TestIntrospectToken_ContextEndsDuringBackoff checks that a caller can match
// both the introspection failure and the reason the context ended.
func TestIntrospectToken_ContextEndsDuringBackoff(t *testing.T) {
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(want.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				httpClient, replied, requests := unavailableClient(t)
				validator, err := newTokenValidator(&Config{
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
					Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: "http://127.0.0.1"},
				}, httpClient)
				if err != nil {
					t.Fatalf("newTokenValidator() failed: %v", err)
				}
				defer validator.Close()

				_, err = validator.introspectToken(contextEndingInBackoff(t, want, replied), sealedForTest(t, "test-token"))
				if !errors.Is(err, ErrIntrospectionFailed) || !errors.Is(err, want) {
					t.Errorf("error = %v, want ErrIntrospectionFailed and %v", err, want)
				}
				if err != nil && strings.Contains(err.Error(), "test-secret") {
					t.Errorf("error = %v, carries the client secret", err)
				}
				if n := requests.Load(); n != 1 {
					t.Errorf("the introspection endpoint got %d requests, want 1", n)
				}
			})
		})
	}
}

// TestIntrospection_Audience checks that introspection applies
// Validation.Audience to an aud the reply carries, alone and as the fallback
// of hybrid validation, and that a refused token is not cached.
func TestIntrospection_Audience(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	cases := map[string]struct {
		reply   string
		refused bool
	}{
		"string, other audience":   {reply: `{"active":true,"sub":"u","aud":"other-api"}`, refused: true},
		"array, other audiences":   {reply: `{"active":true,"sub":"u","aud":["other-api","web"]}`, refused: true},
		"string, the audience":     {reply: `{"active":true,"sub":"u","aud":"api"}`},
		"array with the audience":  {reply: `{"active":true,"sub":"u","aud":["web","api"]}`},
		"no audience":              {reply: `{"active":true,"sub":"u"}`},
		"empty array":              {reply: `{"active":true,"sub":"u","aud":[]}`, refused: true},
		"empty string":             {reply: `{"active":true,"sub":"u","aud":""}`, refused: true},
		"array of an empty string": {reply: `{"active":true,"sub":"u","aud":[""]}`, refused: true},
		"null":                     {reply: `{"active":true,"sub":"u","aud":null}`, refused: true},
		// encoding/json decodes a repeated member into the same field.
		"the audience, then null":        {reply: `{"active":true,"sub":"u","aud":"api","aud":null}`, refused: true},
		"the audience, then empty array": {reply: `{"active":true,"sub":"u","aud":["api"],"aud":[]}`, refused: true},
		"null, then the audience":        {reply: `{"active":true,"sub":"u","aud":null,"aud":"api"}`},
	}
	for _, method := range []ValidationMethod{ValidationIntrospection, ValidationHybrid} {
		for name, tt := range cases {
			t.Run(string(method)+"/"+name, func(t *testing.T) {
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(tt.reply))
				}))
				defer server.Close()

				auth, err := NewAuthenticator(&Config{
					Provider:     Google(),
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
					Flow:         FlowTokenValidation,
					Validation: TokenValidationConfig{
						Method:           method,
						JWKSURL:          jwksServer.URL,
						IntrospectionURL: server.URL,
						Audience:         "api",
					},
					Cache: CacheConfig{Enabled: true, MaxSize: 10, TTL: time.Minute},
				})
				if err != nil {
					t.Fatalf("NewAuthenticator() failed: %v", err)
				}
				defer auth.Close()

				// The token is not a JWT, so hybrid validation falls back to
				// introspection.
				token := sealedForTest(t, "opaque-token")
				for range 2 {
					claims, err := auth.ValidateToken(context.Background(), token)
					if tt.refused {
						if !errors.Is(err, ErrInvalidToken) || err.Error() != "oauth: invalid token: status 200: invalid audience" {
							t.Fatalf("ValidateToken() = %v, %v; want ErrInvalidToken, invalid audience", claims, err)
						}
					} else if err != nil {
						t.Fatalf("ValidateToken() failed: %v", err)
					}
				}

				// An accepted token is answered from the cache the second
				// time; a refused one goes back to the provider.
				want := int32(1)
				if tt.refused {
					want = 2
				}
				if n := requests.Load(); n != want {
					t.Errorf("the introspection endpoint got %d requests, want %d", n, want)
				}
			})
		}
	}
}

// TestIntrospection_Issuer checks that an introspection reply, also the
// fallback of hybrid validation for a signed JWT from another issuer, is
// refused when its iss is supplied and is not the configured issuer.
func TestIntrospection_Issuer(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	const expected, wrong = "https://expected-issuer.com", "https://wrong-issuer.com"
	cases := map[string]struct {
		reply   string
		refused bool
	}{
		"the other issuer":      {reply: `{"active":true,"sub":"u","aud":"api","iss":"` + wrong + `"}`, refused: true},
		"the issuer":            {reply: `{"active":true,"sub":"u","aud":"api","iss":"` + expected + `"}`},
		"no issuer":             {reply: `{"active":true,"sub":"u","aud":"api"}`},
		"empty issuer":          {reply: `{"active":true,"sub":"u","aud":"api","iss":""}`, refused: true},
		"null issuer":           {reply: `{"active":true,"sub":"u","aud":"api","iss":null}`, refused: true},
		"the issuer, then null": {reply: `{"active":true,"sub":"u","aud":"api","iss":"` + expected + `","iss":null}`, refused: true},
		"null, then the issuer": {reply: `{"active":true,"sub":"u","aud":"api","iss":null,"iss":"` + expected + `"}`},
	}
	for _, method := range []ValidationMethod{ValidationIntrospection, ValidationHybrid} {
		for name, tt := range cases {
			t.Run(string(method)+"/"+name, func(t *testing.T) {
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(tt.reply))
				}))
				defer server.Close()

				auth, err := NewAuthenticator(&Config{
					Provider:     Google(),
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
					Flow:         FlowTokenValidation,
					Validation: TokenValidationConfig{
						Method:           method,
						JWKSURL:          jwksServer.URL,
						IntrospectionURL: server.URL,
						Issuer:           expected,
						Audience:         "api",
					},
					Cache: CacheConfig{Enabled: true, MaxSize: 10, TTL: time.Minute},
				})
				if err != nil {
					t.Fatalf("NewAuthenticator() failed: %v", err)
				}
				defer auth.Close()

				// A validly signed JWT from another issuer with the configured
				// audience: hybrid validation refuses it locally and falls
				// back to introspection.
				token := sealedForTest(t, createTestJWT(t, privateKey, jwt.MapClaims{
					"sub": "u",
					"iss": wrong,
					"aud": "api",
					"exp": time.Now().Add(time.Hour).Unix(),
					"iat": time.Now().Unix(),
				}))
				for range 2 {
					claims, err := auth.ValidateToken(context.Background(), token)
					if tt.refused {
						if !errors.Is(err, ErrInvalidToken) || err.Error() != "oauth: invalid token: status 200: invalid issuer" {
							t.Fatalf("ValidateToken() = %v, %v; want ErrInvalidToken, invalid issuer", claims, err)
						}
					} else if err != nil {
						t.Fatalf("ValidateToken() failed: %v", err)
					}
				}

				// An accepted token is answered from the cache the second
				// time; a refused one goes back to the provider.
				want := int32(1)
				if tt.refused {
					want = 2
				}
				if n := requests.Load(); n != want {
					t.Errorf("the introspection endpoint got %d requests, want %d", n, want)
				}
			})
		}
	}
}

// TestHybrid_DefaultIssuer checks hybrid validation with the issuer defaulted
// from the provider: a JWT of another issuer falls back to introspection, an
// active reply without iss is accepted unless RequiredClaims names iss, and a
// reply with another iss is refused.
func TestHybrid_DefaultIssuer(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	const wrong = "https://wrong-issuer.com"
	cases := map[string]struct {
		reply          string
		requiredClaims []string
		wantErr        error
	}{
		"no iss":               {reply: `{"active":true,"sub":"u","aud":"api"}`},
		"no iss, iss required": {reply: `{"active":true,"sub":"u","aud":"api"}`, requiredClaims: []string{"iss"}, wantErr: ErrInvalidClaims},
		"the other iss":        {reply: `{"active":true,"sub":"u","aud":"api","iss":"` + wrong + `"}`, wantErr: ErrInvalidToken},
		"the provider's iss":   {reply: `{"active":true,"sub":"u","aud":"api","iss":"https://accounts.google.com"}`},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tt.reply))
			}))
			defer server.Close()

			cfg := &Config{
				Provider:     Google(),
				ClientID:     "test-client",
				ClientSecret: sealedForTest(t, "test-secret"),
				Flow:         FlowTokenValidation,
				Validation: TokenValidationConfig{
					Method:           ValidationHybrid,
					JWKSURL:          jwksServer.URL,
					IntrospectionURL: server.URL,
					Audience:         "api",
					RequiredClaims:   tt.requiredClaims,
				},
			}
			auth, err := NewAuthenticator(cfg)
			if err != nil {
				t.Fatalf("NewAuthenticator() failed: %v", err)
			}
			defer auth.Close()
			if cfg.Validation.Issuer != "https://accounts.google.com" {
				t.Fatalf("Validation.Issuer = %q, want Google()'s issuer", cfg.Validation.Issuer)
			}

			// A validly signed JWT of another issuer: JWT validation
			// refuses it, and hybrid validation falls back to introspection.
			token := sealedForTest(t, createTestJWT(t, privateKey, jwt.MapClaims{
				"sub": "u",
				"iss": wrong,
				"aud": "api",
				"exp": time.Now().Add(time.Hour).Unix(),
				"iat": time.Now().Unix(),
			}))
			claims, err := auth.ValidateToken(context.Background(), token)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ValidateToken() = %v, %v; want %v", claims, err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("ValidateToken() failed: %v", err)
			}
		})
	}
}

// TestIntrospection_RequiredClaims checks that a 200 introspection reply
// without a required claim is refused with the status, while the same claim
// missing from a JWT, which has no reply, keeps its text.
func TestIntrospection_RequiredClaims(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"active":true,"sub":"u"}`))
	}))
	defer server.Close()

	validator, err := newTokenValidator(&Config{
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:           ValidationIntrospection,
			IntrospectionURL: server.URL,
			RequiredClaims:   []string{"sub", "email"},
		},
	}, newDefaultHTTPClient(30*time.Second, nil, false))
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	_, err = validator.introspectToken(context.Background(), sealedForTest(t, "test-token"))
	if !errors.Is(err, ErrInvalidClaims) || err.Error() != "oauth: invalid claims: status 200: missing required claim email" {
		t.Errorf("introspectToken() error = %v, want ErrInvalidClaims with status 200", err)
	}

	err = validator.validateRequiredClaims(&TokenClaims{Subject: "u"})
	if !errors.Is(err, ErrInvalidClaims) || err.Error() != "oauth: invalid claims: missing required claim email" {
		t.Errorf("validateRequiredClaims() error = %v, want ErrInvalidClaims without a status", err)
	}
}

// TestIntrospection_RequiredClaimOmitted checks that an introspection reply
// without aud or iss, which is otherwise accepted, is refused when that member
// is required, alone and as the fallback of hybrid validation, and that
// nothing is cached.
func TestIntrospection_RequiredClaimOmitted(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	for _, method := range []ValidationMethod{ValidationIntrospection, ValidationHybrid} {
		for claim, reply := range map[string]string{
			"aud": `{"active":true,"sub":"u","iss":"https://issuer.test"}`,
			"iss": `{"active":true,"sub":"u","aud":"api"}`,
		} {
			t.Run(string(method)+"/"+claim, func(t *testing.T) {
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					statusReply(http.StatusOK, reply)(w, r)
				}))
				defer server.Close()

				auth, err := NewAuthenticator(&Config{
					Provider:     Google(),
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
					Flow:         FlowTokenValidation,
					Validation: TokenValidationConfig{
						Method:           method,
						JWKSURL:          jwksServer.URL,
						IntrospectionURL: server.URL,
						Issuer:           "https://issuer.test",
						Audience:         "api",
						RequiredClaims:   []string{claim},
					},
					Cache: CacheConfig{Enabled: true, MaxSize: 10, TTL: time.Minute},
				})
				if err != nil {
					t.Fatalf("NewAuthenticator() failed: %v", err)
				}
				defer auth.Close()

				token := sealedForTest(t, "opaque-token")
				for range 2 {
					_, err := auth.ValidateToken(context.Background(), token)
					if !errors.Is(err, ErrInvalidClaims) || err.Error() != "oauth: invalid claims: status 200: missing required claim "+claim {
						t.Errorf("ValidateToken() error = %v, want ErrInvalidClaims for %s", err, claim)
					}
				}
				// A cached token would be answered without a second request.
				if n := requests.Load(); n != 2 {
					t.Errorf("the introspection endpoint got %d requests, want 2", n)
				}
			})
		}
	}
}

func TestIntrospectToken_NetworkError(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			Method:           ValidationIntrospection,
			IntrospectionURL: "http://invalid-url-that-does-not-exist.local/introspect",
		},
	}

	httpClient := newDefaultHTTPClient(1*time.Second, nil, false)
	validator, err := newTokenValidator(config, httpClient)
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	_, err = validator.introspectToken(context.Background(), sealedForTest(t, "test-token"))
	if err == nil {
		t.Error("Expected error for network failure")
	}
}

func TestValidateRequiredClaims_AllPresent(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			RequiredClaims: []string{"sub", "email", "name"},
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator := &tokenValidator{
		config:     config,
		httpClient: httpClient,
	}

	claims := &TokenClaims{
		Subject: "user123",
		Email:   "test@example.com",
		Name:    "Test User",
	}

	err := validator.validateRequiredClaims(claims)
	if err != nil {
		t.Errorf("validateRequiredClaims() failed: %v", err)
	}
}

func TestValidateRequiredClaims_Missing(t *testing.T) {
	config := &Config{
		Provider:     Google(),
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Validation: TokenValidationConfig{
			RequiredClaims: []string{"sub", "email", "phone"},
		},
	}

	httpClient := newDefaultHTTPClient(30*time.Second, nil, false)
	validator := &tokenValidator{
		config:     config,
		httpClient: httpClient,
	}

	claims := &TokenClaims{
		Subject: "user123",
		Email:   "test@example.com",
		// Missing phone
	}

	err := validator.validateRequiredClaims(claims)
	if err == nil {
		t.Error("Expected error for missing required claims")
	}

	if !containsError(err, ErrInvalidClaims) {
		t.Errorf("Expected ErrInvalidClaims, got %v", err)
	}
}

func TestContainsAudience_StringAudience(t *testing.T) {
	audiences := []string{"client1", "client2", "client3"}

	if !containsString(audiences, "client2") {
		t.Error("Expected to find 'client2' in audiences")
	}
}

func TestContainsAudience_NotFound(t *testing.T) {
	audiences := []string{"client1", "client2", "client3"}

	if containsString(audiences, "client4") {
		t.Error("Should not find 'client4' in audiences")
	}
}

func TestContainsAudience_EmptyList(t *testing.T) {
	var audiences []string

	if containsString(audiences, "client1") {
		t.Error("Should not find audience in empty list")
	}
}
