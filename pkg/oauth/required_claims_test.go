package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// emailVerifiedCases are the email_verified members of a reply or token, as
// JSON text after the other members, with whether a required email_verified
// is present.
var emailVerifiedCases = []struct {
	name    string
	member  string
	present bool
}{
	{name: "absent", member: ``, present: false},
	{name: "null", member: `,"email_verified":null`, present: false},
	{name: "false", member: `,"email_verified":false`, present: true},
	{name: "true", member: `,"email_verified":true`, present: true},
	{name: "repeated, last null", member: `,"email_verified":true,"email_verified":null`, present: false},
	{name: "repeated, last false", member: `,"email_verified":null,"email_verified":false`, present: true},
}

// TestIntrospection_RequiredEmailVerified checks that a required
// email_verified that an introspection reply leaves out or sets to null is
// refused with the status and not cached, while an explicit false passes.
func TestIntrospection_RequiredEmailVerified(t *testing.T) {
	audiences := map[string]string{
		"aud string": `"aud":"test-client"`,
		"aud array":  `"aud":["other","test-client"]`,
	}
	for audName, aud := range audiences {
		for _, tt := range emailVerifiedCases {
			t.Run(audName+"/"+tt.name, func(t *testing.T) {
				reply := `{"active":true,"sub":"u",` + aud + `,"exp":` +
					strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + tt.member + `}`
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(reply))
				}))
				defer server.Close()

				auth, err := NewAuthenticator(&Config{
					Provider:     Google(),
					ClientID:     "test-client",
					ClientSecret: sealedForTest(t, "test-secret"),
					Flow:         FlowTokenValidation,
					Validation: TokenValidationConfig{
						Method:           ValidationIntrospection,
						IntrospectionURL: server.URL,
						Audience:         "test-client",
						RequiredClaims:   []string{"email_verified"},
					},
					Cache: CacheConfig{Enabled: true, MaxSize: 10, TTL: time.Minute},
				})
				if err != nil {
					t.Fatalf("NewAuthenticator() failed: %v", err)
				}
				defer auth.Close()

				token := sealedForTest(t, "introspected-token")
				key, err := tokenFingerprint(token)
				if err != nil {
					t.Fatalf("tokenFingerprint() failed: %v", err)
				}

				claims, err := auth.ValidateToken(context.Background(), token)
				if tt.present {
					if err != nil {
						t.Fatalf("ValidateToken() error = %v, want none", err)
					}
					if want := tt.name == "true"; claims.EmailVerified != want {
						t.Errorf("EmailVerified = %v, want %v", claims.EmailVerified, want)
					}
					return
				}

				const want = "oauth: invalid claims: status 200: missing required claim email_verified"
				if !errors.Is(err, ErrInvalidClaims) || err.Error() != want {
					t.Fatalf("ValidateToken() error = %v, want %q", err, want)
				}
				if auth.cache.Get(key) != nil {
					t.Error("the refused token's claims are cached")
				}
				if _, err := auth.ValidateToken(context.Background(), token); !errors.Is(err, ErrInvalidClaims) {
					t.Errorf("second ValidateToken() error = %v, want ErrInvalidClaims", err)
				}
				if got := requests.Load(); got != 2 {
					t.Errorf("introspection requests = %d, want 2 (no cached claims)", got)
				}
			})
		}
	}
}

// TestJWT_RequiredEmailVerified checks that a required email_verified that a
// JWT leaves out, sets to null or gives as a non-bool is refused, while an
// explicit false passes.
func TestJWT_RequiredEmailVerified(t *testing.T) {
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
		Validation: TokenValidationConfig{
			Method:         ValidationJWT,
			JWKSURL:        jwksServer.URL,
			RequiredClaims: []string{"email_verified"},
		},
	}, newDefaultHTTPClient(30*time.Second, nil, false))
	if err != nil {
		t.Fatalf("newTokenValidator() failed: %v", err)
	}
	defer validator.Close()

	cases := []struct {
		name    string
		value   any // nil with set false leaves the claim out
		set     bool
		present bool
	}{
		{name: "absent", present: false},
		{name: "null", set: true, value: nil, present: false},
		{name: "string", set: true, value: "true", present: false},
		{name: "false", set: true, value: false, present: true},
		{name: "true", set: true, value: true, present: true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			mapClaims := jwt.MapClaims{
				"sub": "user123",
				"exp": time.Now().Add(time.Hour).Unix(),
				"iat": time.Now().Unix(),
			}
			if tt.set {
				mapClaims["email_verified"] = tt.value
			}
			token := createTestJWT(t, privateKey, mapClaims)

			claims, err := validator.validateJWT(context.Background(), sealedForTest(t, token))
			if tt.present {
				if err != nil {
					t.Fatalf("validateJWT() error = %v, want none", err)
				}
				if claims.EmailVerified != (tt.value == true) {
					t.Errorf("EmailVerified = %v, want %v", claims.EmailVerified, tt.value)
				}
				return
			}
			const want = "oauth: invalid claims: missing required claim email_verified"
			if !errors.Is(err, ErrInvalidClaims) || err.Error() != want {
				t.Errorf("validateJWT() error = %v, want %q", err, want)
			}
		})
	}
}
