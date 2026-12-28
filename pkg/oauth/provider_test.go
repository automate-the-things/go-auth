package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// providerURLs are the values of a Provider that its discovery document gives.
type providerURLs struct {
	Issuer           string `json:"issuer"`
	AuthURL          string `json:"authorization_endpoint"`
	TokenURL         string `json:"token_endpoint"`
	UserInfoURL      string `json:"userinfo_endpoint"`
	JWKSURL          string `json:"jwks_uri"`
	IntrospectionURL string `json:"introspection_endpoint"`
}

func urlsOf(p Provider) providerURLs {
	return providerURLs{
		Issuer:           p.Issuer(),
		AuthURL:          p.AuthURL(),
		TokenURL:         p.TokenURL(),
		UserInfoURL:      p.UserInfoURL(),
		JWKSURL:          p.JWKSURL(),
		IntrospectionURL: p.IntrospectionURL(),
	}
}

// TestProviderPresets_MatchDiscoveryDocuments compares each preset with the
// discovery document its provider publishes. The documents in
// testdata/discovery were read from the providers on 2026-12-28 and cut to the
// members the presets use. A member that a document lacks is "" in the preset.
func TestProviderPresets_MatchDiscoveryDocuments(t *testing.T) {
	tests := []struct {
		document string
		provider Provider
		name     string
		// templateIssuer is the issuer of a document that gives a template
		// instead of a value. No token carries it, so the preset's is "".
		templateIssuer string
	}{
		{document: "google.json", provider: Google(), name: "google"},
		{document: "microsoft-common.json", provider: Microsoft(), name: "microsoft",
			templateIssuer: "https://login.microsoftonline.com/{tenantid}/v2.0"},
		{document: "microsoft-tenant.json", provider: MicrosoftTenant("9188040d-6c67-4c5b-b112-36a304b66dad"), name: "microsoft"},
		{document: "okta.json", provider: Okta("okta.okta.com"), name: "okta"},
		{document: "auth0.json", provider: Auth0("samples.auth0.com"), name: "auth0"},
		{document: "keycloak.json", provider: Keycloak("https://sso.redhat.com/auth", "redhat-external"), name: "keycloak"},
	}

	for _, tt := range tests {
		t.Run(tt.document, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "discovery", tt.document))
			if err != nil {
				t.Fatalf("Failed to read the document: %v", err)
			}
			var want providerURLs
			if err := json.Unmarshal(data, &want); err != nil {
				t.Fatalf("Failed to decode the document: %v", err)
			}
			if tt.templateIssuer != "" {
				if want.Issuer != tt.templateIssuer {
					t.Fatalf("document issuer = %q, want the template %q", want.Issuer, tt.templateIssuer)
				}
				want.Issuer = ""
			}

			if got := urlsOf(tt.provider); got != want {
				t.Errorf("preset = %+v\nwant the document's %+v", got, want)
			}
			if got := tt.provider.Name(); got != tt.name {
				t.Errorf("Name() = %q, want %q", got, tt.name)
			}
		})
	}
}

// TestMicrosoftPresets_OIDCDiscoveryIssuer checks that OIDC discovery without
// an issuer is refused when the authenticator is created.
func TestMicrosoftPresets_OIDCDiscoveryIssuer(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	tenant := MicrosoftTenant("9188040d-6c67-4c5b-b112-36a304b66dad")
	tests := []struct {
		name     string
		provider Provider
		issuer   string
		wantErr  error
	}{
		{name: "shared without issuer", provider: Microsoft(), wantErr: ErrInvalidConfiguration},
		{name: "shared with issuer", provider: Microsoft(), issuer: tenant.Issuer()},
		{name: "tenant without issuer", provider: tenant},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := NewAuthenticator(&Config{
				Provider:    tt.provider,
				Flow:        FlowAuthorizationCode,
				ClientID:    "client-id",
				RedirectURL: "http://localhost:8080/callback",
				Validation:  TokenValidationConfig{Method: ValidationJWT, JWKSURL: jwksServer.URL, Issuer: tt.issuer},
				OIDC:        &OIDCConfig{Enabled: true},
			})
			if auth != nil {
				defer auth.Close()
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("NewAuthenticator() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// TestIssuerDefault_MicrosoftTenant checks that the tenant's issuer is the
// default of Validation.Issuer on both validation paths: a token of another
// tenant, signed with the same key, is refused, and the same token with the
// selected tenant's issuer is accepted. An explicit Validation.Issuer wins.
func TestIssuerDefault_MicrosoftTenant(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	selected := MicrosoftTenant("9188040d-6c67-4c5b-b112-36a304b66dad")
	other := MicrosoftTenant("72f988bf-86f1-41af-91ab-2d7cd011db47")
	tests := []struct {
		name       string
		issuer     string // Validation.Issuer as configured
		wantIssuer string // Validation.Issuer after NewAuthenticator
		tokenIss   string
		wantErr    bool
	}{
		{name: "default, other tenant", wantIssuer: selected.Issuer(), tokenIss: other.Issuer(), wantErr: true},
		{name: "default, selected tenant", wantIssuer: selected.Issuer(), tokenIss: selected.Issuer()},
		{name: "explicit, other tenant", issuer: other.Issuer(), wantIssuer: other.Issuer(), tokenIss: other.Issuer()},
		{name: "explicit, selected tenant", issuer: other.Issuer(), wantIssuer: other.Issuer(), tokenIss: selected.Issuer(), wantErr: true},
	}

	for _, tt := range tests {
		token := createTestJWT(t, privateKey, jwt.MapClaims{
			"sub": "user",
			"iss": tt.tokenIss,
			"aud": "client-id",
			"exp": time.Now().Add(time.Hour).Unix(),
			"iat": time.Now().Unix(),
		})

		t.Run("access token/"+tt.name, func(t *testing.T) {
			cfg := &Config{
				Provider:   selected,
				Flow:       FlowTokenValidation,
				ClientID:   "client-id",
				Validation: TokenValidationConfig{Method: ValidationJWT, JWKSURL: jwksServer.URL, Issuer: tt.issuer},
			}
			auth, err := NewAuthenticator(cfg)
			if err != nil {
				t.Fatalf("NewAuthenticator() failed: %v", err)
			}
			defer auth.Close()
			if cfg.Validation.Issuer != tt.wantIssuer {
				t.Errorf("Validation.Issuer = %q, want %q", cfg.Validation.Issuer, tt.wantIssuer)
			}

			_, err = auth.ValidateToken(context.Background(), sealedForTest(t, token))
			if tt.wantErr && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("ValidateToken() error = %v, want ErrInvalidToken", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("ValidateToken() failed: %v", err)
			}
		})

		t.Run("ID token/"+tt.name, func(t *testing.T) {
			// The discovery document is given, and names the token's
			// issuer, so that only Validation.Issuer decides.
			cfg := &Config{
				Provider:    selected,
				Flow:        FlowAuthorizationCode,
				ClientID:    "client-id",
				RedirectURL: "http://localhost:8080/callback",
				Validation:  TokenValidationConfig{Method: ValidationJWT, JWKSURL: jwksServer.URL, Issuer: tt.issuer},
				OIDC: &OIDCConfig{
					Enabled:       true,
					SkipDiscovery: true,
					Discovery:     &OIDCDiscoveryConfig{Issuer: tt.tokenIss, JWKSUri: jwksServer.URL},
				},
			}
			auth, err := NewAuthenticator(cfg)
			if err != nil {
				t.Fatalf("NewAuthenticator() failed: %v", err)
			}
			defer auth.Close()
			if cfg.Validation.Issuer != tt.wantIssuer {
				t.Errorf("Validation.Issuer = %q, want %q", cfg.Validation.Issuer, tt.wantIssuer)
			}

			_, err = auth.ValidateIDToken(context.Background(), sealedForTest(t, token), "", nil)
			if tt.wantErr && !errors.Is(err, ErrOIDCInvalidIDToken) {
				t.Fatalf("ValidateIDToken() error = %v, want ErrOIDCInvalidIDToken", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("ValidateIDToken() failed: %v", err)
			}
		})
	}
}

// TestIssuerDefault_Introspection checks that an introspection reply with
// another iss is refused when the provider names an issuer, and accepted as
// before when the provider has none.
func TestIssuerDefault_Introspection(t *testing.T) {
	const issuer, otherIssuer = "https://issuer.example.com", "https://other-issuer.example.com"
	tests := []struct {
		name       string
		issuerURL  string // the provider's Issuer()
		replyIss   string
		wantIssuer string
		wantErr    bool
	}{
		{name: "provider issuer, other iss", issuerURL: issuer, replyIss: otherIssuer, wantIssuer: issuer, wantErr: true},
		{name: "provider issuer, same iss", issuerURL: issuer, replyIss: issuer, wantIssuer: issuer},
		{name: "no provider issuer, any iss", replyIss: otherIssuer},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"active":true,"sub":"user","iss":"` + tt.replyIss + `"}`))
			}))
			defer server.Close()

			provider, err := CustomProvider(ProviderConfig{
				ProviderName:          "custom",
				TokenEndpoint:         server.URL + "/token",
				IntrospectionEndpoint: server.URL,
				IssuerURL:             tt.issuerURL,
			})
			if err != nil {
				t.Fatalf("CustomProvider() failed: %v", err)
			}
			cfg := &Config{
				Provider:     provider,
				Flow:         FlowTokenValidation,
				ClientID:     "client-id",
				ClientSecret: sealedForTest(t, "client-secret"),
				Validation:   TokenValidationConfig{Method: ValidationIntrospection, IntrospectionURL: server.URL},
			}
			auth, err := NewAuthenticator(cfg)
			if err != nil {
				t.Fatalf("NewAuthenticator() failed: %v", err)
			}
			defer auth.Close()
			if cfg.Validation.Issuer != tt.wantIssuer {
				t.Errorf("Validation.Issuer = %q, want %q", cfg.Validation.Issuer, tt.wantIssuer)
			}

			_, err = auth.ValidateToken(context.Background(), sealedForTest(t, "opaque-token"))
			if tt.wantErr && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("ValidateToken() error = %v, want ErrInvalidToken", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("ValidateToken() failed: %v", err)
			}
		})
	}
}

// TestIssuerDefault_EmptyProviderIssuer checks that Microsoft(), which has no
// issuer, leaves Validation.Issuer empty, so a JWT of any tenant is accepted
// as before.
func TestIssuerDefault_EmptyProviderIssuer(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()

	cfg := &Config{
		Provider:   Microsoft(),
		Flow:       FlowTokenValidation,
		ClientID:   "client-id",
		Validation: TokenValidationConfig{Method: ValidationJWT, JWKSURL: jwksServer.URL},
	}
	auth, err := NewAuthenticator(cfg)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	defer auth.Close()
	if cfg.Validation.Issuer != "" {
		t.Errorf("Validation.Issuer = %q, want empty", cfg.Validation.Issuer)
	}

	for _, tenantID := range []string{"9188040d-6c67-4c5b-b112-36a304b66dad", "72f988bf-86f1-41af-91ab-2d7cd011db47"} {
		token := createTestJWT(t, privateKey, jwt.MapClaims{
			"sub": "user",
			"iss": MicrosoftTenant(tenantID).Issuer(),
			"exp": time.Now().Add(time.Hour).Unix(),
			"iat": time.Now().Unix(),
		})
		if _, err := auth.ValidateToken(context.Background(), sealedForTest(t, token)); err != nil {
			t.Errorf("ValidateToken() for tenant %s failed: %v", tenantID, err)
		}
	}
}

func TestGoogleProvider(t *testing.T) {
	provider := Google()

	if provider.Name() != "google" {
		t.Errorf("Expected name 'google', got %s", provider.Name())
	}

	if provider.AuthURL() == "" {
		t.Error("Expected non-empty auth URL")
	}

	if provider.TokenURL() == "" {
		t.Error("Expected non-empty token URL")
	}

	if provider.JWKSURL() == "" {
		t.Error("Expected non-empty JWKS URL")
	}

	if provider.Issuer() == "" {
		t.Error("Expected non-empty issuer")
	}
}

func TestMicrosoftProvider(t *testing.T) {
	provider := Microsoft()

	if provider.Name() != "microsoft" {
		t.Errorf("Expected name 'microsoft', got %s", provider.Name())
	}

	if provider.AuthURL() == "" {
		t.Error("Expected non-empty auth URL")
	}

	if provider.TokenURL() == "" {
		t.Error("Expected non-empty token URL")
	}

	if provider.JWKSURL() == "" {
		t.Error("Expected non-empty JWKS URL")
	}
}

func TestGitHubProvider(t *testing.T) {
	provider := GitHub()

	if provider.Name() != "github" {
		t.Errorf("Expected name 'github', got %s", provider.Name())
	}

	// GitHub publishes no discovery document for its OAuth apps, so the
	// values are literal.
	want := providerURLs{
		Issuer:   "https://github.com",
		AuthURL:  "https://github.com/login/oauth/authorize",
		TokenURL: "https://github.com/login/oauth/access_token",
	}
	if got := urlsOf(provider); got != want {
		t.Errorf("preset = %+v, want %+v", got, want)
	}
}

func TestOktaProvider(t *testing.T) {
	domain := "dev-12345.okta.com"
	provider := Okta(domain)

	if provider.Name() != "okta" {
		t.Errorf("Expected name 'okta', got %s", provider.Name())
	}

	if provider.AuthURL() == "" {
		t.Error("Expected non-empty auth URL")
	}

	if provider.TokenURL() == "" {
		t.Error("Expected non-empty token URL")
	}

	if provider.JWKSURL() == "" {
		t.Error("Expected non-empty JWKS URL")
	}

	if provider.IntrospectionURL() == "" {
		t.Error("Expected non-empty introspection URL")
	}
}

func TestAuth0Provider(t *testing.T) {
	domain := "myapp.us.auth0.com"
	provider := Auth0(domain)

	if provider.Name() != "auth0" {
		t.Errorf("Expected name 'auth0', got %s", provider.Name())
	}

	if provider.AuthURL() == "" {
		t.Error("Expected non-empty auth URL")
	}

	if provider.TokenURL() == "" {
		t.Error("Expected non-empty token URL")
	}

	if provider.JWKSURL() == "" {
		t.Error("Expected non-empty JWKS URL")
	}
}

func TestKeycloakProvider(t *testing.T) {
	baseURL := "https://keycloak.example.com"
	realm := "master"
	provider := Keycloak(baseURL, realm)

	if provider.Name() != "keycloak" {
		t.Errorf("Expected name 'keycloak', got %s", provider.Name())
	}

	if provider.AuthURL() == "" {
		t.Error("Expected non-empty auth URL")
	}

	if provider.TokenURL() == "" {
		t.Error("Expected non-empty token URL")
	}

	if provider.JWKSURL() == "" {
		t.Error("Expected non-empty JWKS URL")
	}

	if provider.IntrospectionURL() == "" {
		t.Error("Expected non-empty introspection URL")
	}
}

func TestCustomProvider(t *testing.T) {
	tests := []struct {
		name    string
		config  ProviderConfig
		wantErr bool
	}{
		{
			name: "valid custom provider",
			config: ProviderConfig{
				ProviderName:  "custom",
				TokenEndpoint: "https://provider.com/token",
			},
			wantErr: false,
		},
		{
			name: "missing provider name",
			config: ProviderConfig{
				TokenEndpoint: "https://provider.com/token",
			},
			wantErr: true,
		},
		{
			name: "missing token endpoint",
			config: ProviderConfig{
				ProviderName: "custom",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, err := CustomProvider(tt.config)
			if (err != nil) != tt.wantErr {
				t.Errorf("CustomProvider() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if !tt.wantErr && provider == nil {
				t.Error("Expected non-nil provider")
			}

			if !tt.wantErr {
				if provider.Name() != tt.config.ProviderName {
					t.Errorf("Expected name %s, got %s", tt.config.ProviderName, provider.Name())
				}
			}
		})
	}
}
