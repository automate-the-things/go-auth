package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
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
