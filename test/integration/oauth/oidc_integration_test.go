//go:build integration

package oauth_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/oauth"
)

// TestOIDC_Discovery tests the OIDC discovery endpoint functionality.
func TestOIDC_Discovery(t *testing.T) {
	clientID, clientSecret := getClientCredentials(t)

	// Configure OIDC-enabled provider
	provider, err := oauth.CustomProvider(oauth.ProviderConfig{
		ProviderName:  "hydra",
		TokenEndpoint: hydraPublicURL + "/oauth2/token",
		AuthEndpoint:  hydraPublicURL + "/oauth2/auth",
		IssuerURL:     hydraPublicURL + "/",
	})
	if err != nil {
		t.Fatalf("Failed to create provider: %v", err)
	}

	cfg := &oauth.Config{
		Provider:     provider,
		Flow:         oauth.FlowClientCredentials,
		ClientID:     clientID,
		ClientSecret: sealForTest(t, clientSecret),
		Scopes:       []string{"openid", "profile", "email"},
		Timeout:      10 * time.Second,
		OIDC: &oauth.OIDCConfig{
			Enabled: true,
		},
		Validation: oauth.TokenValidationConfig{
			Method:  oauth.ValidationJWT,
			JWKSURL: hydraPublicURL + "/.well-known/jwks.json",
			Issuer:  hydraPublicURL + "/",
		},
	}

	authenticator, err := oauth.NewAuthenticator(cfg)
	if err != nil {
		t.Fatalf("Failed to create authenticator: %v", err)
	}
	defer authenticator.Close()

	ctx := context.Background()
	discovery, err := authenticator.GetDiscovery(ctx)
	if err != nil {
		t.Fatalf("Failed to get discovery document: %v", err)
	}

	// Test 1: Verify required fields are present
	if discovery.Issuer == "" {
		t.Error("Discovery document missing issuer")
	}
	if discovery.Issuer != hydraPublicURL+"/" {
		t.Errorf("Expected issuer '%s', got '%s'", hydraPublicURL+"/", discovery.Issuer)
	}

	if discovery.AuthorizationEndpoint == "" {
		t.Error("Discovery document missing authorization_endpoint")
	}
	t.Logf("Authorization endpoint: %s", discovery.AuthorizationEndpoint)

	if discovery.TokenEndpoint == "" {
		t.Error("Discovery document missing token_endpoint")
	}
	t.Logf("Token endpoint: %s", discovery.TokenEndpoint)

	if discovery.JWKSUri == "" {
		t.Error("Discovery document missing jwks_uri")
	}
	t.Logf("JWKS URI: %s", discovery.JWKSUri)

	if discovery.UserInfoEndpoint == "" {
		t.Error("Discovery document missing userinfo_endpoint")
	}
	t.Logf("UserInfo endpoint: %s", discovery.UserInfoEndpoint)

	// Test 2: Verify supported response types
	if len(discovery.ResponseTypesSupported) == 0 {
		t.Error("Discovery document has no response_types_supported")
	} else {
		t.Logf("Supported response types: %v", discovery.ResponseTypesSupported)
	}

	// Test 3: Verify supported grant types
	if len(discovery.GrantTypesSupported) > 0 {
		t.Logf("Supported grant types: %v", discovery.GrantTypesSupported)
	}

	// Test 4: Verify supported scopes
	if len(discovery.ScopesSupported) > 0 {
		t.Logf("Supported scopes: %v", discovery.ScopesSupported)
		hasOpenID := false
		for _, scope := range discovery.ScopesSupported {
			if scope == "openid" {
				hasOpenID = true
				break
			}
		}
		if !hasOpenID {
			t.Error("Discovery document doesn't list 'openid' scope support")
		}
	}

	// Test 5: Verify signing algorithms
	if len(discovery.IDTokenSigningAlgValuesSupported) == 0 {
		t.Error("Discovery document has no id_token_signing_alg_values_supported")
	} else {
		t.Logf("Supported ID token signing algorithms: %v", discovery.IDTokenSigningAlgValuesSupported)
	}

	// Test 6: Verify subject types
	if len(discovery.SubjectTypesSupported) == 0 {
		t.Error("Discovery document has no subject_types_supported")
	} else {
		t.Logf("Supported subject types: %v", discovery.SubjectTypesSupported)
	}

	// Test 7: Verify PKCE support
	if len(discovery.CodeChallengeMethodsSupported) > 0 {
		t.Logf("Supported PKCE methods: %v", discovery.CodeChallengeMethodsSupported)
	}

	// Test 8: Verify discovery document validation
	if err := discovery.Validate(); err != nil {
		t.Errorf("Discovery document failed validation: %v", err)
	}

	// Test 9: Test discovery caching
	discovery2, err := authenticator.GetDiscovery(ctx)
	if err != nil {
		t.Fatalf("Failed to get cached discovery document: %v", err)
	}
	if discovery2.Issuer != discovery.Issuer {
		t.Error("Cached discovery document differs from original")
	}

	// Test 10: Test discovery refresh
	err = authenticator.RefreshDiscovery(ctx)
	if err != nil {
		t.Errorf("Failed to refresh discovery document: %v", err)
	}

	t.Log("OIDC discovery document validated successfully")
}

// TestOIDC_IDTokenValidation logs a user in with PKCE and validates the ID token
// Hydra issues. The refusals come first and each changes one thing; the last
// step accepts the same ID token unchanged, so that change is what was refused.
func TestOIDC_IDTokenValidation(t *testing.T) {
	const (
		subject = "id-token-user"
		// idTokenLifetime is Hydra's default for ttl.id_token.
		idTokenLifetime = time.Hour
	)
	clientID, _ := getAuthCodeClientCredentials(t)
	otherClientID, _ := getClientCredentials(t)
	authenticator := newAuthCodeAuthenticator(t, nil)

	// Hydra gives times in whole seconds.
	earliest := time.Now().Add(-time.Second)
	token, nonce := loginPKCE(t, authenticator, hydraUser{subject: subject})
	latest := time.Now().Add(time.Second)

	otherNonce, err := authenticator.GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}

	for _, tc := range []struct {
		name        string
		validator   *oauth.Authenticator
		idToken     enclave.ByteAccess
		nonce       string
		accessToken enclave.ByteAccess
		want        error
	}{
		{"wrong nonce", authenticator, token.IDToken(), otherNonce, token.AccessToken(), oauth.ErrOIDCInvalidNonce},
		{
			"another client's ID as the audience",
			newAuthCodeAuthenticator(t, func(cfg *oauth.Config) { cfg.ClientID = otherClientID }),
			token.IDToken(), nonce, token.AccessToken(), oauth.ErrOIDCInvalidIDToken,
		},
		{
			"changed signature", authenticator, sealForTest(t, changeSignature(t, openForTest(t, token.IDToken()))),
			nonce, token.AccessToken(), oauth.ErrOIDCInvalidIDToken,
		},
		{
			// The nonce check is off: it would use up the nonce before at_hash
			// is looked at.
			"another access token",
			newAuthCodeAuthenticator(t, func(cfg *oauth.Config) { cfg.OIDC.ValidateNonce = false }),
			token.IDToken(), nonce, sealForTest(t, "another-access-token"), oauth.ErrOIDCInvalidAtHash,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.validator.ValidateIDToken(t.Context(), tc.idToken, tc.nonce, tc.accessToken)
			if !errors.Is(err, tc.want) {
				t.Errorf("ValidateIDToken error = %v, want %v", err, tc.want)
			}
		})
	}

	claims, err := authenticator.ValidateIDToken(t.Context(), token.IDToken(), nonce, token.AccessToken())
	if err != nil {
		t.Fatalf("ValidateIDToken: %v", err)
	}
	if want := hydraPublicURL + "/"; claims.Issuer != want {
		t.Errorf("issuer = %q, want %q", claims.Issuer, want)
	}
	if claims.Subject != subject {
		t.Errorf("subject = %q, want %q", claims.Subject, subject)
	}
	if !slices.Equal(claims.Audience, []string{clientID}) {
		t.Errorf("audience = %q, want only %q", claims.Audience, clientID)
	}
	if claims.Nonce != nonce {
		t.Error("the nonce claim is not the nonce that was sent")
	}
	// ValidateIDToken accepts an ID token without at_hash.
	if claims.AtHash == "" {
		t.Error("the ID token has no at_hash, so the access token was not checked")
	}
	if iat := time.Unix(claims.IssuedAt, 0); iat.Before(earliest) || iat.After(latest) {
		t.Errorf("iat = %v, want a time from %v to %v", iat, earliest, latest)
	}
	if exp := time.Unix(claims.ExpiresAt, 0); exp.Before(earliest.Add(idTokenLifetime)) || exp.After(latest.Add(idTokenLifetime)) {
		t.Errorf("exp = %v, want %v after a time from %v to %v", exp, idTokenLifetime, earliest, latest)
	}

	if _, err := authenticator.ValidateIDToken(t.Context(), token.IDToken(), nonce, token.AccessToken()); !errors.Is(err, oauth.ErrOIDCNonceNotFound) {
		t.Errorf("ValidateIDToken with a used nonce: error = %v, want %v", err, oauth.ErrOIDCNonceNotFound)
	}
}

// TestOIDC_AuthorizationCodeReuse tests that Hydra refuses a code that was
// already exchanged. The flow has no PKCE, because a verifier works only once
// and would be refused before the code is.
func TestOIDC_AuthorizationCodeReuse(t *testing.T) {
	authenticator := newAuthCodeAuthenticator(t, nil)
	state := rand.Text()
	authURL, err := authenticator.BuildAuthURL(state, nil)
	if err != nil {
		t.Fatalf("BuildAuthURL: %v", err)
	}
	code := authorizeAtHydra(t, authURL, state, hydraUser{subject: "code-reuse-user"})

	token, err := authenticator.ExchangeAuthorizationCode(t.Context(), code)
	if err != nil {
		t.Fatalf("first ExchangeAuthorizationCode: %v", err)
	}
	defer token.Destroy()

	again, err := authenticator.ExchangeAuthorizationCode(t.Context(), code)
	defer again.Destroy()
	requireInvalidGrant(t, err)
}

// TestOIDC_WrongCodeVerifier tests that Hydra refuses a code with a PKCE
// verifier other than the one its authorization URL was built for.
func TestOIDC_WrongCodeVerifier(t *testing.T) {
	authenticator := newAuthCodeAuthenticator(t, nil)
	state := rand.Text()
	authURL, verifier, err := authenticator.BuildAuthURLPKCE(state, nil)
	if err != nil {
		t.Fatalf("BuildAuthURLPKCE: %v", err)
	}
	defer verifier.Destroy()
	code := authorizeAtHydra(t, authURL, state, hydraUser{subject: "wrong-verifier-user"})

	wrong, err := oauth.NewVerifier(sealForTest(t, strings.Repeat("a", 43)))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	token, err := authenticator.ExchangeAuthorizationCodePKCE(t.Context(), code, wrong)
	defer token.Destroy()
	requireInvalidGrant(t, err)
}

// TestOIDC_UserInfo tests that UserInfo returns the user who logged in and the
// claims given at consent.
func TestOIDC_UserInfo(t *testing.T) {
	const (
		subject  = "userinfo-user"
		name     = "Test User"
		email    = "test.user@example.com"
		username = "testuser"
	)
	authenticator := newAuthCodeAuthenticator(t, nil)
	token, _ := loginPKCE(t, authenticator, hydraUser{
		subject: subject,
		claims: map[string]any{
			"name":               name,
			"email":              email,
			"email_verified":     true,
			"preferred_username": username,
		},
	})

	info, err := authenticator.GetUserInfo(t.Context(), token.AccessToken())
	if err != nil {
		t.Fatalf("GetUserInfo: %v", err)
	}
	for _, claim := range []struct{ name, got, want string }{
		{"sub", info.Subject, subject},
		{"name", info.Name, name},
		{"email", info.Email, email},
		{"preferred_username", info.PreferredUsername, username},
	} {
		if claim.got != claim.want {
			t.Errorf("%s = %q, want %q", claim.name, claim.got, claim.want)
		}
	}
	if !info.EmailVerified {
		t.Error("email_verified = false, want true")
	}
}

// TestOIDC_UserInfoWithInvalidToken tests error handling for invalid tokens.
func TestOIDC_UserInfoWithInvalidToken(t *testing.T) {
	clientID, clientSecret := getPasswordClientCredentials(t)

	provider, err := oauth.CustomProvider(oauth.ProviderConfig{
		ProviderName:     "hydra",
		TokenEndpoint:    hydraPublicURL + "/oauth2/token",
		IssuerURL:        hydraPublicURL + "/",
		UserInfoEndpoint: hydraPublicURL + "/userinfo",
	})
	if err != nil {
		t.Fatalf("Failed to create provider: %v", err)
	}

	cfg := &oauth.Config{
		Provider:     provider,
		Flow:         oauth.FlowClientCredentials,
		ClientID:     clientID,
		ClientSecret: sealForTest(t, clientSecret),
		Scopes:       []string{"openid"},
		Timeout:      10 * time.Second,
		OIDC: &oauth.OIDCConfig{
			Enabled: true,
			UserInfo: oauth.UserInfoConfig{
				Enabled: true,
				Timeout: 10 * time.Second,
			},
		},
		Validation: oauth.TokenValidationConfig{
			Method:  oauth.ValidationJWT,
			JWKSURL: hydraPublicURL + "/.well-known/jwks.json",
			Issuer:  hydraPublicURL + "/",
		},
	}

	authenticator, err := oauth.NewAuthenticator(cfg)
	if err != nil {
		t.Fatalf("Failed to create authenticator: %v", err)
	}
	defer authenticator.Close()

	ctx := context.Background()

	// Test 1: Invalid token should fail
	_, err = authenticator.GetUserInfo(ctx, sealForTest(t, "invalid-token-12345"))
	if err == nil {
		t.Error("Expected UserInfo to fail with invalid token")
	} else {
		t.Logf("Invalid token properly rejected: %v", err)
	}

	// Test 2: Empty token should fail
	_, err = authenticator.GetUserInfo(ctx, nil)
	if err == nil {
		t.Error("Expected UserInfo to fail with empty token")
	} else {
		t.Logf("Empty token properly rejected: %v", err)
	}
}

// TestOIDC_MultipleScopes tests requesting and validating tokens with multiple OIDC scopes.
func TestOIDC_MultipleScopes(t *testing.T) {
	clientID, clientSecret := getPasswordClientCredentials(t)

	provider, err := oauth.CustomProvider(oauth.ProviderConfig{
		ProviderName:  "hydra",
		TokenEndpoint: hydraPublicURL + "/oauth2/token",
		IssuerURL:     hydraPublicURL + "/",
	})
	if err != nil {
		t.Fatalf("Failed to create provider: %v", err)
	}

	testCases := []struct {
		name   string
		scopes []string
	}{
		{
			name:   "OpenIDOnly",
			scopes: []string{"openid"},
		},
		{
			name:   "OpenIDProfile",
			scopes: []string{"openid", "profile"},
		},
		{
			name:   "OpenIDEmail",
			scopes: []string{"openid", "email"},
		},
		{
			name:   "AllStandardScopes",
			scopes: []string{"openid", "profile", "email"},
		},
		{
			name:   "WithOfflineAccess",
			scopes: []string{"openid", "profile", "offline"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &oauth.Config{
				Provider:     provider,
				Flow:         oauth.FlowClientCredentials,
				ClientID:     clientID,
				ClientSecret: sealForTest(t, clientSecret),
				Scopes:       tc.scopes,
				Timeout:      10 * time.Second,
				OIDC: &oauth.OIDCConfig{
					Enabled: true,
				},
				Validation: oauth.TokenValidationConfig{
					Method:  oauth.ValidationJWT,
					JWKSURL: hydraPublicURL + "/.well-known/jwks.json",
					Issuer:  hydraPublicURL + "/",
				},
			}

			authenticator, err := oauth.NewAuthenticator(cfg)
			if err != nil {
				t.Fatalf("Failed to create authenticator: %v", err)
			}
			defer authenticator.Close()

			ctx := context.Background()
			token, err := authenticator.AuthenticateClientCredentials(ctx)
			if err != nil {
				t.Fatalf("Failed to get token with scopes %v: %v", tc.scopes, err)
			}
			defer token.Destroy()

			if !token.AccessToken().IsAlive() {
				t.Error("Access token is empty")
			}

			t.Logf("Successfully obtained token with scopes: %v", tc.scopes)
			t.Logf("Token type: %s, expires in: %d seconds", token.TokenType, int64(time.Until(token.Expiry).Seconds()))
		})
	}
}

// TestOIDC_IntegrationWithExistingFlow tests OIDC with the existing token validation flow.
func TestOIDC_IntegrationWithExistingFlow(t *testing.T) {
	// Use password client which has openid scope
	clientID, clientSecret := getPasswordClientCredentials(t)

	// Step 1: Get a token with OIDC scopes
	tokenProvider, err := oauth.CustomProvider(oauth.ProviderConfig{
		ProviderName:  "hydra",
		TokenEndpoint: hydraPublicURL + "/oauth2/token",
		IssuerURL:     hydraPublicURL + "/",
	})
	if err != nil {
		t.Fatalf("Failed to create token provider: %v", err)
	}

	tokenCfg := &oauth.Config{
		Provider:     tokenProvider,
		Flow:         oauth.FlowClientCredentials,
		ClientID:     clientID,
		ClientSecret: sealForTest(t, clientSecret),
		Scopes:       []string{"openid", "profile"},
		Timeout:      10 * time.Second,
		OIDC: &oauth.OIDCConfig{
			Enabled: true,
		},
		Validation: oauth.TokenValidationConfig{
			Method:  oauth.ValidationJWT,
			JWKSURL: hydraPublicURL + "/.well-known/jwks.json",
		},
	}

	tokenAuth, err := oauth.NewAuthenticator(tokenCfg)
	if err != nil {
		t.Fatalf("Failed to create token authenticator: %v", err)
	}
	defer tokenAuth.Close()

	ctx := context.Background()
	token, err := tokenAuth.AuthenticateClientCredentials(ctx)
	if err != nil {
		t.Fatalf("Failed to get token: %v", err)
	}
	defer token.Destroy()

	// Step 2: Validate the token with OIDC-aware validator
	validationProvider, err := oauth.CustomProvider(oauth.ProviderConfig{
		ProviderName:          "hydra",
		TokenEndpoint:         hydraPublicURL + "/oauth2/token",
		IntrospectionEndpoint: hydraAdminURL + "/admin/oauth2/introspect",
		IssuerURL:             hydraPublicURL + "/",
		JWKSEndpoint:          hydraPublicURL + "/.well-known/jwks.json",
	})
	if err != nil {
		t.Fatalf("Failed to create validation provider: %v", err)
	}

	validationCfg := &oauth.Config{
		Provider:     validationProvider,
		Flow:         oauth.FlowTokenValidation,
		ClientID:     clientID,
		ClientSecret: sealForTest(t, clientSecret),
		Timeout:      10 * time.Second,
		OIDC: &oauth.OIDCConfig{
			Enabled: true,
		},
		Validation: oauth.TokenValidationConfig{
			Method:           oauth.ValidationHybrid,
			JWKSURL:          hydraPublicURL + "/.well-known/jwks.json",
			IntrospectionURL: hydraAdminURL + "/admin/oauth2/introspect",
			Issuer:           hydraPublicURL + "/",
			ClockSkew:        60 * time.Second,
		},
	}

	validator, err := oauth.NewAuthenticator(validationCfg)
	if err != nil {
		t.Fatalf("Failed to create validator: %v", err)
	}
	defer validator.Close()

	// Validate access token
	claims, err := validator.ValidateToken(ctx, token.AccessToken())
	if err != nil {
		t.Errorf("Failed to validate access token: %v", err)
	} else {
		t.Logf("Access token validated successfully")
		t.Logf("Subject: %s", claims.Subject)
		t.Logf("Expires: %s", claims.ExpiresAt)
	}

	t.Log("OIDC integration with existing flows validated successfully")
}

// changeSignature returns the JWT with one byte of its signature changed.
func changeSignature(t *testing.T, token string) string {
	t.Helper()
	dot := strings.LastIndex(token, ".")
	signature, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	if err != nil || len(signature) == 0 {
		t.Fatal("the ID token has no base64url signature")
	}
	signature[len(signature)/2] ^= 1
	return token[:dot+1] + base64.RawURLEncoding.EncodeToString(signature)
}

// requireInvalidGrant checks that a code exchange failed because the provider
// answered invalid_grant, and not for a cause such as a lost connection.
func requireInvalidGrant(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, oauth.ErrTokenExchangeFailed) {
		t.Fatalf("exchange error = %v, want %v", err, oauth.ErrTokenExchangeFailed)
	}
	if !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("exchange error = %v, want the provider's invalid_grant", err)
	}
}
