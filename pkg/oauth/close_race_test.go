package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

// closingKeySet is a key set that runs close once, from another goroutine and
// to its end, the first time a key is asked of it, and then answers as inner.
type closingKeySet struct {
	inner keyfunc.Keyfunc
	once  sync.Once
	close func()
}

func (k *closingKeySet) KeyfuncCtx(ctx context.Context) jwt.Keyfunc { return k.Keyfunc }

func (k *closingKeySet) Storage() jwkset.Storage { return k.inner.Storage() }

func (k *closingKeySet) VerificationKeySet(ctx context.Context) (jwt.VerificationKeySet, error) {
	return k.inner.VerificationKeySet(ctx)
}

func (k *closingKeySet) Keyfunc(token *jwt.Token) (any, error) {
	k.once.Do(func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			k.close()
		}()
		<-done
	})
	return k.inner.Keyfunc(token)
}

// TestValidateIDToken_CloseBetweenTheChecks closes the Authenticator while
// ValidateIDToken verifies the signature, that is after the first check of the
// ID token took the key set and before the second one: both use the key set
// that the call took, so the call neither panics nor races and succeeds.
func TestValidateIDToken_CloseBetweenTheChecks(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	jwksServer := createMockJWKSServer(t, &privateKey.PublicKey)
	defer jwksServer.Close()
	server := httptest.NewServer(discoveryOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(discoveryDocument(t, r))
	}))
	defer server.Close()

	provider, err := CustomProvider(ProviderConfig{ProviderName: "close", TokenEndpoint: server.URL + "/token", IssuerURL: server.URL})
	if err != nil {
		t.Fatalf("CustomProvider() failed: %v", err)
	}
	auth, err := NewAuthenticator(&Config{
		Provider:     provider,
		ClientID:     "test-client",
		ClientSecret: sealedForTest(t, "test-secret"),
		Flow:         FlowTokenValidation,
		Validation:   TokenValidationConfig{Method: ValidationJWT, JWKSURL: jwksServer.URL, Issuer: server.URL, Audience: "test-client"},
		OIDC:         &OIDCConfig{Enabled: true},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	defer auth.Close()

	keys := auth.oidcValidator.baseValidator
	keys.jwksMu.Lock()
	keys.jwks = &closingKeySet{inner: keys.jwks, close: func() { auth.Close() }}
	keys.jwksMu.Unlock()

	idToken := createTestJWT(t, privateKey, jwt.MapClaims{
		"sub": "user123",
		"iss": server.URL,
		"aud": "test-client",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})
	claims, err := auth.ValidateIDToken(context.Background(), sealedForTest(t, idToken), "", nil)
	if err != nil || claims.Subject != "user123" {
		t.Fatalf("ValidateIDToken() = %v, %v; want the claims of user123", claims, err)
	}
	keys.jwksMu.RLock()
	closed := keys.jwks == nil
	keys.jwksMu.RUnlock()
	if !closed {
		t.Error("the key function did not close the Authenticator")
	}
}
