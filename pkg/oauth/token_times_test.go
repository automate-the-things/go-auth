package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

// testClockSkew is the tolerance of the tests in this file. A time 30 s off is
// within it and one 90 s off is not, with 30 s to spare for a slow test run.
const testClockSkew = 60 * time.Second

// signingKey is a private key and the key id its JWK is served under.
type signingKey struct {
	id  string
	key *rsa.PrivateKey
}

func newSigningKey(t *testing.T, id string) *signingKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() failed: %v", err)
	}
	return &signingKey{id: id, key: key}
}

// sign returns a JWT with claims, signed by the key under its id.
func (k *signingKey) sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = k.id
	signed, err := token.SignedString(k.key)
	if err != nil {
		t.Fatalf("SignedString() failed: %v", err)
	}
	return signed
}

// testIssuer serves a discovery document, the key set of the current signing
// key and a fixed introspection reply.
type testIssuer struct {
	*httptest.Server
	current        atomic.Pointer[signingKey]
	introspections atomic.Int32
}

func newTestIssuer(t *testing.T, introspection string) *testIssuer {
	t.Helper()
	issuer := &testIssuer{}
	issuer.current.Store(newSigningKey(t, "first"))

	reply := func(w http.ResponseWriter, body any) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Error(err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{
			"issuer":                                issuer.URL,
			"authorization_endpoint":                issuer.URL + "/auth",
			"token_endpoint":                        issuer.URL + "/token",
			"jwks_uri":                              issuer.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		current := issuer.current.Load()
		reply(w, map[string]any{"keys": []map[string]any{{
			"kty": "RSA",
			"kid": current.id,
			"use": "sig",
			"alg": "RS256",
			"n":   base64EncodeUint(current.key.N.Bytes()),
			"e":   base64EncodeUint(bigIntToBytes(int64(current.key.E))),
		}}})
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, _ *http.Request) {
		issuer.introspections.Add(1)
		reply(w, json.RawMessage(introspection))
	})
	issuer.Server = httptest.NewServer(mux)
	t.Cleanup(issuer.Close)
	return issuer
}

// authenticator returns an Authenticator for the issuer, with the client id
// "client" and testClockSkew. oidc is nil for a test without ID tokens.
func (i *testIssuer) authenticator(t *testing.T, method ValidationMethod, oidc *OIDCConfig) *Authenticator {
	t.Helper()
	config := &Config{
		Provider:     newTestProvider(i.URL+"/auth", i.URL+"/token"),
		ClientID:     "client",
		ClientSecret: sealedForTest(t, "client-secret"),
		Flow:         FlowTokenValidation,
		Validation: TokenValidationConfig{
			Method:    method,
			JWKSURL:   i.URL + "/jwks",
			ClockSkew: testClockSkew,
		},
		OIDC:  oidc,
		Cache: CacheConfig{Enabled: true, MaxSize: 10, TTL: time.Minute},
	}
	if oidc != nil {
		config.Validation.Issuer = i.URL
	}
	if method != ValidationJWT {
		config.Validation.IntrospectionURL = i.URL + "/introspect"
	}
	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	t.Cleanup(func() {
		if err := auth.Close(); err != nil {
			t.Errorf("Close() failed: %v", err)
		}
	})
	return auth
}

// fromNow returns the NumericDate d away from now.
func fromNow(d time.Duration) int64 { return time.Now().Add(d).Unix() }

// jwtTimes are the times of a signed token around the tolerance.
var jwtTimes = map[string]struct {
	exp, nbf        time.Duration
	expired, notYet bool
}{
	"valid":                      {exp: time.Hour, nbf: -time.Hour},
	"expired within the skew":    {exp: -30 * time.Second, nbf: -time.Hour},
	"expired beyond the skew":    {exp: -90 * time.Second, nbf: -time.Hour, expired: true},
	"not yet valid, within skew": {exp: time.Hour, nbf: 30 * time.Second},
	"not yet valid, beyond skew": {exp: time.Hour, nbf: 90 * time.Second, notYet: true},
}

// TestTokenTimes_AccessToken checks that ClockSkew is the tolerance for exp
// and nbf of a JWT access token, and which error a refused one gives.
func TestTokenTimes_AccessToken(t *testing.T) {
	issuer := newTestIssuer(t, `{}`)
	auth := issuer.authenticator(t, ValidationJWT, nil)

	for name, tt := range jwtTimes {
		t.Run(name, func(t *testing.T) {
			token := issuer.current.Load().sign(t, jwt.MapClaims{
				"sub": "user", "exp": fromNow(tt.exp), "nbf": fromNow(tt.nbf),
			})
			claims, err := auth.ValidateToken(context.Background(), sealedForTest(t, token))
			if refused := tt.expired || tt.notYet; refused != (err != nil) {
				t.Fatalf("ValidateToken() = %v, %v; want refused = %v", claims, err, refused)
			}
			if errors.Is(err, ErrExpiredToken) != tt.expired || errors.Is(err, ErrInvalidToken) != tt.notYet {
				t.Errorf("ValidateToken() = %v; want expired = %v, not yet valid = %v", err, tt.expired, tt.notYet)
			}
		})
	}
}

// TestTokenTimes_AccessTokenExpOfZero checks that an exp of 0, which
// golang-jwt takes for an absent claim, is an expired one.
func TestTokenTimes_AccessTokenExpOfZero(t *testing.T) {
	issuer := newTestIssuer(t, `{}`)
	auth := issuer.authenticator(t, ValidationJWT, nil)

	token := issuer.current.Load().sign(t, jwt.MapClaims{"sub": "user", "exp": 0})
	if claims, err := auth.ValidateToken(context.Background(), sealedForTest(t, token)); !errors.Is(err, ErrExpiredToken) {
		t.Errorf("ValidateToken() = %v, %v; want ErrExpiredToken", claims, err)
	}
}

// TestTokenTimes_IDToken checks the same of a signed ID token, which
// ValidateIDToken accepts when its times allow it.
func TestTokenTimes_IDToken(t *testing.T) {
	issuer := newTestIssuer(t, `{}`)
	auth := issuer.authenticator(t, ValidationJWT, &OIDCConfig{Enabled: true})

	for name, tt := range jwtTimes {
		t.Run(name, func(t *testing.T) {
			token := issuer.current.Load().sign(t, jwt.MapClaims{
				"iss": issuer.URL, "sub": "user", "aud": "client",
				"iat": fromNow(-time.Hour), "exp": fromNow(tt.exp), "nbf": fromNow(tt.nbf),
			})
			claims, err := auth.ValidateIDToken(context.Background(), sealedForTest(t, token), "", nil)
			if !tt.expired && !tt.notYet {
				if err != nil || claims.Subject != "user" {
					t.Fatalf("ValidateIDToken() = %v, %v; want the claims of user", claims, err)
				}
				return
			}
			if !errors.Is(err, ErrOIDCInvalidIDToken) || errors.Is(err, ErrExpiredToken) != tt.expired {
				t.Errorf("ValidateIDToken() = %v, %v; want ErrOIDCInvalidIDToken, expired = %v", claims, err, tt.expired)
			}
		})
	}
}

// TestClockSkewDefault checks that NewAuthenticator gives every flow the
// 60-second ClockSkew when it is omitted, and keeps an explicit value.
func TestClockSkewDefault(t *testing.T) {
	issuer := newTestIssuer(t, `{}`)
	for _, flow := range []FlowType{FlowTokenValidation, FlowAuthorizationCode, FlowClientCredentials, FlowPassword} {
		for _, tt := range []struct {
			name     string
			skew     time.Duration
			wantSkew time.Duration
		}{
			{name: "omitted", wantSkew: 60 * time.Second},
			{name: "explicit", skew: 5 * time.Second, wantSkew: 5 * time.Second},
		} {
			t.Run(string(flow)+"/"+tt.name, func(t *testing.T) {
				config := &Config{
					Provider:     newTestProvider(issuer.URL+"/auth", issuer.URL+"/token"),
					ClientID:     "client",
					ClientSecret: sealedForTest(t, "client-secret"),
					RedirectURL:  "https://client.example/callback",
					Flow:         flow,
					Validation:   TokenValidationConfig{ClockSkew: tt.skew},
				}
				if flow == FlowTokenValidation {
					config.Validation.JWKSURL = issuer.URL + "/jwks"
				}
				auth, err := NewAuthenticator(config)
				if err != nil {
					t.Fatalf("NewAuthenticator() failed: %v", err)
				}
				t.Cleanup(func() {
					if err := auth.Close(); err != nil {
						t.Errorf("Close() failed: %v", err)
					}
				})
				if got := auth.config.Validation.ClockSkew; got != tt.wantSkew {
					t.Errorf("ClockSkew = %v, want %v", got, tt.wantSkew)
				}
			})
		}
	}
}

// TestTokenTimes_IDTokenDefaultSkew checks that an ID token of the
// authorization-code flow gets the default tolerance when ClockSkew is omitted.
func TestTokenTimes_IDTokenDefaultSkew(t *testing.T) {
	issuer := newTestIssuer(t, `{}`)
	config := &Config{
		Provider:     newTestProvider(issuer.URL+"/auth", issuer.URL+"/token"),
		ClientID:     "client",
		ClientSecret: sealedForTest(t, "client-secret"),
		RedirectURL:  "https://client.example/callback",
		Flow:         FlowAuthorizationCode,
		Validation: TokenValidationConfig{
			Method:  ValidationJWT,
			JWKSURL: issuer.URL + "/jwks",
			Issuer:  issuer.URL,
		},
		OIDC: &OIDCConfig{Enabled: true},
	}
	auth, err := NewAuthenticator(config)
	if err != nil {
		t.Fatalf("NewAuthenticator() failed: %v", err)
	}
	t.Cleanup(func() {
		if err := auth.Close(); err != nil {
			t.Errorf("Close() failed: %v", err)
		}
	})

	for name, tt := range map[string]struct {
		exp     time.Duration
		expired bool
	}{
		"expired 30 s ago": {exp: -30 * time.Second},
		"expired 90 s ago": {exp: -90 * time.Second, expired: true},
	} {
		t.Run(name, func(t *testing.T) {
			token := issuer.current.Load().sign(t, jwt.MapClaims{
				"iss": issuer.URL, "sub": "user", "aud": "client",
				"iat": fromNow(-time.Hour), "exp": fromNow(tt.exp),
			})
			claims, err := auth.ValidateIDToken(context.Background(), sealedForTest(t, token), "", nil)
			if !tt.expired {
				if err != nil || claims.Subject != "user" {
					t.Fatalf("ValidateIDToken() = %v, %v; want the claims of user", claims, err)
				}
				return
			}
			if !errors.Is(err, ErrOIDCInvalidIDToken) || !errors.Is(err, ErrExpiredToken) {
				t.Errorf("ValidateIDToken() = %v, %v; want ErrOIDCInvalidIDToken and ErrExpiredToken", claims, err)
			}
		})
	}
}

// TestTokenTimes_ParserLeeway checks the parser on its own, since the callers
// compare exp and nbf again after it.
func TestTokenTimes_ParserLeeway(t *testing.T) {
	key := newSigningKey(t, "key")
	public := func(*jwt.Token) (any, error) { return &key.key.PublicKey, nil }
	token := key.sign(t, jwt.MapClaims{"exp": fromNow(-30 * time.Second)})

	if _, err := parseVerifiedJWT(token, public, testClockSkew); err != nil {
		t.Errorf("parseVerifiedJWT() within the skew = %v, want nil", err)
	}
	if _, err := parseVerifiedJWT(token, public, 0); !errors.Is(err, ErrExpiredToken) {
		t.Errorf("parseVerifiedJWT() without a skew = %v, want ErrExpiredToken", err)
	}
}

// TestTokenTimes_ExpiredInTheErrorText checks that only an exp in the past
// makes ErrExpiredToken: the word in the text of another error does not.
func TestTokenTimes_ExpiredInTheErrorText(t *testing.T) {
	key := newSigningKey(t, "key")
	failing := func(*jwt.Token) (any, error) { return nil, errors.New("the certificate has expired") }

	_, err := parseVerifiedJWT(key.sign(t, jwt.MapClaims{"exp": fromNow(time.Hour)}), failing, testClockSkew)
	if !errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrExpiredToken) {
		t.Errorf("parseVerifiedJWT() = %v, want only ErrInvalidToken", err)
	}
}

// TestTokenTimes_Introspection checks that the times of an active reply are
// compared with the clock, alone and as the fallback for an expired JWT.
func TestTokenTimes_Introspection(t *testing.T) {
	const expired, notYet = "oauth: token expired: status 200: exp is in the past",
		"oauth: invalid token: status 200: nbf is in the future"
	cases := map[string]struct {
		times   string
		wantErr error
		text    string
	}{
		"no times":                   {},
		"valid":                      {times: fmt.Sprintf(`,"exp":%d,"nbf":%d`, fromNow(time.Hour), fromNow(-time.Hour))},
		"expired within the skew":    {times: fmt.Sprintf(`,"exp":%d`, fromNow(-30*time.Second))},
		"expired beyond the skew":    {times: fmt.Sprintf(`,"exp":%d`, fromNow(-90*time.Second)), wantErr: ErrExpiredToken, text: expired},
		"not yet valid, within skew": {times: fmt.Sprintf(`,"nbf":%d`, fromNow(30*time.Second))},
		"not yet valid, beyond skew": {times: fmt.Sprintf(`,"nbf":%d`, fromNow(90*time.Second)), wantErr: ErrInvalidToken, text: notYet},
		"exp of 0":                   {times: `,"exp":0`, wantErr: ErrExpiredToken, text: expired},
		"negative exp":               {times: `,"exp":-1`, wantErr: ErrExpiredToken, text: expired},
		"exp at the zero time":       {times: fmt.Sprintf(`,"exp":%d`, time.Time{}.Unix()), wantErr: ErrExpiredToken, text: expired},
		"nbf of 0":                   {times: `,"nbf":0`},
		"largest exp":                {times: fmt.Sprintf(`,"exp":%d`, int64(math.MaxInt64))},
		"largest nbf":                {times: fmt.Sprintf(`,"nbf":%d`, int64(math.MaxInt64)), wantErr: ErrInvalidToken, text: notYet},
		"null times":                 {times: `,"exp":null,"nbf":null`},
	}
	for _, method := range []ValidationMethod{ValidationIntrospection, ValidationHybrid} {
		for name, tt := range cases {
			t.Run(string(method)+"/"+name, func(t *testing.T) {
				issuer := newTestIssuer(t, `{"active":true,"sub":"introspected"`+tt.times+`}`)
				auth := issuer.authenticator(t, method, nil)

				// Hybrid validation refuses this JWT and asks the endpoint.
				token := issuer.current.Load().sign(t, jwt.MapClaims{"sub": "local", "exp": fromNow(-time.Hour)})
				claims, err := auth.ValidateToken(context.Background(), sealedForTest(t, token))
				if n := issuer.introspections.Load(); n != 1 {
					t.Errorf("the introspection endpoint got %d requests, want 1", n)
				}
				if tt.wantErr == nil {
					if err != nil || claims.Subject != "introspected" {
						t.Fatalf("ValidateToken() = %v, %v; want the claims of the reply", claims, err)
					}
					return
				}
				if !errors.Is(err, tt.wantErr) || errors.Is(err, ErrIntrospectionFailed) || err.Error() != tt.text {
					t.Errorf("ValidateToken() = %v, %v; want only %q", claims, err, tt.text)
				}
			})
		}
	}
}

// TestTokenTimes_Cached checks that a cached token is held to the same
// tolerance: within it the cache answers, beyond it the provider is asked.
func TestTokenTimes_Cached(t *testing.T) {
	for name, tt := range map[string]struct {
		claims  TokenClaims
		subject string
	}{
		"expired within the skew":    {claims: TokenClaims{ExpiresAt: time.Now().Add(-30 * time.Second)}, subject: "cached"},
		"expired beyond the skew":    {claims: TokenClaims{ExpiresAt: time.Now().Add(-90 * time.Second)}, subject: "introspected"},
		"not yet valid, within skew": {claims: TokenClaims{NotBefore: time.Now().Add(30 * time.Second)}, subject: "cached"},
		"not yet valid, beyond skew": {claims: TokenClaims{NotBefore: time.Now().Add(90 * time.Second)}, subject: "introspected"},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := newTestIssuer(t, `{"active":true,"sub":"introspected"}`)
			auth := issuer.authenticator(t, ValidationIntrospection, nil)

			token := sealedForTest(t, "opaque-token")
			key, err := tokenFingerprint(token)
			if err != nil {
				t.Fatalf("tokenFingerprint() failed: %v", err)
			}
			tt.claims.Subject = "cached"
			if err := auth.cache.Set(key, &tt.claims, time.Minute); err != nil {
				t.Fatalf("Set() failed: %v", err)
			}

			claims, err := auth.ValidateToken(context.Background(), token)
			if err != nil || claims.Subject != tt.subject {
				t.Errorf("ValidateToken() = %v, %v; want the subject %q", claims, err, tt.subject)
			}
		})
	}
}

// TestTokenTimes_MaxAge checks that a configured MaxAge requires auth_time in
// the ID token (OpenID Connect Core 1.0 section 2) and bounds its age.
func TestTokenTimes_MaxAge(t *testing.T) {
	issuer := newTestIssuer(t, `{}`)
	for name, tt := range map[string]struct {
		maxAge   int
		authTime any // nil for no auth_time
		wantErr  error
	}{
		"no MaxAge, no auth_time":    {},
		"no MaxAge, old auth_time":   {authTime: fromNow(-24 * time.Hour)},
		"no auth_time":               {maxAge: 300, wantErr: ErrOIDCInvalidIDToken},
		"auth_time is not a number":  {maxAge: 300, authTime: "now", wantErr: ErrOIDCInvalidIDToken},
		"recent auth_time":           {maxAge: 300, authTime: fromNow(-time.Minute)},
		"too old within the skew":    {maxAge: 300, authTime: fromNow(-330 * time.Second)},
		"too old beyond the skew":    {maxAge: 300, authTime: fromNow(-390 * time.Second), wantErr: ErrOIDCAuthTimeTooOld},
		"auth_time before the epoch": {maxAge: 300, authTime: -1, wantErr: ErrOIDCAuthTimeTooOld},
	} {
		t.Run(name, func(t *testing.T) {
			auth := issuer.authenticator(t, ValidationJWT, &OIDCConfig{Enabled: true, MaxAge: tt.maxAge})
			claims := jwt.MapClaims{
				"iss": issuer.URL, "sub": "user", "aud": "client",
				"iat": fromNow(0), "exp": fromNow(time.Hour),
			}
			if tt.authTime != nil {
				claims["auth_time"] = tt.authTime
			}
			token := issuer.current.Load().sign(t, claims)
			_, err := auth.ValidateIDToken(context.Background(), sealedForTest(t, token), "", nil)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("ValidateIDToken() = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// keySet names the interface apart from its Keyfunc method, which a struct
// that embeds it could not declare otherwise.
type keySet = keyfunc.Keyfunc

// permissiveKeySet answers with a key that verifies any algorithm, so that
// only the algorithm allowlist can refuse a token.
type permissiveKeySet struct {
	keySet
	secret []byte
}

func (p permissiveKeySet) Keyfunc(token *jwt.Token) (any, error) {
	if token.Method == jwt.SigningMethodNone {
		return jwt.UnsafeAllowNoneSignatureType, nil
	}
	return p.secret, nil
}

// TestAccessTokenRefusesSymmetricAndUnsignedAlgorithms checks that an access
// token signed with HS256, or not signed, is refused for its algorithm.
func TestAccessTokenRefusesSymmetricAndUnsignedAlgorithms(t *testing.T) {
	keys := permissiveKeySet{secret: []byte("test-key-for-hs256-at-least-32-bytes")}
	validator := &tokenValidator{config: &Config{Validation: TokenValidationConfig{ClockSkew: testClockSkew}}}

	for name, tt := range map[string]struct {
		method jwt.SigningMethod
		key    any
	}{
		"HS256": {method: jwt.SigningMethodHS256, key: keys.secret},
		"none":  {method: jwt.SigningMethodNone, key: jwt.UnsafeAllowNoneSignatureType},
	} {
		t.Run(name, func(t *testing.T) {
			token, err := jwt.NewWithClaims(tt.method, jwt.MapClaims{"sub": "user", "exp": fromNow(time.Hour)}).SignedString(tt.key)
			if err != nil {
				t.Fatalf("SignedString() failed: %v", err)
			}
			claims, err := validator.validateJWTWith(keys, token)
			if !errors.Is(err, ErrInvalidToken) || !strings.Contains(err.Error(), "signing method "+name+" is invalid") {
				t.Errorf("validateJWTWith() = %v, %v; want ErrInvalidToken for the signing method", claims, err)
			}
		})
	}
}

// TestKeyRotation checks that a token signed by a key that the provider added
// after the key set was fetched is accepted: the unknown key id fetches the
// key set again. A key that the provider does not serve is still refused.
func TestKeyRotation(t *testing.T) {
	issuer := newTestIssuer(t, `{}`)
	auth := issuer.authenticator(t, ValidationJWT, nil)
	claims := jwt.MapClaims{"sub": "user", "exp": fromNow(time.Hour)}

	first := issuer.current.Load()
	if _, err := auth.ValidateToken(context.Background(), sealedForTest(t, first.sign(t, claims))); err != nil {
		t.Fatalf("ValidateToken() with the first key failed: %v", err)
	}

	second := newSigningKey(t, "second")
	issuer.current.Store(second)
	if _, err := auth.ValidateToken(context.Background(), sealedForTest(t, second.sign(t, claims))); err != nil {
		t.Errorf("ValidateToken() with the new key failed: %v", err)
	}

	forged := newSigningKey(t, second.id)
	if _, err := auth.ValidateToken(context.Background(), sealedForTest(t, forged.sign(t, claims))); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("ValidateToken() with another key under the new id = %v, want ErrInvalidToken", err)
	}
}
