// Package oauth provides OAuth 2.0 and OpenID Connect (OIDC) authentication.
//
// The package supports multiple OAuth 2.0 flows and token validation methods,
// with pre-configured providers for common identity services.
//
// # Credentials in Locked Memory
//
// Every OAuth credential this package keeps lives in a go-enclave
// enclave.ByteAccess: the client secret
// (Config.ClientSecret), the access, refresh and ID tokens of a Token, a bearer
// token passed to ValidateToken, a password passed to AuthenticatePassword, the
// PKCE code verifier, and the validated-claims and UserInfo caches.
//
// Ownership is explicit:
//
//   - NewAuthenticator takes ownership of Config.ClientSecret on every return
//     path; Close destroys it.
//   - A Token owns its enclaves; the accessors lend them, and Token.Destroy
//     wipes them.
//   - Every method that takes a token or password enclave as an argument
//     (ValidateToken, AuthenticatePassword, RefreshToken, ValidateIDToken,
//     GetUserInfo) borrows it and never destroys it.
//   - NewVerifier takes ownership of the enclave it is given; the exchange
//     consumes the Verifier.
//
// A credential is copied out only where a dependency forces it, and each such
// site is marked in the source. Request bodies are assembled in locked pages.
// Token responses are read into an ordinary buffer, decoded into enclaves, and
// the buffer is wiped. Authorization headers are strings, and net/http and
// crypto/tls keep their own copies (residue R5, go-auth#3). golang-jwt parses a
// token only from a string, so a token validated as a JWT is copied into one.
//
// # Supported Flows
//
//   - Token Validation: Validate existing access tokens (JWT or introspection)
//   - Client Credentials: Machine-to-machine authentication
//   - Resource Owner Password: Direct username/password authentication
//   - Authorization Code: User-interactive flow with PKCE support
//
// # Token Validation
//
// Tokens can be validated using JWT (local validation with JWKS) or
// OAuth introspection (remote validation). Hybrid mode tries JWT first
// and falls back to introspection if IntrospectionURL is set.
//
// Example - Token Validation:
//
//	config := &oauth.Config{
//	    Provider: oauth.Google(),
//	    Flow:     oauth.FlowTokenValidation,
//	    ClientID: "your-client-id",
//	    Validation: oauth.TokenValidationConfig{
//	        Method:         oauth.ValidationJWT,
//	        JWKSURL:        "https://www.googleapis.com/oauth2/v3/certs",
//	        Issuer:         "https://accounts.google.com",
//	        Audience:       "your-client-id",
//	        RequiredClaims: []string{"sub", "exp"}, // without exp, a token that never expires is accepted
//	    },
//	    Cache: oauth.CacheConfig{
//	        Enabled: true,
//	        MaxSize: 1000,
//	        TTL:     5 * time.Minute,
//	    },
//	}
//
//	auth, err := oauth.NewAuthenticator(config)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer auth.Close()
//
//	// Seal the bearer token as soon as it is read from the request.
//	bearer, err := enclave.NewMemory([]byte(accessToken))
//	if err != nil {
//	    log.Print("Cannot seal the token")
//	    return
//	}
//	defer bearer.Destroy()
//
//	claims, err := auth.ValidateToken(context.Background(), bearer)
//	if err != nil {
//	    log.Print("Token validation failed") // err can contain the provider's response: do not log it
//	    return
//	}
//
//	fmt.Printf("User: %s (%s)\n", claims.Name, claims.Email)
//
// # Client Credentials Flow
//
// Example - Client Credentials:
//
//	clientSecret, err := enclave.NewMemory(secretBytes) // wipes secretBytes
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	config := &oauth.Config{
//	    Provider:     oauth.Keycloak("https://keycloak.example.com", "master"),
//	    Flow:         oauth.FlowClientCredentials,
//	    ClientID:     "service-account",
//	    ClientSecret: clientSecret, // owned by the Authenticator from here on
//	    Scopes:       []string{"api.read", "api.write"},
//	}
//
//	auth, err := oauth.NewAuthenticator(config)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer auth.Close()
//
//	token, err := auth.AuthenticateClientCredentials(context.Background())
//	if err != nil {
//	    log.Print("Authentication failed") // do not log err: see Token Validation
//	    return
//	}
//	defer token.Destroy()
//
//	err = token.AccessToken().WithBytes(func(access []byte) error {
//	    return callAPI(access) // valid only inside the borrow
//	})
//	if err != nil {
//	    log.Print("API call failed")
//	    return
//	}
//	fmt.Printf("Expires: %s\n", token.Expiry)
//
// # Password Flow
//
// Example - Resource Owner Password:
//
//	config := &oauth.Config{
//	    Provider:     oauth.Auth0("myapp.us.auth0.com"),
//	    Flow:         oauth.FlowPassword,
//	    ClientID:     "client-id",
//	    ClientSecret: clientSecret,
//	    Scopes:       []string{"openid", "profile", "email"},
//	}
//
//	auth, err := oauth.NewAuthenticator(config)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer auth.Close()
//
//	password, err := enclave.NewMemory(passwordBytes) // wipes passwordBytes
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer password.Destroy() // borrowed by AuthenticatePassword
//
//	token, err := auth.AuthenticatePassword(context.Background(), "user@example.com", password)
//	if err != nil {
//	    log.Print("Authentication failed") // do not log err: see Token Validation
//	    return
//	}
//	defer token.Destroy()
//
// # Authorization Code Flow
//
// Example - Authorization Code with PKCE:
//
//	config := &oauth.Config{
//	    Provider:    oauth.Microsoft(),
//	    Flow:        oauth.FlowAuthorizationCode,
//	    ClientID:    "client-id",
//	    RedirectURL: "http://localhost:8080/callback",
//	    Scopes:      []string{"openid", "profile", "email"},
//	}
//
//	auth, err := oauth.NewAuthenticator(config)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer auth.Close()
//
//	// Generate authorization URL. The PKCE code verifier comes back in
//	// protected memory: it is a bearer credential for the length of the flow,
//	// since whoever holds it can redeem an intercepted authorization code.
//	state := generateRandomState() // Your CSRF token
//	authURL, verifier, err := auth.BuildAuthURLPKCE(state, nil)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Keep the verifier in memory under state, then redirect to authURL. Do not
//	// defer verifier.Destroy() here: the callback still needs it. Call it if the
//	// login is abandoned.
//
//	// In the callback, first check that state belongs to this browser session.
//	// Then take the verifier out and exchange the code:
//
//	token, err := auth.ExchangeAuthorizationCodePKCE(context.Background(), code, verifier)
//	if err != nil {
//	    log.Print("Token exchange failed") // do not log err: see Token Validation
//	    return
//	}
//	defer token.Destroy()
//
//	// Later, while token is still alive: refresh it.
//	if token.RefreshToken() == nil {
//	    return // log in again
//	}
//	next, err := auth.RefreshToken(context.Background(), token.RefreshToken())
//	if err != nil {
//	    log.Print("Refresh failed") // do not log err: see Token Validation
//	    return
//	}
//	defer next.Destroy()
//	// If next.RefreshToken() is nil, the provider sent no new one. Keep the old
//	// Token alive for as long as you need its refresh token.
//
// # Pre-configured Providers
//
// The package includes pre-configured providers for:
//   - Google() - Google OAuth
//   - Microsoft() - Microsoft Azure AD
//   - GitHub() - GitHub OAuth
//   - Okta(domain) - Okta
//   - Auth0(domain) - Auth0
//   - Keycloak(baseURL, realm) - Keycloak
//
// # Custom Providers
//
// For custom OAuth providers, use CustomProvider:
//
//	provider, err := oauth.CustomProvider(oauth.ProviderConfig{
//	    ProviderName:          "custom",
//	    AuthEndpoint:          "https://provider.com/oauth/authorize",
//	    TokenEndpoint:         "https://provider.com/oauth/token",
//	    JWKSEndpoint:          "https://provider.com/oauth/jwks",
//	    IntrospectionEndpoint: "https://provider.com/oauth/introspect",
//	    IssuerURL:             "https://provider.com",
//	})
//
// # Token Caching
//
// The package includes an in-memory LRU cache for validated token claims.
// This reduces latency and load on the OAuth provider. Entries are keyed by the
// token's SHA-256 fingerprint, hold the claims in an enclave, and are destroyed
// on eviction, expiry, overwrite, ClearCache and Close:
//
//	Cache: oauth.CacheConfig{
//	    Enabled: true,
//	    MaxSize: 1000,        // Maximum cached tokens
//	    TTL:     5 * time.Minute, // Cache duration
//	}
//
// # Thread Safety
//
// The Authenticator is safe for concurrent use until Close. Call Close once,
// after all other calls have returned. The Authenticator keeps the *Config it
// was built from: do not modify that Config afterwards.
//
// # Security Considerations
//
//   - Use https:// URLs in production: http:// URLs are not refused
//   - Use PKCE for authorization code flow
//   - Validate issuer and audience claims
//   - Set appropriate clock skew tolerance
//   - Never log client secrets or tokens; copy one out of its enclave only
//     inside WithBytes, at your own boundary, and never retain the copy
//   - Use state parameter for CSRF protection
//
// # Integration with go-auth API
//
// Wrap an Authenticator with api.OAuth to use it as a backend of the api
// package:
//
//	import "github.com/jeremyhahn/go-auth/pkg/api"
//
//	oauthAuth, err := oauth.NewAuthenticator(config)
//	if err != nil {
//	    return err
//	}
//	defer oauthAuth.Close()
//
//	service, err := api.NewService(api.Config{
//	    Backends: []api.Backend{
//	        {Name: api.BackendOAuth, Handler: api.OAuth(oauthAuth)},
//	    },
//	})
//	if err != nil {
//	    return err
//	}
package oauth
