# OAuth 2.0 / OIDC Package

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-10-09
> Conflicts with this document are defects. Fix them here first.

The `oauth` package provides OAuth 2.0 and OpenID Connect (OIDC) authentication support for the go-auth library.

## Features

- Multiple OAuth 2.0 flows
  - Token Validation (JWT and introspection)
  - Client Credentials
  - Resource Owner Password Credentials
  - Authorization Code with PKCE support
- Pre-configured providers (Google, Microsoft, GitHub, Okta, Auth0, Keycloak)
- Custom provider support
- In-memory token caching with LRU eviction
- JWT validation using JWKS
- OAuth introspection support
- Hybrid validation (JWT with introspection fallback)
- Thread-safe, concurrent operation
- Context-aware with proper cancellation
- Configurable timeout, and [retries](#retries-and-timeouts) for transient failures
- Every credential held in [go-enclave](https://github.com/jeremyhahn/go-enclave)
  locked memory — never a plaintext `string` (see
  [Credentials in locked memory](#credentials-in-locked-memory))

## Quick Reference

### Token Validation Only

```go
config := &oauth.Config{
    Provider: oauth.Google(),
    Flow:     oauth.FlowTokenValidation,
    ClientID: "your-client-id",
    Validation: oauth.TokenValidationConfig{
        Method:  oauth.ValidationJWT,
        JWKSURL: "https://www.googleapis.com/oauth2/v3/certs",
    },
}

auth, _ := oauth.NewAuthenticator(config)
defer auth.Close()

bearer, _ := enclave.NewMemory([]byte(tokenFromRequest))
defer bearer.Destroy() // ValidateToken borrows it

claims, err := auth.ValidateToken(ctx, bearer)
```

### Client Credentials Flow

```go
clientSecret, _ := enclave.NewMemory(secretBytes) // wipes secretBytes

config := &oauth.Config{
    Provider:     oauth.Keycloak("https://keycloak.example.com", "master"),
    Flow:         oauth.FlowClientCredentials,
    ClientID:     "service-account",
    ClientSecret: clientSecret, // owned by the Authenticator; Close destroys it
}

auth, _ := oauth.NewAuthenticator(config)
defer auth.Close()

token, err := auth.AuthenticateClientCredentials(ctx)
defer token.Destroy()
```

### Password Flow

```go
config := &oauth.Config{
    Provider:     oauth.Auth0("myapp.us.auth0.com"),
    Flow:         oauth.FlowPassword,
    ClientID:     "client-id",
    ClientSecret: clientSecret,
}

auth, _ := oauth.NewAuthenticator(config)
defer auth.Close() // destroys clientSecret

password, _ := enclave.NewMemory(passwordBytes) // borrowed below
defer password.Destroy()

token, err := auth.AuthenticatePassword(ctx, "user@example.com", password)
defer token.Destroy()
```

### Authorization Code + PKCE

```go
config := &oauth.Config{
    Provider:    oauth.Microsoft(),
    Flow:        oauth.FlowAuthorizationCode,
    ClientID:    "client-id",
    RedirectURL: "http://localhost:8080/callback",
}

auth, _ := oauth.NewAuthenticator(config)
defer auth.Close()

// Step 1: Generate auth URL. The code verifier comes back in locked memory
// and is destroyed by the exchange.
authURL, verifier, _ := auth.BuildAuthURLPKCE("state", nil)
defer verifier.Destroy()
// Redirect user to authURL

// Step 2: Exchange code for token
token, err := auth.ExchangeAuthorizationCodePKCE(ctx, code, verifier)
defer token.Destroy()

// Step 3, later: refresh. RefreshToken borrows the old refresh token.
next, err := auth.RefreshToken(ctx, token.RefreshToken())
```

### Using a Token

A `Token` owns its access, refresh and ID tokens in enclaves and lends them
through `AccessToken()`, `RefreshToken()` and `IDToken()`. Every token from a
flow has an access token; `RefreshToken()` and `IDToken()` return a nil
`enclave.ByteAccess` when the provider issued none (client credentials
normally issue no refresh token), and a method call on a nil interface panics,
so check for nil first. Read one only inside `WithBytes`, at your own
boundary, and never retain the slice:

```go
err := token.AccessToken().WithBytes(func(access []byte) error {
    req.Header.Set("Authorization", "Bearer "+string(access))
    return nil
})
```

### With Token Caching

```go
Cache: oauth.CacheConfig{
    Enabled: true,
    MaxSize: 1000,
    TTL:     5 * time.Minute,
}
```

### Hybrid Validation

```go
Validation: oauth.TokenValidationConfig{
    Method:           oauth.ValidationHybrid,
    JWKSURL:          "https://provider.com/jwks",
    IntrospectionURL: "https://provider.com/introspect",
}
```

### With Required Claims

```go
Validation: oauth.TokenValidationConfig{
    Method:         oauth.ValidationJWT,
    JWKSURL:        "https://provider.com/jwks",
    RequiredClaims: []string{"email", "email_verified", "sub"},
}
```

### Token Claims Access

```go
claims, _ := auth.ValidateToken(ctx, bearer)

fmt.Println(claims.Subject)       // User ID
fmt.Println(claims.Email)         // Email
fmt.Println(claims.Name)          // Display name
fmt.Println(claims.Scopes)        // Scopes
fmt.Println(claims.Groups)        // Groups
fmt.Println(claims.Custom["key"]) // Custom claim
```

### Pre-configured Providers

```go
oauth.Google()                                    // Google
oauth.Microsoft()                                 // Microsoft Azure AD, all tenants
oauth.MicrosoftTenant("tenant-id")                // Microsoft Azure AD, one tenant (GUID)
oauth.GitHub()                                    // GitHub
oauth.Okta("dev-12345.okta.com")                 // Okta org authorization server
oauth.Auth0("myapp.us.auth0.com")                // Auth0
oauth.Keycloak("https://kc.example.com", "realm") // Keycloak
```

## Detailed Documentation

### Token Validation

Validate existing OAuth access tokens:

```go
import "github.com/jeremyhahn/go-auth/pkg/oauth"

config := &oauth.Config{
    Provider: oauth.Google(),
    Flow:     oauth.FlowTokenValidation,
    ClientID: "your-client-id",
    Validation: oauth.TokenValidationConfig{
        Method:   oauth.ValidationJWT,
        JWKSURL:  "https://www.googleapis.com/oauth2/v3/certs",
        Issuer:   "https://accounts.google.com",
        Audience: "your-client-id",
    },
    Cache: oauth.CacheConfig{
        Enabled: true,
        MaxSize: 1000,
        TTL:     5 * time.Minute,
    },
}

auth, err := oauth.NewAuthenticator(config)
if err != nil {
    log.Fatal(err)
}
defer auth.Close()

// Seal the bearer token as soon as it is read from the request.
bearer, err := enclave.NewMemory([]byte(accessToken))
if err != nil {
    return err
}
defer bearer.Destroy() // ValidateToken borrows it

claims, err := auth.ValidateToken(ctx, bearer)
if err != nil {
    log.Printf("Token not accepted: %v", err) // see Error Handling
    return err
}

fmt.Printf("User: %s (%s)\n", claims.Name, claims.Email)
```

### Client Credentials Flow

Authenticate service-to-service:

```go
config := &oauth.Config{
    Provider:     oauth.Keycloak("https://keycloak.example.com", "master"),
    Flow:         oauth.FlowClientCredentials,
    ClientID:     "service-account",
    ClientSecret: clientSecret, // enclave.ByteAccess, owned by the Authenticator
    Scopes:       []string{"api.read", "api.write"},
}

auth, err := oauth.NewAuthenticator(config)
if err != nil {
    log.Fatal(err)
}
defer auth.Close()

token, err := auth.AuthenticateClientCredentials(ctx)
if err != nil {
    log.Fatal(err)
}
defer token.Destroy()

fmt.Printf("Access token: %d bytes, expires %s\n", token.AccessToken().Size(), token.Expiry)
```

### Password Flow

Direct username/password authentication:

```go
config := &oauth.Config{
    Provider:     oauth.Auth0("myapp.us.auth0.com"),
    Flow:         oauth.FlowPassword,
    ClientID:     "client-id",
    ClientSecret: clientSecret,
    Scopes:       []string{"openid", "profile", "email"},
}

auth, err := oauth.NewAuthenticator(config)
if err != nil {
    log.Fatal(err)
}
defer auth.Close()

password, err := enclave.NewMemory(passwordBytes) // wipes passwordBytes
if err != nil {
    log.Fatal(err)
}
defer password.Destroy() // AuthenticatePassword borrows it

token, err := auth.AuthenticatePassword(ctx, "user@example.com", password)
if err != nil {
    log.Fatal(err)
}
defer token.Destroy()

fmt.Printf("ID token issued: %v\n", token.IDToken() != nil) // nil when none was issued
```

### Authorization Code Flow with PKCE

User-interactive authentication flow:

```go
config := &oauth.Config{
    Provider:    oauth.Microsoft(),
    Flow:        oauth.FlowAuthorizationCode,
    ClientID:    "client-id",
    RedirectURL: "http://localhost:8080/callback",
    Scopes:      []string{"openid", "profile", "email"},
}

auth, err := oauth.NewAuthenticator(config)
if err != nil {
    log.Fatal(err)
}
defer auth.Close()

// Generate authorization URL with PKCE
state := generateRandomState() // Your CSRF token
authURL, verifier, err := auth.BuildAuthURLPKCE(state, nil)
if err != nil {
    log.Fatal(err)
}
defer verifier.Destroy() // no-op once the exchange has consumed it

// Redirect user to authURL, keeping the verifier against the state...

// After receiving callback with authorization code:
token, err := auth.ExchangeAuthorizationCodePKCE(ctx, code, verifier)
if err != nil {
    log.Fatal(err)
}
defer token.Destroy()
```

Without PKCE, `BuildAuthURL(state, params)` and
`ExchangeAuthorizationCode(ctx, code)` are the same flow with no verifier. The
authorization code stays a `string`: it arrives in the redirect's query string,
which `net/http` has already parsed, and is redeemable exactly once.

### The code verifier is a credential

A PKCE code verifier is a bearer secret for the length of the flow: whoever
holds it can redeem an intercepted authorization code, which is the whole attack
PKCE exists to stop. `BuildAuthURLPKCE` generates it inside a go-enclave
memory enclave, frozen once filled, and derives the S256 challenge from there,
so it has no plaintext form on the Go heap; `ExchangeAuthorizationCodePKCE`
copies it into a locked request body and destroys it, since RFC 7636 gives a
verifier exactly one authorization code to redeem.

The verifier is an `oauth.Verifier`, and it never yields its value by return.
Single use is enforced rather than documented: the exchange takes the sealed
value out under a lock before it opens or sends anything, so two goroutines
racing on one login cannot both reach the token endpoint — the loser gets
`ErrVerifierConsumed`. A failed exchange consumes the verifier too, so start a
new login after one.

An enclave is process memory and cannot be written to an out-of-process session
store, and nothing exported reads a `Verifier`'s value back out — a Go string
cannot be wiped, so an escape hatch that produced one would undo what the
enclave is for. Hold the `Verifier` in an in-process map keyed by `state`.

An application that keeps its own sealed copy of a verifier — restored into
locked memory from an encrypted session store, say — wraps it with
`oauth.NewVerifier(enclave)`, which takes ownership of the enclave: the
verifier goes in, nothing comes back out.

`additionalParams` may not set a parameter the library owns — `client_id`,
`redirect_uri`, `response_type`, `state`, `scope`, `code_challenge` or
`code_challenge_method`. Silently overriding `code_challenge` would hand back a
verifier that does not match the URL, and the flow would then fail at the token
endpoint with nothing pointing at the cause. Those keys are rejected with
`ErrInvalidConfiguration`.

With `OIDC.Enabled`, the values of `OIDC.ACRValues` are sent as `acr_values`,
separated by spaces. An `acr_values` in `additionalParams` overrides them.

The query of the provider's authorization endpoint is kept. When it already
has a parameter that the library or `additionalParams` sets, the new value
replaces it, so that parameter is sent once. `NewAuthenticator` refuses an
authorization endpoint with a fragment (`#`) with `ErrInvalidConfiguration`.

### Credentials in locked memory

Every OAuth credential the package handles lives in a go-enclave
`enclave.ByteAccess`, never in a plaintext `string` ([#47], owner ruling on
[#3]).

| Credential | Where it lives | Owner |
|---|---|---|
| Client secret | `Config.ClientSecret` | The `Authenticator`: `NewAuthenticator` takes it on every return path (it destroys it itself on error), `Close` destroys it |
| Access / refresh / ID token | `Token.AccessToken()`, `RefreshToken()`, `IDToken()` | The `Token`: `Token.Destroy` wipes all three |
| Bearer token being validated | argument to `ValidateToken`, `ValidateIDToken`, `GetUserInfo` | The caller: these methods borrow it |
| Password, refresh token sent | argument to `AuthenticatePassword`, `RefreshToken` | The caller: these methods borrow it |
| PKCE code verifier | `oauth.Verifier` | The `Verifier`; the exchange consumes it. `NewVerifier` takes ownership of the enclave it is given |
| Validated-claims cache | LRU entries, keyed by the token's SHA-256 fingerprint | The cache: destroyed on eviction, expiry, overwrite, `ClearCache` and `Close` |
| UserInfo cache | entries keyed by the access token's SHA-256 fingerprint | The `Authenticator`: bounded by `UserInfoConfig.CacheMaxSize`; destroyed on eviction, expiry, overwrite, `ClearUserInfoCache` and `Close` |

Failing to lock memory is never papered over: `enclave.ErrLockedMemoryUnavailable`
propagates (wrapped, matchable with `errors.Is`), and nothing falls back to
ordinary memory — a claims or UserInfo response that cannot be sealed fails the
call instead of being cached in the clear. Expired cache entries are reclaimed
before a new one is allocated, so dead entries cannot exhaust a locked-memory
budget; both caches are bounded (`CacheConfig.MaxSize` for claims,
`UserInfoConfig.CacheMaxSize`, default 1000, for UserInfo), evict their
least-recently-used entry for capacity before allocating, and on a
locked-memory refusal evict one more entry and retry once before failing
closed; and once `Close` has run both caches refuse inserts with
`ErrCacheClosed`, so a request in flight across `Close` cannot leave an enclave
behind.

A credential is opened only where a dependency forces it, and each such site is
marked in the source:

- **R5 — `net/http` / `crypto/tls`** ([#3] residue register). Form bodies
  (client secret, password, refresh token, PKCE verifier, introspected token)
  are assembled in a locked scratch enclave, and token responses are decoded
  straight into enclaves without passing through a `string`. What remains is
  the transport's own copies of request and response bytes, the
  `Authorization` header for introspection (Basic) and UserInfo (Bearer), which
  `net/http` carries only as a string, and the package's own copy of the
  response (wiped once the tokens are sealed out of it).
- **JWT parse boundary.** golang-jwt parses only from a `string`, so a token
  validated as a JWT (`ValidateToken`, `ValidateIDToken`) is copied into one
  for the parse.
- **`pkg/api` adapter.** `Authenticator.Authenticate(ctx, username string,
  token enclave.ByteAccess)` borrows the bearer token `api.LoginRequest`
  carries in an enclave and validates it with `ValidateToken`; no string
  boundary remains ([#48]).

Every site is listed in the
[credential residue register](security/credential-residues.md) and gated by
CI.

[#3]: https://github.com/jeremyhahn/go-auth/issues/3
[#47]: https://github.com/jeremyhahn/go-auth/issues/47
[#48]: https://github.com/jeremyhahn/go-auth/issues/48

## Provider Configuration

The presets give the endpoints and the issuer that the providers publish in
their discovery documents. GitHub publishes none for its OAuth apps; its values
are fixed.

| Preset | `IntrospectionURL()` | `Issuer()` |
|---|---|---|
| `Google` | none | `https://accounts.google.com` |
| `Microsoft` | none | none: each tenant has its own |
| `MicrosoftTenant` | none | `https://login.microsoftonline.com/<tenant ID>/v2.0` |
| `GitHub` | none | `https://github.com` |
| `Okta` | `https://<domain>/oauth2/v1/introspect` | `https://<domain>` |
| `Auth0` | none | `https://<domain>/` |
| `Keycloak` | `<base URL>/realms/<realm>/protocol/openid-connect/token/introspect` | `<base URL>/realms/<realm>` |

"None" is an empty string. The authenticator introspects only at
`Validation.IntrospectionURL`; for Okta and Keycloak, set it to
`provider.IntrospectionURL()`.

### The issuer default

An empty `Validation.Issuer` defaults to `provider.Issuer()`; a value you set
is never changed. When the provider has no issuer and you set none, the field
stays empty and `iss` is not compared. Otherwise the issuer is checked as
follows:

- JWT validation and ID tokens refuse a token whose `iss` is another issuer or
  is missing.
- An introspection reply is refused only when it supplies another `iss` (`""`
  and `null` included). An active reply without `iss` is accepted, because RFC
  7662 makes the member optional. This holds also for the reply that hybrid
  validation falls back to: with `ValidationHybrid` and an
  `IntrospectionURL`, a JWT that fails validation, also for its issuer, is
  sent to introspection.

To require the issuer in every reply, put `"iss"` in
`Validation.RequiredClaims`, or use `ValidationJWT`. If your tokens carry
another issuer, set `Validation.Issuer` to the issuer they carry.

### Google

```go
provider := oauth.Google()
```

### Microsoft Azure AD

For the users of one tenant, pass the tenant's ID:

```go
provider := oauth.MicrosoftTenant("9188040d-6c67-4c5b-b112-36a304b66dad")
```

The argument is the ID (a GUID), not a domain name: the issuer in a token
carries the ID. It is used as it is given. Its issuer is the default of
`Validation.Issuer`; [the issuer default](#the-issuer-default) says which
tokens of other tenants that refuses.

Access tokens of version 1.0 carry another issuer,
`https://sts.windows.net/<tenant ID>/`. To validate those, set
`Validation.Issuer` to it.

`Microsoft` has the endpoints shared by all tenants:

```go
provider := oauth.Microsoft()
```

It has no issuer, because a token carries the issuer of the tenant that issued
it. With OIDC discovery on, `NewAuthenticator` returns
`ErrInvalidConfiguration` unless `Validation.Issuer` is set.

### GitHub

```go
provider := oauth.GitHub()
```

### Okta

```go
provider := oauth.Okta("dev-12345.okta.com")
```

This is the org authorization server, whose issuer is `https://<domain>`. For a
custom authorization server (`https://<domain>/oauth2/<server ID>`, `default`
included), use [`CustomProvider`](#custom-providers).

### Auth0

```go
provider := oauth.Auth0("myapp.us.auth0.com")
```

### Keycloak

```go
provider := oauth.Keycloak("https://keycloak.example.com", "master")
```

### Custom Providers

Define a custom OAuth provider:

```go
provider, err := oauth.CustomProvider(oauth.ProviderConfig{
    ProviderName:          "custom",
    AuthEndpoint:          "https://provider.com/oauth/authorize",
    TokenEndpoint:         "https://provider.com/oauth/token",
    JWKSEndpoint:          "https://provider.com/oauth/jwks",
    IntrospectionEndpoint: "https://provider.com/oauth/introspect",
    IssuerURL:             "https://provider.com",
})

config := &oauth.Config{
    Provider: provider,
    ClientID: "client-id",
    Flow:     oauth.FlowTokenValidation,
    Validation: oauth.TokenValidationConfig{
        Method:  oauth.ValidationJWT,
        JWKSURL: provider.JWKSURL(),
    },
}
```

## Validation Methods

### JWT Validation (Local)

Fast local validation using JWKS:

```go
Validation: oauth.TokenValidationConfig{
    Method:  oauth.ValidationJWT,
    JWKSURL: "https://provider.com/jwks",
}
```

`exp` and `nbf` are compared with the clock when the token carries them, with
`Validation.ClockSkew` as the tolerance. A token whose `exp` is further in the
past returns `ErrExpiredToken`; one whose `nbf` is further in the future
returns `ErrInvalidToken`. A token without `exp` is accepted unless
`RequiredClaims` lists it.

`ValidateIDToken` applies the same tolerance to `exp`, `nbf` and `iat` of an ID
token. A token that cannot be parsed, a bad signature, a refused standard claim
(`iss`, `aud`, `azp`) and a refused time claim (`exp`, `nbf`, `iat`) return an
error that matches `ErrOIDCInvalidIDToken`; that of an expired token matches
`ErrExpiredToken` too. With `OIDC.MaxAge` above 0 the ID token must also carry
`auth_time`: without it the error is `ErrOIDCInvalidIDToken` as well.

These errors are returned on their own and do not match
`ErrOIDCInvalidIDToken`:

- nonce: `ErrOIDCInvalidNonce`, and from the nonce store also
  `ErrOIDCNonceNotFound` or `ErrOIDCNonceExpired`
- `at_hash`: `ErrOIDCInvalidAtHash`
- `acr`: `ErrOIDCInvalidACR`
- an authentication older than `MaxAge` plus the tolerance:
  `ErrOIDCAuthTimeTooOld`
- `ErrOIDCNotEnabled`, `ErrOIDCMissingIDToken` and `ErrOIDCDiscoveryFailed`,
  before the token is checked

### Introspection (Remote)

Remote validation via OAuth introspection endpoint:

```go
Validation: oauth.TokenValidationConfig{
    Method:           oauth.ValidationIntrospection,
    IntrospectionURL: "https://provider.com/introspect",
}
```

The provider's `"active": true` is not enough: `exp` and `nbf` of the reply are
compared with the clock too, with `Validation.ClockSkew` as the tolerance. An
expired reply returns `ErrExpiredToken` and one that is not yet valid
`ErrInvalidToken`; the text names status 200, and neither matches
`ErrIntrospectionFailed`. Both members are optional (RFC 7662), so a reply
without them is accepted, and `null` counts as absent; an `exp` of 0 is an
expired one. Add `exp` to `RequiredClaims` to refuse a reply without it.

### Hybrid Validation

Try JWT first, fallback to introspection. A JWT that fails validation, also
for its issuer, goes to introspection, and a reply without `iss` is accepted;
see [the issuer default](#the-issuer-default).

```go
Validation: oauth.TokenValidationConfig{
    Method:           oauth.ValidationHybrid,
    JWKSURL:          "https://provider.com/jwks",
    IntrospectionURL: "https://provider.com/introspect",
}
```

A JWT that is refused locally, an expired one included, goes to introspection
when `IntrospectionURL` is set. The reply then decides, by its own `exp` and
`nbf` and with the errors of introspection. Without an `IntrospectionURL` the
error of the JWT is returned.

## Token Caching

Enable in-memory caching to reduce latency and provider load. Validated claims
are held JSON-encoded in an enclave, keyed by the token's SHA-256 fingerprint
(never the token), and destroyed on eviction, expiry, overwrite, `ClearCache`
and `Close`:

```go
Cache: oauth.CacheConfig{
    Enabled: true,
    MaxSize: 1000,              // LRU eviction after 1000 tokens
    TTL:     5 * time.Minute,   // Cache for 5 minutes
}
```

Clear cache manually:

```go
auth.ClearCache()
```

## Integration with go-auth API

Use OAuth with the api package:

```go
import (
    "github.com/jeremyhahn/go-auth/pkg/api"
    "github.com/jeremyhahn/go-auth/pkg/oauth"
)

oauthAuth, _ := oauth.NewAuthenticator(config)
defer oauthAuth.Close()

service, _ := api.NewService(api.Config{
    Backends: []api.Backend{
        {Name: api.BackendOAuth, Handler: api.OAuth(oauthAuth)},
    },
})

// The bearer token goes in the Password field, as an enclave. Login takes
// ownership of the request's enclaves and destroys them when the attempt
// completes, so hand it a copy rather than an enclave a Token still owns.
err := service.Login(ctx, api.LoginRequest{
    Backend:  api.BackendOAuth,
    Username: "oauth-user", // required by Login, ignored by OAuth
    Password: bearer,       // enclave.ByteAccess holding the token
})
```

## Configuration Options

### Required Configuration

- `Provider`: OAuth provider (pre-configured or custom)
- `ClientID`: OAuth client identifier
- `Flow`: OAuth flow type

### Flow-Specific Requirements

**FlowTokenValidation:**
- `Validation.JWKSURL` (required for `ValidationJWT` and `ValidationHybrid`)
- `Validation.IntrospectionURL` and a live `ClientSecret` (required for `ValidationIntrospection`)
- A live `ClientSecret` for `ValidationHybrid` with an `IntrospectionURL`. `NewAuthenticator` does not check this one: without the secret the fallback fails with `ErrCredentialUnavailable`

**FlowClientCredentials:**
- `ClientSecret` (a live `enclave.ByteAccess`)
- A provider with a token endpoint

**FlowPassword:**
- `ClientSecret` (a live `enclave.ByteAccess`)
- A provider with a token endpoint

**FlowAuthorizationCode:**
- `ClientSecret` (optional for public clients; nil for none)
- `RedirectURL`
- A provider with a token endpoint and an authorization endpoint without a fragment

**Any flow with `OIDC.Enabled`:**
- `Validation.Method`: every flow other than `FlowTokenValidation` must set it, or `NewAuthenticator` returns `ErrInvalidConfiguration`. `ValidateIDToken` checks signatures with the keys from `Validation.JWKSURL`, so it needs `ValidationJWT` or `ValidationHybrid` and that URL
- An issuer, from `Validation.Issuer` or the provider, unless `OIDC.SkipDiscovery` is set. `OIDC.Discovery` is then required instead

### Optional Configuration

- `Scopes`: OAuth scopes to request
- `Timeout`: HTTP client timeout (default: 30s)
- `TLSConfig`: Custom TLS configuration
- `InsecureSkipVerify`: Disable TLS verification (not recommended)
- `Validation.Issuer`: Expected token issuer (default: `Provider.Issuer()`; empty when the provider has none, and then `iss` is not compared)
- `Validation.Audience`: Expected token audience
- `Validation.ClockSkew`: Tolerance for every comparison of a token's times with the clock: JWT, ID token, introspection reply and cached token (default: 60s, in every flow)
- `Validation.RequiredClaims`: Claims that must be present
- `OIDC.MaxAge`: Maximum age of the authentication in seconds, sent as `max_age`; above 0 the ID token must carry `auth_time` (default: 0, no limit)

### Configuration Defaults

- Timeout: 30 seconds
- Clock Skew: 60 seconds
- Cache MaxSize: 1000
- Cache TTL: 5 minutes
- Validation Method: Hybrid for `FlowTokenValidation` (which requires `Validation.JWKSURL`; `IntrospectionURL` is optional). Every other flow has no default: with `OIDC.Enabled`, `NewAuthenticator` returns `ErrInvalidConfiguration` when `Validation.Method` is empty

## Error Handling

Common errors:

```go
claims, err := auth.ValidateToken(ctx, bearer)
if err != nil {
    switch {
    case errors.Is(err, oauth.ErrMissingToken):
        // No token provided, or the enclave was nil or destroyed
    case errors.Is(err, oauth.ErrInvalidToken):
        // Token is invalid or malformed
    case errors.Is(err, oauth.ErrExpiredToken):
        // Token has expired
    case errors.Is(err, oauth.ErrInvalidClaims):
        // A claim named in RequiredClaims is missing
    case errors.Is(err, oauth.ErrInvalidConfiguration):
        // Configuration error
    case errors.Is(err, enclave.ErrLockedMemoryUnavailable):
        // The process could not lock memory for a credential; fail closed
    case errors.Is(err, oauth.ErrIntrospectionFailed):
        // The provider refused, answered badly or could not be reached:
        // this says nothing about the token
    default:
        // Other error
    }
}
```

Match errors with `errors.Is`, not by their text. One error can match several
of the values below.

### Retries and timeouts

This applies to requests to the token, introspection, UserInfo and discovery
endpoints:

- A request is tried up to three times when the connection fails or the reply
  has status 429 or 500 to 599. A failed connection is one that is refused or
  broken, a host name that cannot be resolved, a timeout or a TLS failure.
- Nothing else is retried: no other status, no reply that is not valid HTTP,
  and no reply that breaks off while its body is read.
- A retry sends the whole request again. A provider that failed after it
  handled the first attempt can then refuse a single-use value, such as an
  authorization code.
- `Config.Timeout` limits all attempts of a request together, with the waits
  between them. `OIDC.UserInfo.Timeout` limits a UserInfo request as well.
- When the context ends, there is no further attempt. The error matches
  `context.Canceled` or `context.DeadlineExceeded`, also when the context ends
  while a reply is read. An expired `Config.Timeout` matches
  `context.DeadlineExceeded` too; check `ctx.Err()` to tell the two apart.

The JWKS key set is fetched separately, and these rules do not apply to it.
`NewAuthenticator` does not fail when the JWKS endpoint cannot be reached: the
failure is logged through `log/slog`, and until the keys are loaded a JWT fails
with `ErrInvalidToken`.

### What an error says about a reply

An error built from a reply of one of these endpoints contains:

- the HTTP status, 200 included. When a later attempt fails in the network,
  the error still names the status of the last reply;
- the reply's `error` code, but only when it is a registered OAuth or OpenID
  Connect code or a known code of a preset provider. For any other value the
  text says only that the code is unrecognized.

`error_description` and other text of the reply never appear in the error. To
see them, look in the provider's logs.

A reply longer than 1 MiB is refused with the error of the operation, such as
`ErrTokenExchangeFailed`. So is a reply with status 200 that cannot be decoded.

### Token and flow errors

| Error | When it comes |
|---|---|
| `ErrMissingToken` | The token to validate is nil, destroyed or blank, or `GetIdentityClaims` got a nil `Token` |
| `ErrInvalidToken` | The JWT is malformed or its signature or key is not accepted, the JWT or the introspection reply is not yet valid or has the wrong issuer or audience, or an introspection reply with status 200 has `active: false`, also beside an `error` member, or has neither `active` nor an `error` member. An ID token refused for one of the JWT reasons can match it beside `ErrOIDCInvalidIDToken` |
| `ErrExpiredToken` | The JWT or the introspection reply has expired. An expired ID token matches it beside `ErrOIDCInvalidIDToken` |
| `ErrInvalidClaims` | A claim named in `Validation.RequiredClaims` is missing. For an ID token it comes with `ErrOIDCInvalidIDToken` |
| `ErrIntrospectionFailed` | The introspection request failed, or its reply has a status other than 200, has an `error` member without `active: false`, or cannot be read or decoded. This says nothing about the token. An `error` of `null` or `""` counts as absent |
| `ErrJWKSFetchFailed` | `NewAuthenticator` could not set up the key set, or a JWT was validated after `Close`. The key set is set up only for `ValidationJWT` and `ValidationHybrid`. It fails in every flow when `Validation.JWKSURL` cannot be parsed as a URL, and in every flow other than `FlowTokenValidation` when it is empty, with or without `OIDC.Enabled`. With `FlowTokenValidation` an empty or blank URL returns `ErrInvalidConfiguration` instead. For an ID token it comes with `ErrOIDCInvalidIDToken`, also when the method is `ValidationIntrospection` |
| `ErrTokenExchangeFailed` | A client credentials, password, authorization code or refresh request failed, a required argument is missing, or the reply is an error, cannot be used or has no access token |
| `ErrMalformedTokenResponse` | A token in the token endpoint's reply is not a JSON string; comes with `ErrTokenExchangeFailed` |
| `ErrVerifierConsumed` | The PKCE verifier is nil, already used or destroyed; comes with `ErrTokenExchangeFailed` |
| `ErrInvalidConfiguration` | `NewAuthenticator` or `CustomProvider` refused its configuration, `additionalParams` sets a reserved parameter, `NewVerifier` refused its value, `BuildAuthURLPKCE` could not create the verifier, or the method needs a setting that is missing, such as `RefreshToken` with `FlowTokenValidation` |
| `ErrFlowNotSupported` | `Config.Flow` is unknown, or the method belongs to another flow than the configured one |
| `ErrCredentialUnavailable` | An enclave that a request needs is nil or destroyed, such as the client secret after `Close`; comes with the error of the operation |
| `ErrCredentialChanged` | An enclave changed size while a request was built from it. This is a defect, not something to handle |
| `ErrCacheClosed` | `Close` ran while `ValidateToken` or `GetUserInfo` was in progress, or before `GetUserInfo`, so the result could not be cached |

`ErrProviderNotSupported` and `ErrRequestBodyReleased` are exported, but no
function of the package returns them to a caller.

### OpenID Connect errors

| Error | When it comes |
|---|---|
| `ErrOIDCNotEnabled` | An OpenID Connect method was called without `OIDC.Enabled`, or `GetUserInfo` without `OIDC.UserInfo.Enabled` |
| `ErrOIDCDiscoveryFailed` | The discovery document could not be fetched or decoded, or the reply has status 200 and an `error` member |
| `ErrOIDCInvalidDiscovery` | The discovery document lacks a required member. `ValidateIDToken` returns it with `ErrOIDCDiscoveryFailed` |
| `ErrOIDCMissingIDToken` | The ID token is nil, destroyed or blank, or `GetIdentityClaims` got a token without one while `OIDC.RequireIDToken` is on |
| `ErrOIDCInvalidIDToken` | The ID token is malformed, expired, not yet valid or issued in the future, its signature is not accepted or cannot be checked, its issuer, audience or `azp` is wrong, a claim named in `Validation.RequiredClaims` is missing, or it has no `auth_time` while `OIDC.MaxAge` is above 0 |
| `ErrOIDCInvalidNonce` | The nonce is missing on one side or does not match the ID token |
| `ErrOIDCNonceNotFound` | The nonce did not come from this authenticator's `GenerateNonce`, was already used, or was removed after it expired |
| `ErrOIDCNonceExpired` | The nonce is older than `OIDC.NonceLifetime` |
| `ErrOIDCNonceStoreClosed` | `GenerateNonce` was called after `Close` while `OIDC.ValidateNonce` is on |
| `ErrOIDCInvalidAtHash` | The `at_hash` claim does not match the access token, or could not be checked |
| `ErrOIDCUnsupportedAtHashAlgorithm` | The ID token's algorithm has no hash for `at_hash`; comes with `ErrOIDCInvalidAtHash`. Every algorithm the package accepts has one, so no method returns this error today |
| `ErrOIDCAuthTimeTooOld` | The user's last login, the `auth_time` claim, is longer ago than `OIDC.MaxAge` plus the tolerance `Validation.ClockSkew` |
| `ErrOIDCInvalidACR` | `OIDC.RequireACR` is on and the `acr` claim is not one of `OIDC.ACRValues` |
| `ErrOIDCUserInfoFailed` | The access token is nil or destroyed, no UserInfo endpoint is known, the UserInfo request failed, the reply has status 200 and an `error` member, or the result could not be cached |
| `ErrOIDCInvalidUserInfo` | The UserInfo reply has status 200 but could not be read or decoded, is too long, or has no `sub` |

A discovery document is cached for `OIDC.DiscoveryCacheTTL` (default: 24
hours). When it has expired and the new fetch fails because the connection
failed or the provider replied with a 5xx, the expired document is used and
there is no error. A 429, another 4xx, an invalid document and an ended context
reach the caller. `RefreshDiscovery` always returns the error.

`GetIdentityClaims` does not return an error of the UserInfo request: it goes on
without those claims. Without an ID token the result then has no `Subject`, so
check it.

## Security Best Practices

1. **Always use TLS in production** - Give every endpoint an `https` URL; certificates are verified by default
2. **Use PKCE for authorization code flow** - Prevents code interception; take the verifier from `BuildAuthURLPKCE`, which keeps it in protected memory
3. **Validate issuer and audience claims** - Prevents token misuse
4. **Set appropriate clock skew** - Accounts for time drift (default: 60s)
5. **Never log secrets or tokens** - Prevents credential leakage; copy one out of its enclave only inside `WithBytes`, and never retain the copy
6. **Use state parameter** - Prevents CSRF attacks in auth code flow
7. **Rotate client secrets regularly** - Limits exposure window
8. **Enable caching judiciously** - Balance security and performance

### Security Checklist

- [ ] Use TLS in production (`https` endpoint URLs; certificates are verified by default)
- [ ] Validate issuer claim
- [ ] Validate audience claim
- [ ] Use PKCE for authorization code flow (`BuildAuthURLPKCE` / `ExchangeAuthorizationCodePKCE`)
- [ ] Set appropriate clock skew tolerance
- [ ] Never log tokens or secrets
- [ ] Use state parameter for CSRF protection
- [ ] Enable caching for performance
- [ ] Set proper timeout values
- [ ] Close authenticator when done (destroys the client secret and the caches)
- [ ] `Destroy` every `Token` when done

## Thread Safety

The `Authenticator` is thread-safe and can be used concurrently across multiple goroutines. It is immutable after construction.

```go
auth, _ := oauth.NewAuthenticator(config)
defer auth.Close()

// Safe to use from multiple goroutines
go func() {
    claims, _ := auth.ValidateToken(ctx, bearer1)
}()

go func() {
    claims, _ := auth.ValidateToken(ctx, bearer2)
}()
```

## Resource Cleanup

Always close the authenticator to release resources:

```go
auth, err := oauth.NewAuthenticator(config)
if err != nil {
    return err
}
defer auth.Close() // Releases JWKS and cache resources; destroys the client secret
```

Do not use an authenticator after `Close`; create a new one. These calls fail:

- A request that needs the client secret fails with `ErrCredentialUnavailable`.
- `ValidateToken` with `ValidationJWT` fails with `ErrJWKSFetchFailed`.
- `GenerateNonce` fails with `ErrOIDCNonceStoreClosed` when `OIDC.ValidateNonce`
  is on.

Not every call fails. Without a configured client secret, code exchanges and
refreshes are still sent after `Close`. Do not rely on this.

`Close` does not destroy a `Token`, a `Verifier` or an enclave the caller lent.
Destroy those yourself.

## Performance Considerations

- **JWT validation** is faster than introspection (local vs remote)
- **Caching** significantly reduces latency for repeated validations
- **Hybrid validation** provides best balance of speed and reliability
- **Connection pooling** is enabled by default (100 max idle connections)
- **Retry logic** handles transient failures (3 attempts with exponential backoff; see [Retries and timeouts](#retries-and-timeouts))

## Testing

Run unit tests:

```bash
cd pkg/oauth
make test
```

Run integration tests (requires Docker):

```bash
cd pkg/oauth
make integration-test
```

Check coverage:

```bash
cd pkg/oauth
make coverage
```
