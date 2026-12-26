# OAuth: user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Accept bearer tokens from an identity provider, get tokens for a service, or log
users in with OAuth 2.0 and OpenID Connect.

## Before you start

- `go get github.com/jeremyhahn/go-auth/pkg/oauth`
- A client registered with your provider: a client ID, usually a client secret,
  and for user login a redirect URL.
- The process must be able to lock memory. See
  [credential memory](../credential-memory/user.md#operational-requirements).

The samples use these imports:

```go
import (
    "github.com/jeremyhahn/go-auth/pkg/oauth"
    "github.com/jeremyhahn/go-enclave"
)
```

Secrets, passwords and tokens are passed in enclaves:

```go
secret, err := enclave.NewMemory([]byte(os.Getenv("OAUTH_CLIENT_SECRET")))
if err != nil {
    return err
}
```

`NewAuthenticator` takes over the client secret, so do not destroy it yourself.
You destroy everything else that you create.

## Choose a provider

| Provider | Call |
|---|---|
| Google | `oauth.Google()` |
| Microsoft, any tenant (issuer checks and ID tokens need a custom provider for your tenant) | `oauth.Microsoft()` |
| GitHub, login only | `oauth.GitHub()` |
| Okta | `oauth.Okta("example.okta.com")` |
| Auth0 | `oauth.Auth0("example.auth0.com")` |
| Keycloak | `oauth.Keycloak("https://sso.example.com", "my-realm")` |

For any other provider:

```go
provider, err := oauth.CustomProvider(oauth.ProviderConfig{
    ProviderName:          "example",
    AuthEndpoint:          "https://sso.example.com/oauth/authorize",
    TokenEndpoint:         "https://sso.example.com/oauth/token",
    JWKSEndpoint:          "https://sso.example.com/oauth/jwks",
    IntrospectionEndpoint: "https://sso.example.com/oauth/introspect",
    IssuerURL:             "https://sso.example.com",
    UserInfoEndpoint:      "https://sso.example.com/oauth/userinfo",
})
```

## Validate incoming tokens

Create the authenticator once, at startup:

```go
provider := oauth.Keycloak("https://sso.example.com", "my-realm")

auth, err := oauth.NewAuthenticator(&oauth.Config{
    Provider: provider,
    Flow:     oauth.FlowTokenValidation,
    ClientID: "my-api",
    Validation: oauth.TokenValidationConfig{
        Method:         oauth.ValidationJWT,
        JWKSURL:        provider.JWKSURL(),
        Issuer:         provider.Issuer(),
        Audience:       "my-api",
        RequiredClaims: []string{"sub", "exp"},
    },
})
if err != nil {
    return err
}
defer auth.Close()
```

Then, for each request:

```go
scheme, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
value = strings.TrimLeft(value, " ")
if !strings.EqualFold(scheme, "Bearer") || value == "" {
    return errors.New("no bearer token") // respond with 401
}
bearer, err := enclave.NewMemory([]byte(value))
if err != nil {
    return err
}
defer bearer.Destroy()

claims, err := auth.ValidateToken(r.Context(), bearer)
if err != nil {
    return err // respond with 401
}
fmt.Println(claims.Subject, claims.Scopes, claims.Groups)
```

Always set the issuer and the audience. Otherwise a token issued for another
application is accepted. If you rely on `claims.Email`, check
`claims.EmailVerified` too.

### Choose a validation method

| Method | Use it when | Also set |
|---|---|---|
| `ValidationJWT` | Tokens are JWTs. Fastest, but a revoked token works until it expires, and up to `ClockSkew` longer if it is cached | `JWKSURL` |
| `ValidationIntrospection` | Tokens are opaque, or revocation must take effect at once | `IntrospectionURL`, `ClientSecret` |
| `ValidationHybrid` | You receive both kinds. A revoked JWT is still accepted, as with `ValidationJWT` | `JWKSURL`, `IntrospectionURL`, `ClientSecret` |

With introspection, including the hybrid fallback, the provider decides whether
a token is good, and `RequiredClaims` still applies. The configured issuer and
audience apply only to JWT validation, so compare `claims.Issuer` and
`claims.Audience` yourself.

### Cache results

```go
Cache: oauth.CacheConfig{
    Enabled: true,
    MaxSize: 1000,
    TTL:     5 * time.Minute,
},
```

With introspection, a revoked token is accepted until its entry expires, so keep
the TTL as short as you need revocation to be fast. A short TTL does not help
for a token validated as a JWT: revocation is never checked for it.
`auth.ClearCache()` empties the cache. Each entry uses locked memory.

## Get a token for a service

```go
auth, err := oauth.NewAuthenticator(&oauth.Config{
    Provider:     provider,
    Flow:         oauth.FlowClientCredentials,
    ClientID:     "my-service",
    ClientSecret: secret,
    Scopes:       []string{"api.read"},
})
if err != nil {
    return err
}
defer auth.Close()

token, err := auth.AuthenticateClientCredentials(ctx)
if err != nil {
    return err
}
defer token.Destroy()
```

### Use the token

Read it only inside the callback, and do not keep the slice:

```go
err = token.AccessToken().WithBytes(func(access []byte) error {
    req.Header.Set("Authorization", "Bearer "+string(access))
    return nil
})
if err != nil {
    return err // the header is not set: do not send the request
}
```

Get a new token when `token.Expired()` is true.

## Log a user in

This is the authorization code flow with PKCE and OpenID Connect. Create the
authenticator once:

```go
provider := oauth.Keycloak("https://sso.example.com", "my-realm")

oidc := oauth.DefaultOIDCConfig()
oidc.RequireIDToken = true
oidc.DiscoveryURL = provider.Issuer() + "/.well-known/openid-configuration"

auth, err := oauth.NewAuthenticator(&oauth.Config{
    Provider:     provider,
    Flow:         oauth.FlowAuthorizationCode,
    ClientID:     "my-app",
    ClientSecret: secret, // leave out for a public client
    RedirectURL:  "https://app.example.com/callback",
    Scopes:       []string{"openid", "profile", "email"},
    Validation: oauth.TokenValidationConfig{
        Method:    oauth.ValidationJWT, // required for ID tokens
        JWKSURL:   provider.JWKSURL(),
        Issuer:    provider.Issuer(),
        ClockSkew: time.Minute,
        // Without exp here, an ID token that never expires is accepted.
        RequiredClaims: []string{"sub", "exp", "iat"},
    },
    OIDC: oidc,
})
if err != nil {
    return err
}
defer auth.Close()
```

**1. Send the user to the provider.** Use a new random `state` for each login and
bind it to the user's browser session:

```go
nonce, err := auth.GenerateNonce()
if err != nil {
    return err
}
authURL, verifier, err := auth.BuildAuthURLPKCE(state, map[string]string{"nonce": nonce})
if err != nil {
    return err
}
// Keep nonce and verifier in memory under state, then redirect to authURL.
```

The verifier cannot be serialized, and the nonce is known only to the
`Authenticator` that made it. The callback must therefore reach the same
`Authenticator` in the same process. Call `verifier.Destroy()` for logins that
are never finished.

**2. Handle the callback.** Check that `state` belongs to this browser session,
look up the nonce and verifier, and remove them:

```go
token, err := auth.ExchangeAuthorizationCodePKCE(ctx, code, verifier)
if err != nil {
    return err // start a new login; the verifier is used up
}
defer token.Destroy()

identity, err := auth.GetIdentityClaims(ctx, token, nonce)
if err != nil {
    return err
}
if identity.Subject == "" {
    return errors.New("no subject")
}
// identity.Subject identifies the user at this provider.
```

Use the subject, not an email address or phone number, to recognize a user. If
you must rely on an address or number, take it and its verified flag together
from one source. With `GetUserInfo`, first check that its `Subject` equals
`identity.Subject`. With `ValidateIDToken`, call it instead of
`GetIdentityClaims`, not after it: the nonce works only once.

For a provider without OpenID Connect, such as GitHub, leave out `OIDC` and
`Validation`. Also leave out the nonce and `GetIdentityClaims`, which return
`ErrOIDCNotEnabled`. Call the provider's own API with the access token.

### Refresh

```go
if token.RefreshToken() == nil {
    return errors.New("no refresh token") // log in again
}
next, err := auth.RefreshToken(ctx, token.RefreshToken())
if err != nil {
    return err
}
defer next.Destroy()
```

Check for nil before you use `RefreshToken()` or `IDToken()`; calling a method on
a missing one panics. If `next.RefreshToken()` is nil, the old refresh token is
usually still valid, so keep it.

## Exchange a username and password

Use this only for trusted first-party applications that cannot open a browser.
Set `Flow` to `oauth.FlowPassword` and supply a `ClientSecret`, then:

```go
defer password.Destroy() // the call only borrows it

token, err := auth.AuthenticatePassword(ctx, username, password)
if err != nil {
    return err
}
defer token.Destroy()
```

## Use it with the login service

See the [service guide](../service-api/user.md) for the service itself.

```go
defer bearer.Destroy() // also covers an early return

service, err := api.NewService(api.Config{
    Backends: []api.Backend{{Name: api.BackendOAuth, Handler: api.OAuth(auth)}},
})
if err != nil {
    return err
}

err = service.Login(ctx, api.LoginRequest{
    Backend:  api.BackendOAuth,
    Username: "oauth-user", // required, but not checked against the token
    Password: bearer,       // the bearer token
})
if err != nil {
    return err // refuse the request
}
```

`Login` destroys the enclaves in the request, so pass a copy if you still need
the token. To learn who the user is, call `ValidateToken` instead: `Login`
returns only success or failure.

## Security checklist

- Use `https://` for every URL, and leave `InsecureSkipVerify` off.
- Set the issuer and the audience.
- Use PKCE, and check `state` on every callback.
- Require `exp` in `RequiredClaims`; a JWT without it is otherwise accepted.
- Never log tokens or secrets, or keep a copy outside its enclave.
- Never log an error from this package as it is. It can contain the provider's
  response; log which error it matches instead.
- Destroy every token, and close the authenticator at shutdown.
- Rotate the client secret, and build a new authenticator with the new one.
  Give the new one its own `Config` and secret enclave: an authenticator keeps
  using the `Config` it was built from. Building it then does not affect the old
  one, which keeps the old secret. If your provider accepts both secrets for a
  time, send new logins to the new one, let the logins in progress finish on the
  old one, then close the old one and revoke the old secret. If the old secret
  may have leaked, do not wait: revoke it, close the old authenticator, and
  discard the `state` and verifier of every login in progress, so that those
  users start again.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `ErrInvalidConfiguration` at startup | The message names the missing setting, such as an empty `JWKSURL` for JWT or hybrid validation in the token validation flow. `JWKSURL` and `IntrospectionURL` are not filled in from the provider |
| `ErrJWKSFetchFailed` at startup | The key URL is malformed or, in a flow other than token validation, empty |
| `ErrJWKSFetchFailed` from `ValidateToken` | The authenticator is closed |
| `ErrInvalidToken` for good tokens | Issuer or audience differs from the token (compare trailing slashes), or the signature algorithm is not RS, ES or PS, or the signing keys could not be fetched (look for `Failed to refresh HTTP JWK Set` in the default `slog` output), or the server clock is behind |
| `ErrExpiredToken` for new tokens | The server clock is wrong. `ClockSkew` does not extend the expiry of a JWT that is not cached |
| `ErrInvalidClaims` with `groups` or `scope` required | These cannot be required; check `claims.Groups` and `claims.Scopes` |
| `ErrCredentialUnavailable` | No client secret, or it was destroyed, or the authenticator is closed |
| `ErrVerifierConsumed` | The callback was handled twice |
| `ErrOIDCNonceNotFound` | The nonce was already used, the login took longer than `NonceLifetime` (10 minutes by default), or the callback reached another process or another `Authenticator` |
| `ValidateIDToken` or `GetIdentityClaims` panics | `Validation.Method` is not set. Set it to JWT or hybrid |
| Certificate error in the log for the key URL only | A private CA must be in the system trust store; `TLSConfig` does not cover this request |
| `ErrLockedMemoryUnavailable` | Raise the locked-memory limit, or lower the cache size |

Runnable programs:
[token validation](../../examples/oauth/token_validation_example.go),
[client credentials](../../examples/oauth/client_credentials_example.go) and
[PKCE](../../examples/oauth/pkce_example.go).
