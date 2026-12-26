# OAuth: engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Import path: `github.com/jeremyhahn/go-auth/pkg/oauth`. Enclave types come from
`github.com/jeremyhahn/go-enclave`.

## Exported surface

### Authenticator

```go
func NewAuthenticator(config *Config) (*Authenticator, error)

func (a *Authenticator) ValidateToken(ctx context.Context, token enclave.ByteAccess) (*TokenClaims, error)
func (a *Authenticator) Authenticate(ctx context.Context, _ string, token enclave.ByteAccess) error

func (a *Authenticator) AuthenticateClientCredentials(ctx context.Context) (*Token, error)
func (a *Authenticator) AuthenticatePassword(ctx context.Context, username string, password enclave.ByteAccess) (*Token, error)
func (a *Authenticator) RefreshToken(ctx context.Context, refreshToken enclave.ByteAccess) (*Token, error)

func (a *Authenticator) BuildAuthURL(state string, additionalParams map[string]string) (string, error)
func (a *Authenticator) BuildAuthURLPKCE(state string, additionalParams map[string]string) (authURL string, verifier *Verifier, err error)
func (a *Authenticator) ExchangeAuthorizationCode(ctx context.Context, code string) (*Token, error)
func (a *Authenticator) ExchangeAuthorizationCodePKCE(ctx context.Context, code string, verifier *Verifier) (*Token, error)

func (a *Authenticator) GenerateNonce() (string, error)
func (a *Authenticator) ValidateIDToken(ctx context.Context, idToken enclave.ByteAccess, nonce string, accessToken enclave.ByteAccess) (*IDTokenClaims, error)
func (a *Authenticator) GetUserInfo(ctx context.Context, accessToken enclave.ByteAccess) (*UserInfo, error)
func (a *Authenticator) GetIdentityClaims(ctx context.Context, token *Token, nonce string) (*IdentityClaims, error)
func (a *Authenticator) GetDiscovery(ctx context.Context) (*OIDCDiscoveryConfig, error)
func (a *Authenticator) RefreshDiscovery(ctx context.Context) error

func (a *Authenticator) ClearCache()
func (a *Authenticator) ClearUserInfoCache()
func (a *Authenticator) Close() error
```

- `Authenticate` ignores the username and calls `ValidateToken`. It fits the
  `api.OAuth` adapter.
- `RefreshToken` works with every flow except token validation, where it returns
  `ErrInvalidConfiguration`.
- The authorization code methods need `FlowAuthorizationCode`.
  `AuthenticateClientCredentials` and `AuthenticatePassword` need their own
  flow. A mismatch is `ErrFlowNotSupported`.
- `ValidateToken` and `Authenticate` work in any flow if `Validation.Method` is
  set; otherwise they return `ErrInvalidConfiguration`. The OIDC methods need
  `OIDC` enabled; otherwise they return `ErrOIDCNotEnabled`.
- `additionalParams` may not contain `client_id`, `redirect_uri`,
  `response_type`, `state`, `scope`, `code_challenge` or
  `code_challenge_method` (`ErrInvalidConfiguration`). A nonce goes in here as
  `nonce`.

### Token and Verifier

| Member | Behavior |
|---|---|
| `Token.TokenType`, `Expiry`, `Scopes` | Plain fields. `TokenType` is `Bearer` if the provider sent none |
| `Token.AccessToken()`, `RefreshToken()`, `IDToken()` | Lent enclaves; a nil interface when the provider sent none |
| `Token.Valid()`, `Expired()` | From `Expiry`. A token with no expiry is valid |
| `Token.ExpiresIn()` | Zero when expired and also when there is no expiry |
| `Token.Destroy()` | Wipes all three enclaves. Safe on a nil `*Token` |
| `NewVerifier(enclave)` | Wraps a caller's sealed verifier: 43 to 128 characters from the RFC 7636 set. Takes ownership even on error |
| `Verifier.Size()`, `Destroy()` | Length; wipe, idempotent and nil-safe |

Printing a `Token` or a `Verifier` shows no credential.

### Claims

| Type | Source |
|---|---|
| `TokenClaims` | `ValidateToken`: `Subject`, `Issuer`, `Audience`, `ExpiresAt`, `IssuedAt`, `NotBefore`, `Scopes`, `Email`, `EmailVerified`, `Name`, `Groups`, `Custom`. Methods `Valid()`, `ValidWithClockSkew(skew)` |
| `IDTokenClaims` | `ValidateIDToken`: the standard OIDC claims |
| `UserInfo` | `GetUserInfo`: the standard OIDC claims. Non-standard ones are not kept |
| `IdentityClaims` | `GetIdentityClaims`, or `MergeIdentityClaims(idToken, userInfo)`: UserInfo wins for profile fields. If its subject differs from the ID token's, the result has no profile claims. Before you rely on an email address or phone number, read it and its verified flag together from `UserInfo` or from `IDTokenClaims`. Before you use `UserInfo` directly, check that its `Subject` equals the ID token's |

Introspection does not fill `Groups` or `Custom`, and uses the response's
`username` when it has no `sub`.

#### Claims reference

ID token claims, in `IDTokenClaims` only. Times are Unix seconds, and 0 means
the claim was absent.

| Go field | JSON claim | Type | Note |
|---|---|---|---|
| `Issuer` | `iss` | `string` | Must equal the discovery document's issuer |
| `Subject` | `sub` | `string` | Also in `UserInfo` |
| `Audience` | `aud` | `[]string` | A single string becomes one element. Must contain `ClientID` |
| `ExpiresAt` | `exp` | `int64` | |
| `IssuedAt` | `iat` | `int64` | Must not be in the future |
| `NotBefore` | `nbf` | `int64` | |
| `AuthTime` | `auth_time` | `int64` | Compared with `MaxAge` |
| `Nonce` | `nonce` | `string` | Compared when `ValidateNonce` is on |
| `ACR` | `acr` | `string` | Compared with `ACRValues` when `RequireACR` is on |
| `AMR` | `amr` | `[]string` | A single string becomes one element. Not checked |
| `AZP` | `azp` | `string` | Authorized party. When present and the token has more than one audience, it must equal `ClientID` |
| `AtHash` | `at_hash` | `string` | Compared when `ValidateAtHash` is on |
| `CHash` | `c_hash` | `string` | Not checked |

Profile claims, with the same Go field in `IDTokenClaims`, `UserInfo` and
`IdentityClaims`:

| Go field | JSON claim | Type | Note |
|---|---|---|---|
| `Name` | `name` | `string` | |
| `GivenName` | `given_name` | `string` | |
| `FamilyName` | `family_name` | `string` | |
| `MiddleName` | `middle_name` | `string` | |
| `Nickname` | `nickname` | `string` | |
| `PreferredUsername` | `preferred_username` | `string` | Do not use as a key; use `Subject` |
| `Profile` | `profile` | `string` | Page URL |
| `Picture` | `picture` | `string` | Image URL |
| `Website` | `website` | `string` | |
| `Gender` | `gender` | `string` | |
| `Birthdate` | `birthdate` | `string` | Not parsed |
| `Zoneinfo` | `zoneinfo` | `string` | Not parsed |
| `Locale` | `locale` | `string` | Not parsed |
| `Email` | `email` | `string` | |
| `EmailVerified` | `email_verified` | `bool` | False also when absent |
| `PhoneNumber` | `phone_number` | `string` | |
| `PhoneNumberVerified` | `phone_number_verified` | `bool` | False also when absent |
| `Address` | `address` | `*AddressClaim` | Nil when absent |
| `UpdatedAt` | `updated_at` | `int64` | Unix seconds. `time.Time` in `IdentityClaims` |
| `Custom` | none | `map[string]interface{}` | ID token: every claim not listed here. `UserInfo`: always empty |

`AddressClaim`. Every field is a `string`, empty when absent:

| Go field | JSON claim | Type | Note |
|---|---|---|---|
| `Formatted` | `formatted` | `string` | Full address; can have several lines |
| `StreetAddress` | `street_address` | `string` | Can have several lines |
| `Locality` | `locality` | `string` | City |
| `Region` | `region` | `string` | State or province |
| `PostalCode` | `postal_code` | `string` | |
| `Country` | `country` | `string` | |

`IdentityClaims` has no JSON tags. Besides the profile claims it has:

| Go field | Source claim | Type | Note |
|---|---|---|---|
| `Subject` | `sub` | `string` | From the ID token; from UserInfo if there is no ID token |
| `Issuer` | `iss` | `string` | ID token only |
| `IssuedAt`, `ExpiresAt` | `iat`, `exp` | `time.Time` | ID token only. If the ID token lacks the claim, the value is 1 January 1970, not the zero time |
| `AuthTime` | `auth_time` | `time.Time` | ID token only. Zero time when absent |
| `ACR` | `acr` | `string` | ID token only |
| `AMR` | `amr` | `[]string` | ID token only |

- A claim of the wrong JSON type is handled differently in the two sources. In
  an ID token the field stays empty, but a wrong type for `iss` or `aud` fails
  with `ErrOIDCInvalidIDToken`. In a UserInfo response the whole call fails with
  `ErrOIDCInvalidUserInfo`.
- A UserInfo response must be plain JSON. A signed or encrypted one fails with
  the same error.
- When the UserInfo subject differs from the ID token's, `IdentityClaims` has no
  profile claims at all, not even those in the ID token. `Custom` and the fields
  in the last table are still filled.

### Providers

`Google()`, `Microsoft()`, `GitHub()`, `Okta(domain)`, `Auth0(domain)`,
`Keycloak(baseURL, realm)` and `CustomProvider(ProviderConfig) (Provider, error)`
return a `Provider` with `Name`, `AuthURL`, `TokenURL`, `JWKSURL`,
`IntrospectionURL`, `Issuer` and `UserInfoURL`.

- `ProviderConfig` fields: `ProviderName`, `AuthEndpoint`, `TokenEndpoint`,
  `JWKSEndpoint`, `IntrospectionEndpoint`, `IssuerURL`, `UserInfoEndpoint`.
  `ProviderName` and `TokenEndpoint` are always required.
- `Microsoft()` uses the `common` tenant and has no introspection URL. Its
  tokens carry the user's own tenant as issuer, so use a custom provider for a
  single tenant.
- `GitHub()` has only authorization and token URLs. Its tokens cannot be
  validated here.
- `Okta(domain)` uses the organization server, not a custom authorization server.

`HTTPClient` and `TokenCache` are exported interfaces, but `Config` has no field
to supply an implementation.

### Other types and methods

- `FlowType` and `ValidationMethod` are string types, so their values can come
  from a configuration file. Flows: `token_validation`, `client_credentials`,
  `password`, `authorization_code`. Methods: `jwt`, `introspection`, `hybrid`.
  Case matters. `NewAuthenticator` refuses an unknown flow with
  `ErrFlowNotSupported`. It refuses an unknown method with
  `ErrInvalidConfiguration` in the token validation flow only; in other flows
  the error comes from the first validation call.
- `TokenCache.Delete(key)` removes one entry and does nothing if the key is
  absent. `Clear()` removes all entries, and the cache stays usable.
  Applications reach the cache through `Authenticator.ClearCache`.
- `Verifier.String()` and `GoString()` return the fixed text
  `oauth.Verifier(redacted)`, for `%v`, `%s` and `%#v`.
- `HTTPClient.Do(req)` has the same signature as `http.Client.Do`. The built-in
  implementation passes the request to the client described in
  [HTTP behavior](#http-behavior).

## Configuration

| `Config` field | Default | Notes |
|---|---|---|
| `Provider`, `Flow`, `ClientID` | required | `ClientID` is required for every flow |
| `ClientSecret` | nil | `enclave.ByteAccess`; see the flow table |
| `Scopes`, `RedirectURL` | empty | |
| `Validation` | see below | |
| `Cache.Enabled` | false | |
| `Cache.MaxSize`, `Cache.TTL` | 1000, 5 minutes | Applied when the cache is enabled |
| `OIDC` | nil (off) | |
| `Timeout` | 30 seconds | Per request |
| `TLSConfig` | TLS 1.2 minimum | Cloned. A lower minimum is raised to 1.2 |
| `InsecureSkipVerify` | false | Disables certificate checks; tests only |

| Flow constant | Requires |
|---|---|
| `FlowTokenValidation` | what the validation method needs |
| `FlowClientCredentials`, `FlowPassword` | `ClientSecret`, provider token URL |
| `FlowAuthorizationCode` | `RedirectURL`, provider authorization and token URLs. `ClientSecret` is optional, for public clients |

| `Validation` field | Notes |
|---|---|
| `Method` | `ValidationJWT`, `ValidationIntrospection` or `ValidationHybrid`. Default hybrid, for the token validation flow only |
| `JWKSURL` | Required for JWT and hybrid. Not taken from the provider: pass `provider.JWKSURL()` |
| `IntrospectionURL` | Required for introspection, optional for hybrid. Not taken from the provider |
| `Issuer`, `Audience` | Checked on JWTs when set, not on introspection results |
| `ClockSkew` | 60 seconds, for the token validation flow only |
| `RequiredClaims` | Checked on JWTs and introspection results. Presence, not value |

- Introspection authenticates with `ClientID` and `ClientSecret`. The
  constructor requires the secret for `ValidationIntrospection`. For hybrid it
  does not, and without one every fallback fails with
  `ErrCredentialUnavailable`.
- `ClockSkew` does not extend the life of a JWT that is parsed: the parser
  applies `exp` and `nbf` with no tolerance first. A cached result is checked
  with the tolerance, so a token cached before it expires is accepted until
  `exp` plus `ClockSkew` (60 seconds by default) or the end of the cache TTL,
  whichever is first. For a strict cutoff on JWTs, leave the cache off or
  compare `claims.ExpiresAt` with the time on every request. `ClockSkew` also
  applies to the ID token's `iat` and maximum age.
- Introspection, including the hybrid fallback, relies on the provider's
  `active` answer. `exp` and `nbf` are copied to the claims, but a fresh answer
  is not compared with the time. A cached one is, with `ClockSkew`, but a cached
  result that fails is only dropped, and the provider is asked again. For a
  strict cutoff, compare `claims.ExpiresAt` and `claims.NotBefore` yourself,
  with or without the cache; each is zero when the provider did not send it.
- A JWT with no `exp` is accepted, and so is an ID token. Add `exp` to
  `RequiredClaims` to refuse it.
- `RequiredClaims` cannot check everything. `email_verified` always counts as
  present; test `TokenClaims.EmailVerified`. `groups`, `scope`,
  `scopes` and `scp` never count as present; test `Groups` and `Scopes`.

### OIDC

`DefaultOIDCConfig()` turns on `Enabled`, `ValidateNonce`, `ValidateAtHash` and
`UserInfo.Enabled`. In a hand-built `OIDCConfig` all booleans are false.

| `OIDCConfig` field | Default | Meaning |
|---|---|---|
| `DiscoveryURL` | derived from an issuer | Always set it to your provider's discovery document |
| `SkipDiscovery`, `Discovery` | false, nil | Use a fixed document instead |
| `DiscoveryCacheTTL` | 24 hours | An expired document is still used if the refetch fails, but not if the new document is incomplete |
| `ValidateNonce`, `NonceLifetime` | false, 10 minutes | Without `ValidateNonce`, `GenerateNonce` returns an empty string |
| `RequireIDToken` | false | Makes `GetIdentityClaims` refuse a response with no ID token |
| `ValidateAtHash` | false | Checked when the claim is present and an access token is passed |
| `MaxAge` | 0 (off) | Seconds. Checked only when the token has `auth_time` |
| `RequireACR`, `ACRValues` | false, empty | Authentication context |
| `UserInfo` | cache 1000 entries, 5 minutes; timeout 10 seconds | |

`ValidateIDToken` uses the token validator, so outside the token validation flow
`Validation.Method` must be set explicitly to `ValidationJWT` or
`ValidationHybrid`, with `JWKSURL`. With no method set there is no validator and
the call panics. `Validation.Issuer`, `Audience` and `RequiredClaims` apply to ID
tokens too.

#### Discovery document

`OIDCDiscoveryConfig` is the provider's discovery document. `GetDiscovery`
returns it. The pointer is shared with the authenticator, so do not change it.

| Field | JSON name | `Validate` | Used by the library |
|---|---|---|---|
| `Issuer` | `issuer` | required | Yes. An ID token's `iss` must equal it exactly |
| `UserInfoEndpoint` | `userinfo_endpoint` | not checked | Yes, when the provider's `UserInfoURL()` is empty |
| `AuthorizationEndpoint` | `authorization_endpoint` | required | No. The provider's `AuthURL()` is used |
| `TokenEndpoint` | `token_endpoint` | required | No. The provider's `TokenURL()` is used |
| `JWKSUri` | `jwks_uri` | required | No. `Validation.JWKSURL` is used |
| `ResponseTypesSupported` | `response_types_supported` | at least one | No |
| `SubjectTypesSupported` | `subject_types_supported` | at least one | No |
| `IDTokenSigningAlgValuesSupported` | `id_token_signing_alg_values_supported` | at least one | No. The accepted algorithms are fixed in the library |
| `FetchedAt` | none | not checked | Yes, by `Expired`. Set when the document is fetched |

The remaining fields are for the caller to inspect. `Validate` does not check
them and the library does not use them:

| Type | Fields |
|---|---|
| `string` | `RegistrationEndpoint`, `IntrospectionEndpoint`, `RevocationEndpoint`, `EndSessionEndpoint` |
| `[]string` | `ScopesSupported`, `ResponseModesSupported`, `GrantTypesSupported`, `ACRValuesSupported`, `ClaimsSupported`, `CodeChallengeMethodsSupported`, `TokenEndpointAuthMethodsSupported` |
| `[]string` | `IDTokenEncryptionAlgValuesSupported`, `IDTokenEncryptionEncValuesSupported`, `UserInfoSigningAlgValuesSupported`, `UserInfoEncryptionAlgValuesSupported`, `UserInfoEncryptionEncValuesSupported` |

- `Validate()` returns `ErrOIDCInvalidDiscovery` for a missing field, without
  naming it, and `ErrOIDCDiscoveryFailed` for a nil document. It checks presence
  only, not that a value is a URL.
- `Expired(ttl)` is true for a nil document, for a zero `FetchedAt`, and when
  the document is older than `ttl`. The library calls it with
  `DiscoveryCacheTTL`, and only on documents that it fetched.

#### Manual discovery

Set `SkipDiscovery` and supply `Discovery` when the provider has no discovery
document or it cannot be reached:

```go
oidc := oauth.DefaultOIDCConfig()
oidc.SkipDiscovery = true
oidc.Discovery = &oauth.OIDCDiscoveryConfig{
    Issuer:           "https://sso.example.com",
    UserInfoEndpoint: "https://sso.example.com/oauth/userinfo",
}
```

- These are the only two fields the library uses here. `UserInfoEndpoint` is
  needed only if the provider has no UserInfo URL.
- `NewAuthenticator` refuses a nil `Discovery` with `ErrInvalidConfiguration`,
  but does not call `Validate`. With an empty `Issuer`, every ID token fails
  with `ErrOIDCInvalidIDToken`. To check a full document, call `Validate`
  yourself.
- The document never expires, so `FetchedAt` and `DiscoveryCacheTTL` have no
  effect.
- Do not call `RefreshDiscovery` in this mode. It still sends a request, and
  its result is never used.
- With `SkipDiscovery` false, `Discovery` is ignored. The library does not store
  the fetched document there; use `GetDiscovery`.

#### UserInfo settings

The library uses every `UserInfoConfig` field. When OIDC is enabled, a zero or
negative number is replaced by the default.

| Field | Default | Meaning |
|---|---|---|
| `Enabled` | false; true in `DefaultOIDCConfig()` | When false, `GetUserInfo` returns `ErrOIDCNotEnabled` and `GetIdentityClaims` uses the ID token only |
| `CacheTTL` | 5 minutes | How long a response is reused for the same access token |
| `CacheMaxSize` | 1000 | Maximum number of cached responses |
| `Timeout` | 10 seconds | For the whole UserInfo call, including retries. `Config.Timeout` also applies, so the shorter one wins. A discovery fetch made first is not included |

This cache is separate from `Config.Cache` and has no off switch.
`ClearUserInfoCache` empties it.

## Invariants

- `NewAuthenticator` owns `Config.ClientSecret` on every return path; on error
  it has already destroyed it. It keeps the caller's `*Config` and fills in
  defaults, so do not reuse or change that value.
- Tokens and passwords passed as arguments are borrowed. The caller destroys them.
- The caller owns every returned `Token`.
- `ExchangeAuthorizationCodePKCE` consumes the verifier first, even if the call
  then fails.
- An `Authenticator` is safe for concurrent use until `Close`. Call `Close` once,
  after other calls have finished. With `ValidateNonce` on, a second `Close`
  panics.
- `Close` destroys the client secret and both caches. A request in flight cannot
  add an entry afterwards.
- With `ValidateNonce`, a nonce is accepted once, only by the `Authenticator`
  that generated it, and a token that carries a nonce is refused if the caller passes
  none. A caller that passes no nonce for a token without one gets no nonce check.
- `GetIdentityClaims` ignores a UserInfo failure. Without `RequireIDToken` and
  without an ID token, the result can have an empty `Subject`. Callers must
  check it.

## Caches

Both caches are bounded and evict the least recently used entry. Expired entries
are removed before a new one is allocated. If the system refuses locked memory,
the cache evicts one more entry, retries once and then fails the call. Eviction,
expiry, overwrite, clearing and `Close` all destroy the entry's enclave.

`ValidateToken` after `Close` fails with `ErrJWKSFetchFailed` (JWT, and hybrid
without an introspection URL) or `ErrIntrospectionFailed` (the others).
`ErrCacheClosed` can be returned by a call that was in progress during `Close`,
and by `GetUserInfo` called after it.

## HTTP behavior

One pooled client serves all calls except the JWKS fetch: 100 idle connections,
10 per host, proxy settings from the environment. Network errors, 5xx and 429
are tried up to three times, with waits of 100 ms and 200 ms that do not stop
early on cancellation. The request body is not rewound between attempts, so do
not rely on this for token and introspection requests. If every attempt gets
5xx or 429, the call fails with its own error, such as `ErrTokenExchangeFailed`
or `ErrIntrospectionFailed`. The text ends in "http: Handler timeout", and the
status is lost. `errors.Is` does not match `http.ErrHandlerTimeout`, or a
context error that occurs during a request.

The JWKS client is separate and does not use `Timeout`, `TLSConfig` or
`InsecureSkipVerify`. A private certificate authority for the JWKS host must be
in the system trust store. If the first fetch fails, `NewAuthenticator` still
succeeds, and local JWT validation fails with `ErrInvalidToken` until the keys
can be fetched. The failure is only logged; see [Observability](#observability).

`http://` URLs are not refused.

## Errors

Match with `errors.Is`. `ErrVerifierConsumed` is in `pkg/oauth/pkce.go`; the
others are in `pkg/oauth/errors.go`.

| Error | Meaning |
|---|---|
| `ErrMissingToken` | No token, an empty one or a destroyed one |
| `ErrInvalidToken` | Malformed or not yet valid (`nbf`), bad signature, algorithm, issuer or audience, signing key not available, or inactive at the provider |
| `ErrExpiredToken` | Expired JWT. In hybrid mode with an introspection URL, the introspection error is returned instead |
| `ErrInvalidClaims` | A required claim is missing from an access token. For an ID token the error is `ErrOIDCInvalidIDToken` |
| `ErrIntrospectionFailed` | Introspection request failed or its response cannot be read |
| `ErrJWKSFetchFailed` | Key set URL unusable, or the authenticator is closed. Not returned when the key set cannot be fetched |
| `ErrInvalidConfiguration`, `ErrFlowNotSupported` | Bad `Config` or arguments; wrong flow |
| `ErrTokenExchangeFailed` | Token endpoint refusal, a response that cannot be read, or one with no access token |
| `ErrMalformedTokenResponse` | A token in the response is not a valid JSON string. Also matches `ErrTokenExchangeFailed` |
| `ErrVerifierConsumed` | The PKCE verifier was already used or destroyed, or is nil. Also matches `ErrTokenExchangeFailed` |
| `ErrCredentialUnavailable`, `ErrCredentialChanged` | The client secret was missing or destroyed, or a credential changed while a request was built. A missing password or refresh token gives only `ErrTokenExchangeFailed`; a missing access token for `GetUserInfo` gives `ErrOIDCUserInfoFailed` |
| `ErrCacheClosed`, `ErrRequestBodyReleased` | Use after close or release |
| `ErrProviderNotSupported` | Declared, but never returned |
| `ErrOIDCNotEnabled` | OIDC, or its UserInfo part, is off |
| `ErrOIDCDiscoveryFailed`, `ErrOIDCInvalidDiscovery` | Discovery document unreachable; incomplete. For an incomplete one, `ValidateIDToken` and `GetIdentityClaims` return `ErrOIDCDiscoveryFailed`, and `GetUserInfo` returns `ErrOIDCUserInfoFailed` |
| `ErrOIDCMissingIDToken`, `ErrOIDCInvalidIDToken` | No ID token, or it failed validation. An expired one is `ErrOIDCInvalidIDToken`, not `ErrExpiredToken` |
| `ErrOIDCInvalidNonce`, `ErrOIDCNonceNotFound`, `ErrOIDCNonceExpired` | Nonce mismatch; unknown, used, or too old and already removed; too old but not yet removed |
| `ErrOIDCInvalidAtHash`, `ErrOIDCUnsupportedAtHashAlgorithm` | The access token does not belong to the ID token, or this cannot be checked |
| `ErrOIDCAuthTimeTooOld`, `ErrOIDCInvalidACR` | `MaxAge` or ACR requirement not met |
| `ErrOIDCUserInfoFailed`, `ErrOIDCInvalidUserInfo` | UserInfo request failed, or the response has no subject |

`enclave.ErrLockedMemoryUnavailable` stays matchable through the wrapping. There
is no fallback to ordinary memory.

Some errors include the provider's response body, which can repeat a secret or a
token. Do not log them or show them to users as they are; see
[Observability](#observability).

## Observability

The package has no logging calls of its own and emits no metrics. One dependency
logs: the JWKS client writes a failed key set fetch to the default `slog`
logger. `NewAuthenticator` still succeeds in that case, so this log line is the
only early sign that JWT validation will fail. To capture it, set your handler
with `slog.SetDefault` before calling `NewAuthenticator`.

Record the outcome of each call and the error that it matches, found with
`errors.Is`. Do not log the error's text. Alert on
`ErrIntrospectionFailed`, `ErrOIDCDiscoveryFailed` and
`ErrCredentialUnavailable`: they point to the provider or the configuration
rather than to the user. An unreachable key set gives `ErrInvalidToken`, the
same as a forged token, so a sudden rise in that error deserves a look too.
`GetIdentityClaims` ignores a UserInfo failure and does not report it.

Never log tokens. A `Token` or `Verifier` prints without its credential, but a
copy taken out of its enclave does not have that protection.

## Tests

| Command | Runs |
|---|---|
| `make oauth-test` | unit tests, including the mock-server tests in `pkg/oauth/integration_test.go` |
| `make oauth-integration-test` | `test/integration/oauth` against ORY Hydra; needs Docker |
| `make -C pkg/oauth coverage` | unit tests with a coverage report |

- Algorithms: `TestIDTokenParseRefusesSymmetricAndUnsignedAlgorithms`,
  `TestAtHashIsCheckedWithTheTokensAlgorithm`.
- PKCE: `TestExchangeAuthorizationCodePKCEIsSingleUseUnderConcurrency`,
  `TestVerifierHasNoPlaintextExport`, `TestBuildAuthURLRejectsReservedParams`.
- Ownership: `TestNewAuthenticatorOwnsTheClientSecret`,
  `TestNewAuthenticatorDestroysTheClientSecretOnError`,
  `TestValidateTokenBorrowsTheToken`.
- Caches: `TestLRUCacheRefusesInsertsAfterClose`,
  `TestLRUCacheFailsClosedWhenTheRetryIsRefused`,
  `TestUserInfoInFlightDuringCloseCannotOutliveIt`.

The [test setup page](../../pkg/oauth/testdata/README.md) describes the Docker
image, the test clients and how to run a single test.

### Run without Docker

You need the `hydra` command, `jq`, and Hydra running with its public endpoint
at `http://127.0.0.1:4444`, its admin endpoint at `http://127.0.0.1:4445`, and
`http://127.0.0.1:4444/` as its issuer, including the final slash.
`pkg/oauth/Dockerfile` shows the settings the image uses. From the repository
root:

```bash
bash pkg/oauth/testdata/setup-hydra.sh
source /tmp/oauth-test-env.sh

# Only the OpenID Connect tests
go test -v -tags integration ./test/integration/oauth -run TestOIDC

# Every OAuth integration test
go test -v -tags integration ./test/integration/oauth
```

Run the setup script again if Hydra restarts with in-memory storage.

### Expected skips

The tests get tokens with the client credentials grant, because Hydra does not
support the password grant and an authorization code login needs a browser. That
grant has no end user, so Hydra returns no ID token and may refuse a UserInfo
request. `TestOIDC_IDTokenValidation`, `TestOIDC_IDTokenParsing`,
`TestOIDC_ClaimsValidation` and `TestOIDC_UserInfo` then skip. The unit tests
cover ID tokens without a server.

The integration tests do not cover an authorization code login, token refresh,
the nonce of an ID token, `at_hash`, `acr` or `max_age`.
