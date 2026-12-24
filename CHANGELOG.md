# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/) with `-alpha` pre-releases.

## [Unreleased]

### Fixed

- Docs: no doc comment or guide now says a nil `enclave.ByteAccess` is safe
  to call ([#101]). `(*Token).AccessToken`, `RefreshToken` and `IDToken` warn
  that a nil result must be nil-checked before a method call; the
  `docs/yubikey.md` `HasYubiKey` snippet checks an absent OTP for nil;
  `tpm2.TPMSession.Unseal` (and the `docs/tpm2.md` example) require an untyped
  nil, never a typed-nil pointer; `GetIdentityClaims` and `MergeIdentityClaims`
  document that without an ID token the subject comes from UserInfo and
  `Issuer`, `IssuedAt` and `ExpiresAt` stay zero. Tests pin the
  `internal/credential` helpers on a nil enclave and `Freeze`'s
  `*CapabilityError` branch. No behaviour or signature changes.

[#101]: https://github.com/jeremyhahn/go-auth/issues/101

## [0.5.3-alpha] - 2026-12-06

### Changed

- **BREAKING** credential-memory: Every exported credential parameter, field
  and result is now the `enclave.ByteAccess` interface instead of the concrete
  memory-enclave pointer; no names, methods or parameters are added, removed or
  renamed. In `pkg/oauth` this changes `(*Authenticator).ValidateToken`,
  `AuthenticatePassword`, `RefreshToken`, `Authenticate`, `ValidateIDToken` and
  `GetUserInfo`; `Config.ClientSecret`; `(*Token).AccessToken`, `RefreshToken`
  and `IDToken`; and `NewVerifier`. ([#98](../../issues/98))
- **BREAKING** credential-memory: Construct enclaves with `enclave.NewMemory`,
  `NewMemoryCopy` or `NewMemorySized`; fill a sized enclave inside `WithBytes`,
  then freeze it (`enclave.As` to `Freezer`). Any method call on a nil
  `enclave.ByteAccess` panics. ([#98](../../issues/98))
- **dependencies**: go-enclave moves to `v0.12.0-alpha` and Go to 1.27.4
  (GO-2026-6859). ([#98](../../issues/98))

### Fixed

- **oauth**: `(*Authenticator).GetIdentityClaims` no longer panics on a token
  response without `id_token`: it returns `ErrOIDCMissingIDToken` when the ID
  token is required, and otherwise builds the claims from UserInfo.
  `MergeIdentityClaims` takes the subject from UserInfo when there is no ID
  token. ([#98](../../issues/98))

## [0.5.1-alpha] - 2026-10-09

No caller-facing changes.

## [0.5.0-alpha] - 2026-10-08

### Changed

- **BREAKING** credential-memory: `oauth.Token.Destroy` and
  `oauth.Verifier.Destroy` return `error`; callers that ignore the result still
  compile. `api.Service.Login`, the constructors that take ownership of a
  credential, and every `Close` now report a failed `Destroy`.
  ([#66](../../issues/66))
- **dependencies**: go-enclave moves from `v0.6.1-alpha` to `v0.8.0-alpha`,
  which changes `EqualTo` to return `(bool, error)` and drops
  `NewMemoryEnclaveFromString`, `Open`, `OpenString` and `DestroyErr`. Use
  `NewMemoryEnclave([]byte(s))`, a copy taken inside `WithBytes`, and
  `Destroy()` instead. ([#66](../../issues/66))

## [0.4.0-alpha] - 2026-10-01

### Changed

- **BREAKING** fips: The `fips140only` build tag no longer removes
  `pkg/radius`, `pkg/tacacs`, the YubiCloud `HTTPValidator` or the
  RADIUS/TACACS+ parts of `pkg/api`; they are in every build. Build with
  `GOFIPS140=latest`, activate with `GODEBUG=fips140=only`, and handle
  `ErrFIPSUnsupported` at runtime. ([#24](../../issues/24))
- **tacacs**: `NewAuthenticator` and `Authenticate` return the new typed
  `tacacs.ErrFIPSUnsupported` when FIPS is activated, instead of panicking on
  the first login. ([#24](../../issues/24))
- **yubikey**: `NewAuthenticator` and `HTTPValidator.Validate` return the new
  typed `yubikey.ErrFIPSUnsupported` under FIPS activation when the validator is
  the YubiCloud `HTTPValidator`, passed explicitly or used by default. An
  injected `OTPValidator` for an approved service keeps working.
  ([#24](../../issues/24))
- **BREAKING** credential-memory: Every password, PIN, one-time password, shared
  secret, service-account password and API key is an `*enclave.MemoryEnclave`,
  and every plaintext-`string` credential path is removed without a deprecated
  shim. Usernames, DNs and client IDs stay `string`.
  ([#52](../../issues/52), [#7](../../issues/7))
- **BREAKING** credential-memory: `pkg/pam`, `pkg/ldap`, `pkg/radius`,
  `pkg/tacacs` and the `pkg/oauth` adapter share
  `Authenticate(ctx, username string, password *enclave.MemoryEnclave) error`.
  `pkg/pkcs11`, `pkg/tpm2`, `pkg/yubikey` and `pkg/otp` take their single
  credential as `*enclave.MemoryEnclave`. ([#52](../../issues/52))
- **BREAKING** credential-memory: Credentials passed per call are borrowed and
  never destroyed by the callee. A nil credential fails with the package's typed
  sentinel; a destroyed one fails with that sentinel joined with
  `enclave.ErrEnclaveDestroyed`. ([#52](../../issues/52))
- **BREAKING** credential-memory: `radius.NewAuthenticator`,
  `tacacs.NewAuthenticator`, `ldapauth.WithServiceAccount` and
  `yubikey.Config.APIKey` take an `*enclave.MemoryEnclave` that the
  authenticator owns and destroys, also when construction fails. The new
  `Close() error` destroys it once in-flight calls have returned, and use after
  `Close` fails with the package's new `ErrClosed`. ([#52](../../issues/52))
- **BREAKING** credential-memory: `pkg/secret` is deleted; use go-enclave.
  ([#52](../../issues/52))
- **BREAKING** service-api: `Handler.Authenticate` and `HandlerFunc` take
  `(ctx, username string, password, otp *enclave.MemoryEnclave)`, and
  `LoginRequest.Password` and `LoginRequest.OTP` are `*enclave.MemoryEnclave`.
  `Service.Login` takes ownership of both and destroys them on success, on
  failure and on every refusal (`ErrNoBackends`, `ErrMissingCredentials`,
  `ErrBackendNotFound`, a canceled context). ([#52](../../issues/52))
- **BREAKING** yubikey: `OTPValidator.Validate` is
  `Validate(ctx, clientID string, apiKey, otp *enclave.MemoryEnclave) error`.
  `ProtectedOTPValidator` and `HTTPValidator.ValidateProtected` are removed.
  ([#52](../../issues/52))
- **BREAKING** pam, pkcs11, tpm2: `pam.Session.Authenticate`,
  `pkcs11.Session.Login` and `tpm2.TPMSession.Unseal` take their credential as
  `*enclave.MemoryEnclave`. `Unseal` also returns the unsealed data in an
  `*enclave.MemoryEnclave`. ([#52](../../issues/52))
- **credential-memory**: New typed sentinels replace ad-hoc errors
  ([#52](../../issues/52)):
  - `ldapauth`: `ErrEmptyURL`, `ErrMissingCredentials`,
    `ErrServicePasswordRequired`, `ErrClosed`
  - `radius` and `tacacs`: `ErrEmptyAddress`, `ErrMissingSharedSecret`,
    `ErrMissingUsername`, `ErrMissingPassword`, `ErrClosed`
  - `pam`: `ErrEmptyServiceName`, `ErrMissingUsername`, `ErrMissingPassword`
  - `pkcs11`: `ErrNilAuthenticator`, `ErrMissingPIN`, `ErrMissingModulePath`,
    `ErrMissingTokenSelector`
  - `yubikey`: `ErrNilAuthenticator`, `ErrMissingClientID`, `ErrMissingAPIKey`,
    `ErrMissingOTP`, `ErrClosed`, `ErrResponseNonceMismatch`,
    `ErrResponseOTPMismatch`, `ErrResponseSignatureInvalid`
  - `otp`: `ErrMissingCode` (joined with `ErrInvalidCode`)
- **BREAKING** otp: The seed is an `*enclave.MemoryEnclave` in `Config.Seed`;
  `Config.Secret` and `Config.SecretKey` are removed.
  ([#50](../../issues/50), [#7](../../issues/7))
- **BREAKING** otp: `NewAuthenticator` takes ownership of `Config.Seed`, also
  when it refuses the configuration, and the new `Authenticator.Close` destroys
  it. Do not use or destroy a seed after handing it over; two authenticators
  over one key need two enclaves.
- **BREAKING** otp: `GenerateSecret`, `NewProtectedSecret` and
  `GetProvisioningURI` are removed, and `DecodeSeed` replaces
  `NewProtectedSecret`. `GenerateProtectedSecret` now returns, and
  `EncodeSecret` now takes, an `*enclave.MemoryEnclave`.
- **BREAKING** otp: The `fips140only` build tag is gone; under
  `GODEBUG=fips140=only`, `NewAuthenticator` refuses SHA-1, an omitted
  `Config.Algorithm` and seeds under 112 bits with the new typed
  `ErrFIPSUnsupported` (also matching `ErrInvalidConfig`). Outside FIPS the
  default stays SHA-1. ([#24](../../issues/24))
- **otp**: `Generate` on an HOTP authenticator without a counter returns the
  sentinel `ErrCounterRequired`.
- **BREAKING** oauth: `Config.ClientSecret` is an `*enclave.MemoryEnclave` that
  `NewAuthenticator` owns, also on error, and `Authenticator.Close` destroys.
  Requests made after `Close` fail with the new `ErrCredentialUnavailable`.
  ([#51](../../issues/51))
- **BREAKING** oauth: `Token.AccessToken`, `Token.RefreshToken` and
  `Token.IDToken` are accessor methods returning an `*enclave.MemoryEnclave` the
  `Token` owns, nil when the provider issued none. `Token.Destroy()` wipes all
  three; `TokenType`, `Expiry` and `Scopes` stay plain fields.
  ([#51](../../issues/51))
- **BREAKING** oauth: `RefreshToken`, `ValidateToken`, `AuthenticatePassword`,
  `ValidateIDToken` and `GetUserInfo` take tokens and passwords as a borrowed
  `*enclave.MemoryEnclave` and never destroy it. ([#51](../../issues/51))
- **BREAKING** oauth: The string PKCE path is removed:
  `BuildAuthURL(state, additionalParams)` and
  `ExchangeAuthorizationCode(ctx, code)` work without PKCE, which is now only
  `BuildAuthURLPKCE` and `ExchangeAuthorizationCodePKCE`. `NewVerifier` takes
  and owns an `*enclave.MemoryEnclave` instead of a `string`.
  ([#51](../../issues/51))
- **BREAKING** oauth: `TokenCache.Set` returns an `error`, and `ValidateToken`
  fails when claims cannot be cached in locked memory. Cache inserts after
  `Close` fail with the new `ErrCacheClosed`. ([#51](../../issues/51))
- **oauth**: The UserInfo cache is now bounded, evicting the least recently used
  entry. The new `UserInfoConfig.CacheMaxSize` sets the limit; `Config.Validate`
  and `DefaultOIDCConfig` default it to 1000. ([#51](../../issues/51))
- **dependencies**: `github.com/pquerna/otp`, `github.com/boombuler/barcode` and
  `golang.org/x/oauth2` are no longer dependencies of the module.
  ([#51](../../issues/51))

Migration for the `fips140only` build tag:

| Before | After |
|---|---|
| `go build -tags fips140only ./...` removed RADIUS/TACACS+ | `GOFIPS140=latest go build ./...`; constructors return `ErrFIPSUnsupported` under `GODEBUG=fips140=only` |
| `yubikey.NewAuthenticator(cfg, nil)` → `errSystemValidatorUnavailable` under the tag | → `yubikey.ErrFIPSUnsupported` under FIPS activation; the YubiCloud default is always installed |
| absence of `pkg/radius` / `pkg/tacacs` at link time | `errors.Is(err, radius.ErrFIPSUnsupported)` / `errors.Is(err, tacacs.ErrFIPSUnsupported)` at startup |

Migration for `pkg/otp`:

| Before | After |
|---|---|
| `otp.Config{Secret: base32}` | `seed, err := otp.DecodeSeed(base32)`; `otp.Config{Seed: seed}` |
| `otp.Config{SecretKey: s}` (`*secret.Secret`) | `otp.Config{Seed: seed}` (`*enclave.MemoryEnclave`) |
| `otp.GenerateSecret()` → `string` | `otp.GenerateProtectedSecret()` → `*enclave.MemoryEnclave` |
| `otp.GenerateProtectedSecret()` → `*secret.Secret` | same name → `*enclave.MemoryEnclave` |
| `otp.NewProtectedSecret(base32)` | `otp.DecodeSeed(base32)` |
| `otp.EncodeSecret(*secret.Secret)` | `otp.EncodeSecret(*enclave.MemoryEnclave)` |
| `defer key.Destroy()` after `NewAuthenticator` | `defer auth.Close()` — the authenticator owns the seed |
| `auth.GetProvisioningURI()` → `string` | `auth.ProvisioningURI()` → `(string, error)` |
| `-tags fips140only` build of `pkg/otp` (omitted algorithm → SHA-256) | no tag; activate with `GODEBUG=fips140=only`; set `Algorithm: otp.AlgorithmSHA256` or `AlgorithmSHA512`; handle `otp.ErrFIPSUnsupported` |
| `otp.Algorithm*`, `otp.TypeTOTP`, `otp.TypeHOTP` | unchanged |

Migration for `pkg/oauth`:

| Before | After |
|---|---|
| `oauth.Config{ClientSecret: cfg.ClientSecret}` | `secret, err := enclave.NewMemoryEnclaveFromString(cfg.ClientSecret)` (or `enclave.NewMemoryEnclave(b)` from a `[]byte`, which wipes `b`), then `oauth.Config{ClientSecret: secret}` — do not destroy or reuse `secret` |
| `oauth.NewAuthenticator(cfg)` | unchanged; now owns `cfg.ClientSecret`, also on error |
| `(*oauth.Authenticator).Close()` | unchanged; now also destroys the client secret and both caches |
| `auth.RefreshToken(ctx, refreshToken)` with a `string` | `auth.RefreshToken(ctx, rt)` with `rt *enclave.MemoryEnclave` — pass `tok.RefreshToken()`, or seal a stored value with `enclave.NewMemoryEnclaveFromString`; borrowed, destroy it yourself |
| `token.AccessToken` (`string`) | `token.AccessToken().WithBytes(func(b []byte) error { … })`; `OpenString()` only where a string is required |
| `token.RefreshToken` (`string`) | `token.RefreshToken()` (nil if none issued); read it inside `WithBytes` to persist it |
| `*oauth.Token` | add `defer token.Destroy()` once its credentials are used or copied out |
| `oauth.CustomProvider`, `oauth.ProviderConfig` | unchanged |
| `oauth.FlowAuthorizationCode`, `oauth.FlowClientCredentials` | unchanged |

Migration for every other credential:

| Before | After |
|---|---|
| `api.LoginRequest{Password: "pw", OTP: "123456"}` | `api.LoginRequest{Password: pw, OTP: code}` with `*enclave.MemoryEnclave`s; `Login` destroys them — build fresh ones per request |
| `api.HandlerFunc(func(ctx, user, password, otp string) error)` | `api.HandlerFunc(func(ctx context.Context, user string, password, otp *enclave.MemoryEnclave) error)` |
| `pam.(*Authenticator).Authenticate(ctx, user, "pw")` | `Authenticate(ctx, user, pw)` — `pw` borrowed |
| `pam.Session.Authenticate(ctx, password string)` | `Authenticate(ctx, password *enclave.MemoryEnclave)` |
| `ldapauth.WithServiceAccount(dn, "pw")` | `ldapauth.WithServiceAccount(dn, pw)` — the authenticator owns `pw`; `defer auth.Close()` |
| `ldapauth.WithProtectedServiceAccount(dn, *secret.Secret)` | `ldapauth.WithServiceAccount(dn, *enclave.MemoryEnclave)` |
| `ldapauth.(*Authenticator).Authenticate(ctx, user, "pw")` | `Authenticate(ctx, user, pw)` |
| `radius.NewAuthenticator(addr, "secret", opts...)` | `radius.NewAuthenticator(addr, secret, opts...)` with `secret *enclave.MemoryEnclave`, owned; `defer auth.Close()` |
| `radius.NewAuthenticatorWithSecret(addr, *secret.Secret, opts...)` | `radius.NewAuthenticator(addr, *enclave.MemoryEnclave, opts...)` |
| `radius.(*Authenticator).Authenticate(ctx, user, "pw")` | `Authenticate(ctx, user, pw)`; nil `pw` with EAP-TLS |
| `tacacs.NewAuthenticator(addr, "secret", opts...)` | `tacacs.NewAuthenticator(addr, secret, opts...)`, owned; `defer auth.Close()` |
| `tacacs.NewAuthenticatorWithSecret(addr, *secret.Secret, opts...)` | `tacacs.NewAuthenticator(addr, *enclave.MemoryEnclave, opts...)` |
| `tacacs.(*Authenticator).Authenticate(ctx, user, "pw")` | `Authenticate(ctx, user, pw)` |
| `pkcs11.(*Authenticator).Authenticate(ctx, "1234")` | `Authenticate(ctx, pin)` |
| `pkcs11.Session.Login(ctx, pin string)` | `Login(ctx, pin *enclave.MemoryEnclave)` |
| `tpm2.(*Authenticator).Authenticate(ctx, "pw")` | `Authenticate(ctx, pw)` |
| `tpm2.TPMSession.Unseal(ctx, h, password string) ([]byte, error)` | `Unseal(ctx, h, password *enclave.MemoryEnclave) (*enclave.MemoryEnclave, error)` — return `enclave.NewMemoryEnclave(rsp.OutData.Buffer)` |
| `yubikey.Config{APIKey: "key"}` / `Config{ProtectedAPIKey: *secret.Secret}` | `yubikey.Config{APIKey: key}` with `key *enclave.MemoryEnclave`, owned; `defer auth.Close()` |
| `yubikey.OTPValidator.Validate(ctx, clientID, apiKey, otp string)` | `Validate(ctx, clientID string, apiKey, otp *enclave.MemoryEnclave)` |
| `yubikey.ProtectedOTPValidator`, `HTTPValidator.ValidateProtected` | removed — `OTPValidator` / `HTTPValidator.Validate` |
| `yubikey.(*Authenticator).Authenticate(ctx, "otp")` | `Authenticate(ctx, otp)` |
| `otp.(*Authenticator).Authenticate(ctx, "123456")` | `Authenticate(ctx, code)` |
| `otp.(*Authenticator).ValidateCounter(ctx, "123456", n)` | `ValidateCounter(ctx, code, n)` |
| `oauth.(*Authenticator).Authenticate(ctx, user, token string)` | `Authenticate(ctx, user string, token *enclave.MemoryEnclave)` |
| `secret.New(b)` / `secret.NewString(s)` / `secret.NewRandom(n)` | `enclave.NewMemoryEnclave(b)` / `enclave.NewMemoryEnclaveFromString(s)` / `enclave.NewMemoryEnclaveSized(n)` filled inside `WithBytes`, then `Freeze` |
| `(*secret.Secret).Open(fn)` / `OpenString(fn)` | `(*enclave.MemoryEnclave).WithBytes(fn)` |
| `secret.Scratch(n, fn)` | `enclave.NewMemoryEnclaveSized(n)` + `WithBytes` + `Destroy` |
| `(*secret.Secret).Lock()` / `secret.Locked` | removed |
| `secret.ErrDestroyed` | `enclave.ErrEnclaveDestroyed` |

### Fixed

- **radius**: A RADIUS/TLS exchange cancelled by its caller always returns
  `context.Canceled` or the deadline error, never `io.EOF`.
  ([#57](../../issues/57))

### Security

- **credential-memory**: Passwords, PINs, shared secrets, API keys, OAuth tokens
  and cached claims are no longer held as plaintext Go strings; the places where
  a dependency still forces plaintext out of locked memory are listed in the
  [residue register](docs/credential-memory/residues.md). When locked memory is
  unavailable, calls fail with `enclave.ErrLockedMemoryUnavailable` and never
  fall back to ordinary memory.
  ([#51](../../issues/51), [#52](../../issues/52))
- **otp**: The seed stays in locked memory until `Close` wipes it, and codes are
  compared in constant time. `ProvisioningURI` and `EncodeSecret` still return
  the seed as a string, and `DecodeSeed` still takes one.
  ([#50](../../issues/50))
- **otp**: An OTP configuration can no longer make a FIPS-activated process
  panic. ([#50](../../issues/50))
- **oauth**: ID-token validation no longer fails open: `at_hash` is checked
  whenever an access token is supplied, and a destroyed access token is
  rejected. An `at_hash` that cannot be checked is rejected with
  `ErrOIDCInvalidAtHash` joined with the new
  `ErrOIDCUnsupportedAtHashAlgorithm`. ([#51](../../issues/51))
- **oauth**: `at_hash` is verified with the hash that matches the ID token's
  signing algorithm, so correct RS384, RS512, ES384 and ES512 tokens are now
  accepted and SHA-256 `at_hash` values on them are rejected.
  ([#51](../../issues/51))
- **oauth**: ID tokens are limited to the same asymmetric signing algorithms as
  access tokens; `none` and HMAC-signed ID tokens are refused.
  ([#51](../../issues/51))
- **radius**: No plaintext copy of a PAP password is made.
- **tpm2**: Unsealed material no longer reaches the garbage-collected heap
  through go-auth, and is destroyed before `Authenticate` returns.
  ([#52](../../issues/52))

## [0.3.0-alpha] - 2026-10-01

### Changed

- **BREAKING** credential-memory: `secret.Purge` and `secret.ErrOpen` are
  removed with no deprecated shim. A program that wants ordered shutdown wiping
  calls go-enclave's `WipeAll` itself.
- **dependencies**: Consumers now need Go 1.27.1, raised from 1.26.7.
  ([#30](../../issues/30), [#47](../../issues/47))
- **credential-memory**: `pkg/secret` is backed by go-enclave `v0.6.1-alpha`
  instead of memguard; its constructors, `Open`, `OpenString`, `Scratch`, `Lock`
  and `Size` are unchanged. `Open` on a `Secret` whose release failed after its
  material was wiped returns `ErrDestroyed` instead of zeroes.
  ([#25](../../issues/25), [#47](../../issues/47))
- **credential-memory**: Exhausting `RLIMIT_MEMLOCK` returns an error matching
  `enclave.ErrLockedMemoryUnavailable` instead of purging every protected buffer
  and panicking. This closes a denial of service on the login path.
  ([#25](../../issues/25))
- **dependencies**: Third-party modules move to `golang.org/x/crypto`
  `v0.57.0`, `golang.org/x/sys` `v0.48.0`, `golang.org/x/oauth2` `v0.37.0`,
  `golang.org/x/time` `v0.16.0`, `github.com/go-ldap/ldap/v3` `v3.4.14`,
  `github.com/go-asn1-ber/asn1-ber` `v1.5.8`, `github.com/Azure/go-ntlmssp`
  `v0.1.1`, `github.com/MicahParks/keyfunc/v3` `v3.8.2`,
  `github.com/MicahParks/jwkset` `v0.11.3`, `github.com/google/go-tpm-tools`
  `v0.4.10` and `github.com/stretchr/testify` `v1.12.1`.
  ([#47](../../issues/47))

### Security

- **dependencies**: The updates clear GO-2026-5543 in
  `github.com/Azure/go-ntlmssp`, and GO-2026-6354 and GO-2026-6355 in
  `golang.org/x/crypto`. govulncheck found no call path to any of them from this
  module's code. ([#47](../../issues/47))

## [0.2.0-alpha] - 2026-08-19

### Added

- **credential-memory**: `pkg/secret` holds keys, passwords, shared secrets and
  tokens in protected memory; a `secret.Secret` is readable only for the
  duration of one `Open` call. `Secret.Lock` and `secret.Locked` give a locked
  buffer that stays readable until it is destroyed.
- **credential-memory**: New entry points take a protected secret:
  `radius.NewAuthenticatorWithSecret`, `tacacs.NewAuthenticatorWithSecret`,
  `ldap.WithProtectedServiceAccount`, `yubikey.Config.ProtectedAPIKey` and the
  `yubikey.ProtectedOTPValidator` interface, which `HTTPValidator` implements.
- **otp**: `Config.SecretKey`, `NewProtectedSecret`, `GenerateProtectedSecret`,
  `EncodeSecret` and `ProvisioningURI` keep the OTP secret in protected memory.
  Codes are identical to those of the string path.
- **oauth**: `Authenticator.BuildAuthURLPKCE` and
  `Authenticator.ExchangeAuthorizationCodePKCE` carry the PKCE code verifier in
  protected memory and destroy it after the exchange.
- **oauth**: `Verifier`, `NewVerifier` and `ErrVerifierConsumed`: a `Verifier`
  is a PKCE code verifier in protected memory that can be redeemed exactly once.
  `NewVerifier` seals a verifier the application already holds.
- **fips**: The `fips140only` build tag selects the subset of the library that
  can run under `GODEBUG=fips140=only`, without the RADIUS and TACACS+ backends
  and the YubiCloud validator. Default builds keep every backend.

### Changed

- **credential-memory**: Every backend that holds a long-lived secret stores it
  in protected memory, including on the deprecated string entry points. No
  exported signature changes.
- **tacacs**: The shared secret is held in locked memory for the authenticator's
  lifetime and is not released. Construct one authenticator per server and reuse
  it.
- **otp**: In `fips140only` builds, `NewAuthenticator` rejects `AlgorithmSHA1`
  and secrets below 112 bits, and an omitted `Algorithm` defaults to SHA-256
  instead of SHA-1. Default builds are unchanged.
- **otp**: Base32 padding is optional in `Config.Secret`, matching
  `NewProtectedSecret`. A trailing group too short to encode a whole byte is
  still rejected.
- **otp**: `Config.Skew` above 10 time steps is rejected.

### Deprecated

These all still work in this release and are replaced in a later breaking
release.

| Deprecated | Replacement |
|---|---|
| `otp.Config.Secret` | `otp.Config.SecretKey` with `otp.NewProtectedSecret` |
| `otp.GenerateSecret` | `otp.GenerateProtectedSecret` (+ `otp.EncodeSecret` to enroll) |
| `otp.Authenticator.GetProvisioningURI` | `otp.Authenticator.ProvisioningURI`, which reports why it could not build one |
| `radius.NewAuthenticator` | `radius.NewAuthenticatorWithSecret` |
| `tacacs.NewAuthenticator` | `tacacs.NewAuthenticatorWithSecret` |
| `ldap.WithServiceAccount` | `ldap.WithProtectedServiceAccount` |
| `yubikey.Config.APIKey` | `yubikey.Config.ProtectedAPIKey` |
| `yubikey.OTPValidator` | `yubikey.ProtectedOTPValidator` |
| `oauth.Authenticator.BuildAuthURL` with `usePKCE` true | `oauth.Authenticator.BuildAuthURLPKCE` |
| `oauth.Authenticator.ExchangeAuthorizationCode` with a `codeVerifier` | `oauth.Authenticator.ExchangeAuthorizationCodePKCE` |

Passing `usePKCE` false, or an empty `codeVerifier`, is not deprecated.
Protected memory does not yet cover `ClientSecret` and the token cache in
`pkg/oauth`, `LoginRequest.Password` in `pkg/api`, or the `pkg/pam` cgo
boundary.

### Fixed

- **oauth**: The PKCE code verifier is now random; it was a constant, so PKCE
  added no security. `BuildAuthURL` returns an error where it previously could
  not fail. ([#13](../../issues/13))
- **oauth**: `BuildAuthURL` rejects `additionalParams` that set
  `code_challenge`, `state`, `client_id`, `redirect_uri`, `response_type` or
  `scope` with `ErrInvalidConfiguration`, instead of letting them override the
  library's values.
- **otp**: `Authenticator.Authenticate` and `ValidateCounter` honour the
  configured digest and digit count for string secrets. HOTP secrets using
  SHA-256, SHA-512, or 7 or 8 digits now validate.
- **yubikey**: In `fips140only` builds, `NewAuthenticator(cfg, nil)` fails at
  construction instead of defaulting to the YubiCloud validator.

## [0.1.1-alpha]

Released before this changelog was started; see the git history.
