# Credential memory engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the contract every package in `pkg/` follows for credentials. The
shared helpers are in `pkg/internal/credential`. The design is in
[architecture.md](architecture.md).

## Ownership rules

Three rules, the same in every package:

1. **Constructors take ownership.** An enclave given to a constructor or put in
   a configuration struct belongs to the authenticator from that call on:
   - the shared secret of `radius.NewAuthenticator` and
     `tacacs.NewAuthenticator`;
   - the password of `WithServiceAccount` in `pkg/ldap`;
   - `yubikey.Config.APIKey`, `otp.Config.Seed` and
     `oauth.Config.ClientSecret`.

   If the constructor returns an error, it has already destroyed the enclave.
   This includes its refusals, such as an empty address or a FIPS refusal.
   If it succeeds, `Close` destroys it. Do not use or destroy the enclave
   afterwards, and give each authenticator its own.
2. **`Close` destroys.** Each owning authenticator has `Close() error`, which
   destroys what it owns. What happens to calls in flight and to later calls
   depends on the package; see [After Close](#after-close).
3. **Per-call arguments are borrowed.** The credential passed to
   `Authenticate`, `ValidateCounter`, `ValidateToken`, a session's `Login` or
   `Unseal` stays the caller's. The callee reads it inside `WithBytes` and
   never destroys it.

The one exception is the facade: **`api.Service.Login` takes ownership of
`LoginRequest.Password` and `LoginRequest.OTP`**. It destroys both when the
attempt completes: on success, on failure and on every refusal. The backends it
dispatches to borrow them for their attempt. A `Destroy` that fails is joined to
the error `Login` returns, so a login that succeeded still reports a credential
that could not be wiped. Build a fresh request per login.

OAuth adds two owned results:

- `oauth.Token` owns the enclaves of its access, refresh and ID tokens. Its
  accessors lend them, and return nil for a token that is absent. The caller
  ends them with `Token.Destroy`.
- `oauth.NewVerifier` takes ownership of the PKCE verifier it is given.
  `ExchangeAuthorizationCodePKCE` consumes and destroys the verifier; using it
  again fails with `ErrVerifierConsumed`.

## The common interface

Backends authenticate through one of two method shapes: with a username, or
without one when the credential alone identifies the user.

| Backend | Method |
|---|---|
| `pam`, `ldap`, `radius`, `tacacs` | `Authenticate(ctx, username string, password enclave.ByteAccess) error` |
| `oauth` | `Authenticate(ctx, username string, token enclave.ByteAccess) error`; the username is ignored |
| `pkcs11` | `Authenticate(ctx, pin enclave.ByteAccess) error` |
| `tpm2` | `Authenticate(ctx, password enclave.ByteAccess) error` |
| `yubikey`, `otp` | `Authenticate(ctx, otp enclave.ByteAccess) error` |

`Handler` in `pkg/api` takes `(ctx, username string, password, otp
enclave.ByteAccess)`. A YubiKey or TOTP code is a credential for as long as it
would be accepted, so it travels in an enclave too.

Injected collaborators follow the same rules: `pam.Session.Authenticate`,
`pkcs11.Session.Login`, `tpm2.TPMSession.Unseal` and `yubikey.OTPValidator`
borrow their credential arguments. `TPMSession.Unseal` returns the unsealed
data in an enclave the caller owns. Move the TPM response in with
`enclave.NewMemory`, which wipes the response buffer, and return an untyped nil
when there is no data. `tpm2.Authenticator` destroys that enclave before it
returns, on every path.

## Invariants

- Plaintext is read only inside `WithBytes`. The callback does not keep the
  slice and does not call another method on the same enclave.
- A nil enclave is checked before any method is called on it.
- A backend that needs a missing or destroyed credential refuses the call. It
  never treats one as an empty credential.
- No constructor or call falls back to ordinary memory when
  `enclave.ErrLockedMemoryUnavailable` is returned.
- Every `WithBytes` and transient-string call site in `pkg/` is in the residue
  allow list.

## Errors

A nil enclave means "not supplied" and fails with the package's typed sentinel.

| Package | Missing per-call credential | Missing owned credential |
|---|---|---|
| `pkg/ldap` | `ErrMissingCredentials` | `ErrServicePasswordRequired` |
| `pkg/radius` | `ErrMissingPassword`; not required for EAP-TLS | `ErrMissingSharedSecret` |
| `pkg/tacacs` | `ErrMissingPassword` | `ErrMissingSharedSecret` |
| `pkg/yubikey` | `ErrMissingOTP` | `ErrMissingAPIKey` |
| `pkg/otp` | `ErrMissingCode`, joined with `ErrInvalidCode` | `ErrInvalidConfig` |
| `pkg/oauth` | `ErrMissingToken` from `Authenticate` and `ValidateToken`; other calls are listed below | `ErrInvalidConfiguration`, where the client credentials flow, the password flow or introspection-only validation needs the secret |
| `pkg/pam` | `ErrMissingPassword` | none owned |
| `pkg/pkcs11` | `ErrMissingPIN` | none owned |
| `pkg/tpm2` | `ErrEmptyPassword` | none owned |

A destroyed credential fails with the same sentinel. Most packages also join
`enclave.ErrEnclaveDestroyed`, so `errors.Is` can tell a missing field from a
lifecycle bug. Do not depend on the joined error in these places, which can
return the sentinel alone:

- `ValidateToken` in `pkg/oauth`;
- the other `pkg/oauth` calls that take a credential: `AuthenticatePassword` and
  `RefreshToken` fail with `ErrTokenExchangeFailed`, `ValidateIDToken` with
  `ErrOIDCMissingIDToken`, and `GetUserInfo` with `ErrOIDCUserInfoFailed`;
- the client-secret checks of `oauth.Config`, which fail with
  `ErrInvalidConfiguration`;
- every `pkg/api` handler except LDAP, when you call it directly;
- `Service.Login` with a destroyed `OTP`, which the YubiKey handler refuses with
  `ErrMissingOTP`. `Login` itself checks only `Password`.

### After Close

| Package | `Close` waits for | A later call fails with |
|---|---|---|
| `pkg/ldap`, `pkg/radius`, `pkg/tacacs`, `pkg/yubikey` | calls in flight | `ErrClosed` |
| `pkg/otp` | borrows of the seed | an error matching `enclave.ErrEnclaveDestroyed` |
| `pkg/oauth` | borrows of the enclaves it destroys | depends on the call; see below |

In `pkg/oauth`, a request that needs the client secret fails with
`ErrCredentialUnavailable` after `Close`. Other calls fail where they first need
something `Close` released: JWT validation with `ErrJWKSFetchFailed`, and an
uncached UserInfo fetch with `ErrCacheClosed`. A client configured without a
secret can still send token requests. Finish OAuth calls before you close the
authenticator.

## Configuration

There is nothing to configure in go-auth itself. The process needs enough
`RLIMIT_MEMLOCK`; see
[Operational requirements](user.md#operational-requirements).

## Observability

This layer writes no logs and exports no metrics. Failures surface as returned
errors. An enclave formats as a redacted placeholder. The plaintext slice inside
a borrow does not, so never format or log it.

## Tests

| Command | Covers |
|---|---|
| `go test ./test/ci/` | The residue gate: `TestCredentialResidueAllowlist`, `TestCredentialResidueScannerFindsSites` |
| `go test ./pkg/internal/credential/` | The shared helpers, including `TestWithTransientStringWipesTheCopy` |
| `go test ./pkg/api/` | `TestLoginDestroysRequestCredentialsOnEveryPath`, `TestHandlersBorrow` |
| `make test` | Lint, then the backend packages, including their ownership and `Close` tests |

`make test` does not run the first three. `make test-race` runs every package
with the race detector; it needs cgo and the PAM headers.

### The residue gate

`test/ci/credential_residue_test.go` parses every non-test Go file under `pkg/`,
whatever its build tags. It lists each `WithBytes`, `credential.WithBytes` and
`credential.WithTransientString` call in a function or method body and compares
the result with
`test/ci/testdata/credential-residues.allow`. The test fails when:

- a call site is not in the list;
- a listed site is gone;
- the list uses a residue ID that has no row in the
  [register](../security/credential-residues.md).

To add a call site, add its line to the allow list. Mark it `internal` if the
plaintext stays inside the borrow or in the process's own primitive. Otherwise
give it a residue ID and describe it in the register.
