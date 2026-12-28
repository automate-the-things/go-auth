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
- Every use of `WithBytes` and `credential.WithTransientString` in the non-test
  code of `pkg/` is in the residue allow list.
- Every string that an exported function takes or returns is in a reviewed list:
  as a credential, or as a string that is not one. See
  [the residue gate](#the-residue-gate).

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
| `pkg/ldap`, `pkg/otp`, `pkg/radius`, `pkg/tacacs`, `pkg/yubikey` | calls in flight | `ErrClosed` |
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
| `go test ./test/ci/` | The residue gate: `TestCredentialResidueAllowlist` (uses and register), `TestStringCredentialList` (exported strings), and the tests of their scanners and lists |
| `go test ./pkg/internal/credential/` | The shared helpers, including `TestWithTransientStringWipesTheCopy` |
| `go test ./pkg/api/` | `TestLoginDestroysRequestCredentialsOnEveryPath`, `TestHandlersBorrow` |
| `make test` | Lint, then the backend packages, including their ownership and `Close` tests |

`make test` does not run the first three. `make test-race` runs every package
with the race detector; it needs cgo and the PAM headers.

### The residue gate

The gate is two tests in `test/ci`. Both run in CI.

| Test | Compares | With |
|---|---|---|
| `TestCredentialResidueAllowlist` | the places that read plaintext | [`credential-residues.allow`](../../test/ci/testdata/credential-residues.allow), and that list with the [register](../security/credential-residues.md) |
| `TestStringCredentialList` | the strings in the exported API | `stringCredentials` in [`string_credentials_test.go`](../../test/ci/string_credentials_test.go), and [`string-signatures.allow`](../../test/ci/testdata/string-signatures.allow) |

To run only these two:

```sh
go test -count=1 -run 'TestCredentialResidueAllowlist|TestStringCredentialList' ./test/ci/
```

A failure prints `+` for an entry that is in the code but not in the list, and
`-` for an entry that is in the list but no longer in the code.

#### Places that read plaintext

A use is any `x.WithBytes`, and `credential.WithBytes` or
`credential.WithTransientString` under any import name. It counts when it is
called and when it is passed on as a value.

Uses are listed wherever they are declared, not only in function bodies. A use
in a function or method is named after it, as `path:Func` or
`path:Type.Method`. A use in a package-level variable, constant or type is named
after that declaration.

This test reads every non-test Go file under `pkg/`, whatever its build tags.

It fails when:

- a use is not in the list, or the list has more lines for a site than the code
  has uses;
- a name could be one of the helpers and the scan cannot tell;
- the register does not match the list, as described next.

#### Register rows

The register is checked row by row. These rules are for the `file:function`
column:

- Each site with a residue ID, in the allow list or in `stringCredentials`, is
  named by exactly one row with that ID. Write it in backticks, as
  `pkg/ldap/authenticator.go:Authenticator.Authenticate`.
- A row names one site. Several sites may share a row only as a group in
  `multiSiteRegisterRows`.
- A row may also name supporting functions, if `supportingRegisterFunctions`
  lists them for that row. The row must then name all of them. They must be in
  the package of the site, and the site must use them, directly or through other
  functions of the package.
- Write a parameter with the word "argument" before it, such as: argument
  `code`. `stringCredentials` must list it for every site of the row.
- A row marked `(closed)` names no site and must be in `closedResidueRows`.
- Any other name in backticks must be in `registerNames`, or in
  `registerPackages` for a package.

These lists are in
[`credential_residue_test.go`](../../test/ci/credential_residue_test.go). An
entry in them that no longer matches the code or the register also fails.

#### Strings in the exported API

The second test lists each string that these take or return:

- exported functions, function types and variables of function type;
- exported methods of exported types and interfaces, including promoted ones;
- exported methods of an unexported type that an exported signature takes or
  returns.

A string counts at any depth of the type: in a slice, a map, a callback or a
named string type. Exported variables that hold a string, and named types and
aliases built from `string`, have entries of their own. An entry holds the
position, name and type of the value, so a change of any of them is a new entry.

The packages are type-checked once for each build in `scanBuilds`: with cgo, with
cgo and the `pkcs11` tag, and without cgo. No C toolchain is needed. A non-test
file under `pkg/` that none of these builds compiles fails the test. So does a
type that the scan cannot resolve.

#### What to change

**A new use of `WithBytes` or a helper**

1. Add a line `path:function ID` to `credential-residues.allow`, one line per
   use.
2. The ID is `internal` if the plaintext stays inside the borrow or in the
   process's own primitive. Otherwise it is a residue ID.
3. For a residue ID, add a register row that names the site, unless a row with
   that ID already does.

**A moved, renamed or removed function**

1. Change or remove its lines in `credential-residues.allow`, its entries in
   `stringCredentials` and its lines in `string-signatures.allow`.
2. Change its name in the register. Remove the row if its site is gone.
3. Change it in the lists of `credential_residue_test.go` that name it.

For a renamed parameter, change the name in its `stringCredentials` or
`string-signatures.allow` entry, and in the register row if the row names it.

**A new string in an exported signature**

1. If it is a credential, take or return an `enclave.ByteAccess` instead. The
   string lists then need no entry.
2. If the credential has to be a string, add it to `stringCredentials` with its
   type, a residue ID and a reason. Add a register row that names the function.
3. If it is not a credential, add the entry the failure prints to
   `string-signatures.allow`.

#### What the gate does not see

Reviewers must check these:

- whether an ID, `internal`, a reason or the text of a row is right;
- what a callback does with the plaintext it is lent;
- the plain fields of a named struct, so a `string` password field in an exported
  configuration struct does not fail the test;
- a credential in another type, such as `[]byte` or `any`;
- the values of exported constants;
- the API of packages under `internal/`, and the methods of a dependency's types.
