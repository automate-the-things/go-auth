# PKCS#11 engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

Package `github.com/jeremyhahn/go-auth/pkg/pkcs11`.

## Exported surface

```go
type Config struct {
	ModulePath string
	TokenLabel string
	Slot       string
}

type SessionProvider interface {
	Open(ctx context.Context, cfg Config) (Session, error)
}

type Session interface {
	Login(ctx context.Context, pin enclave.ByteAccess) error
	Logout(ctx context.Context) error
}

func NewAuthenticator(cfg Config, provider SessionProvider) (*Authenticator, error)
func (a *Authenticator) Authenticate(ctx context.Context, pin enclave.ByteAccess) error
func SetSystemSessionProvider(p SessionProvider)
```

A nil `provider` selects the system provider at construction time.
`SetSystemSessionProvider` replaces it for authenticators built afterwards. It
is not synchronized; call it during start-up.

## Custom provider

Implement `SessionProvider` to use another binding, or a fake in tests:

```go
type fakeProvider struct{ loginErr error }

func (p fakeProvider) Open(ctx context.Context, cfg pkcs11.Config) (pkcs11.Session, error) {
	return fakeSession{loginErr: p.loginErr}, nil
}

type fakeSession struct{ loginErr error }

// Login borrows the PIN: read it with pin.WithBytes, and never keep or destroy it.
func (s fakeSession) Login(ctx context.Context, pin enclave.ByteAccess) error {
	return s.loginErr
}

func (s fakeSession) Logout(ctx context.Context) error { return nil }
```

Pass it to `NewAuthenticator`, or install it with `SetSystemSessionProvider`.

## Configuration

| Field | Rule |
|---|---|
| `ModulePath` | Required. Path of the PKCS#11 shared library. |
| `TokenLabel` | Required unless `Slot` is set. |
| `Slot` | Required unless `TokenLabel` is set. A decimal number that fits in 32 bits. |

The native provider resolves the token as follows:

- `Slot` wins when both are set. It is a PKCS#11 slot ID, not an index into the
  list of slots.
- `TokenLabel` is compared with surrounding spaces trimmed and case ignored,
  over the slots that hold a token. A slot whose token information cannot be
  read is skipped. The first match is used.

It then opens a read/write session and logs in as the normal user, so the PIN
is the user PIN and not the SO PIN.

## Build

| Build | Default provider |
|---|---|
| cgo enabled and `-tags pkcs11` | native provider |
| anything else | none; a nil `provider` fails unless one was installed |

## Invariants

- `Authenticate` borrows the PIN and never destroys it. `Session.Login` borrows
  it too. See [Credentials](../credential-memory/engineering.md#ownership-rules).
- Once `Open` succeeds, `Logout` always runs, including after a failed login.
- A `Logout` error fails the authentication, even when the login succeeded. The
  native provider does not count `CKR_USER_NOT_LOGGED_IN` as a logout error.
- `Authenticator` has no mutable state and no `Close`. Concurrent calls are as
  safe as the provider.
- The native provider loads and initializes the module on every login, and
  finalizes and unloads it afterwards. On Windows the binding does not unload
  it. PKCS#11 initialization and a token's
  login state are per process, so the provider runs one login at a time in the
  process, whatever the module or `Authenticator`. A login that waits returns
  the context's error when its context ends. Other code in the process must not
  use the module during a login.
- `Authenticate` checks the context before `Open`; a nil context counts as
  `context.Background()`. The native provider checks it while it waits for its
  turn in `Open`, and again before the login. A call into the module that is in progress cannot be
  interrupted. If the context is done by the time of `Logout`, the native
  provider skips `C_Logout`, still closes the session, and returns the context
  error.

## Errors

| Error | Returned when |
|---|---|
| `ErrMissingModulePath` | `NewAuthenticator`: `ModulePath` is empty |
| `ErrMissingTokenSelector` | `NewAuthenticator`: `TokenLabel` and `Slot` are both empty |
| `ErrInvalidSlot` | `NewAuthenticator`: `Slot` is not a decimal number that fits in 32 bits |
| `ErrSystemProviderUnavailable` | `NewAuthenticator`: `provider` is nil and there is no system provider |
| `ErrNilAuthenticator` | `Authenticate` on a nil receiver |
| `ErrMissingPIN` | The PIN is nil or destroyed; a destroyed one also matches `enclave.ErrEnclaveDestroyed` |
| `ErrInvalidPIN` | The token refused the PIN as wrong. The native provider wraps the module's code with it; a custom `Session` returns it, bare or wrapped |

The configuration is checked before the provider.

Provider errors pass through unchanged. When login and logout both fail, the
two are joined, so use `errors.Is`. The native provider returns:

- `pkcs11: failed to load module` when the library cannot be loaded or is not a
  PKCS#11 library;
- `pkcs11: token not found` when no token has the label. A wrong `Slot` gives the
  module's own code instead, such as `CKR_SLOT_ID_INVALID`;
- the context's error when the context ends while the login waits for its turn,
  or is done before the login or the logout;
- `enclave.ErrEnclaveDestroyed`, without `ErrMissingPIN`, when the PIN is
  destroyed after `Authenticate` has checked it, for example while the login
  waits;
- `ErrInvalidPIN` wrapping the module's own code, when the login is refused with
  `CKR_PIN_INCORRECT`, `CKR_PIN_INVALID` or `CKR_PIN_LEN_RANGE`. `errors.Is`
  matches both; the text is `pkcs11: invalid PIN: ` followed by the code's text,
  and never holds the PIN. The choice of codes is in `pin_error.go`, which has no
  build tag;
- the module's own code, as `Error` from `github.com/miekg/pkcs11`, for
  everything else, without `ErrInvalidPIN`. A locked PIN is `CKR_PIN_LOCKED` and
  an expired one `CKR_PIN_EXPIRED`: the PIN may be right, and the token needs an
  administrator.

## Observability

The package emits no logs or metrics. The returned error is the only signal.
What the vendor module writes is up to the vendor.

Record the token label or slot, the outcome and the token's own error code.
Alert on `CKR_PIN_LOCKED`, and watch for repeated `ErrInvalidPIN`: the token
counts attempts, and go-auth does not. A failed logout also fails the login, so
an error does not always mean that the PIN was refused.

## Tests

- `make pkcs11-test` runs the unit tests without cgo, against a fake provider.
  They cover validation, PIN borrowing, error joining and a context cancelled
  before the call, not the native provider.
- `make pkcs11-integration-test` runs the native provider against SoftHSM in
  Docker, with the tests in `test/integration/auth` and in `pkg/pkcs11` (build
  tags `integration`, `pkcs11` and cgo). The ones in `test/integration/auth`
  skip when the SoftHSM module is absent.
  `TestPKCS11SoftHSMIntegration` covers a login, and
  `TestPKCS11FallbackToYubiKey` the use of another backend after a PKCS#11
  failure. The second test sends a wrong PIN, but does not check
  that the PIN is what failed.
- `pkg/pkcs11/system_provider_pkcs11_test.go` covers how the native provider
  waits for its turn, a context that has ended, and a module that cannot be
  loaded. It needs cgo but no token. `make pkcs11-integration-test` includes it.
  To run it with the unit tests, without Docker:

  ```bash
  CGO_ENABLED=1 go test -tags pkcs11 ./pkg/pkcs11
  ```

- `pkg/pkcs11/softhsm_integration_test.go` covers the choice of a token by slot,
  no matching token, concurrent logins under one deadline, and the release of
  the login slot after Logout, also when Logout's context has ended. It skips
  when the module is absent at the default path, and fails when
  `PKCS11_MODULE` names a missing file, as in the Docker image. With SoftHSM
  installed, run:

  ```bash
  CGO_ENABLED=1 go test -race -tags "integration pkcs11" ./pkg/pkcs11
  ```

  `PKCS11_MODULE` names the module if it is not at
  `/usr/lib/softhsm/libsofthsm2.so`.
- No test covers a hardware token.
