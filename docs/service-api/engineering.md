# Service API engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The feature is in `pkg/api/api.go`. The credential checks and the destruction it
calls are in `pkg/internal/credential`.

## Exported surface

```go
type Handler interface {
	Authenticate(ctx context.Context, username string, password, otp enclave.ByteAccess) error
}
type HandlerFunc func(ctx context.Context, username string, password, otp enclave.ByteAccess) error

type BackendName string

type Backend struct {
	Name    BackendName
	Handler Handler
}

type Config struct {
	Backends []Backend
}

func NewService(cfg Config) (*Service, error)

type LoginRequest struct {
	Backend  BackendName
	Username string
	Password enclave.ByteAccess
	OTP      enclave.ByteAccess
}

func (s *Service) Login(ctx context.Context, req LoginRequest) (err error)
```

`HandlerFunc` implements `Handler`. A `BackendName` is a free-form label that
must not be empty; the constants cover the shipped backends.

| Adapter | Constant | Username | Credential the backend receives |
|---|---|---|---|
| `PAM` | `BackendPAM` (`"pam"`) | passed | `Password`, else `OTP` |
| `RADIUS` | `BackendRADIUS` (`"radius"`) | passed | `Password`, else `OTP` |
| `TACACS` | `BackendTACACS` (`"tacacs"`) | passed | `Password`, else `OTP` |
| `LDAP` | `BackendLDAP` (`"ldap"`) | passed | `Password` |
| `OAuth` | `BackendOAuth` (`"oauth"`) | passed; `oauth.Authenticator` ignores it | `Password`, else `OTP` |
| `PKCS11` | `BackendPKCS11` (`"pkcs11"`) | dropped | `Password`, else `OTP` |
| `TPM2` | `BackendTPM2` (`"tpm2"`) | dropped | `Password`, else `OTP` |
| `OTP` | `BackendOTP` (`"otp"`) | dropped | `OTP`, else `Password` |
| `YubiKey` | `BackendYubiKey` (`"yubikey"`) | dropped | `OTP` |

"Else" applies when the first field is nil or destroyed. `Login` always
requires a live `Password`, so a fallback to `OTP` happens only when a handler
is called directly.

## Invariants

- `Login` destroys `Password` and `OTP` on every return path, including
  validation failures and a nil `Service`. A new attempt needs new enclaves.
- A `Handler` borrows both credentials. It must not keep or destroy them, and
  either may be nil. Calling a method on a nil `enclave.ByteAccess` panics.
- Backends run one at a time in `Config` order. The first success returns
  without calling the rest.
- When `LoginRequest.Backend` is set, no other backend is called.
- `NewService` copies the backend list, and nothing changes it afterwards. A
  `Service` is safe for concurrent use if its handlers are.
- `Login` treats a nil context as `context.Background()`. It checks the context
  before each backend; within a backend, cancellation is up to that backend.

## Errors

`NewService` returns `ErrNoBackends` for an empty list. It returns
`ErrInvalidBackend`, with the backend's index and the reason, for:

- a nil `Handler`
- a nil `HandlerFunc`
- an adapter over a nil authenticator, either an untyped nil or a nil pointer
- an empty name
- a name that an earlier backend has

It checks the backends in order and reports the first fault. A nil pointer of
your own `Handler` type is not detected. An adapter over a nil authenticator
also returns `ErrInvalidBackend` when it is called directly.

`Login` checks in this order:

| Condition | Error |
|---|---|
| Nil service, or no backends | `ErrNoBackends` |
| Empty username, or nil password | `ErrMissingCredentials` |
| Destroyed password | `ErrMissingCredentials` joined with `enclave.ErrEnclaveDestroyed` |
| Context already done | The context's error |
| Named backend not registered | `ErrBackendNotFound` |
| Context done between backends | The context's error only; earlier backend errors are dropped |
| Every selected backend failed | All backend errors, joined |

Each backend error is wrapped with the backend's name, so `errors.Is` matches
the backend's own values, such as `radius.ErrRejected`.

The adapters add two errors of their own. `OTP` and `YubiKey` return
`ErrMissingOTP` when they have no live code. `PKCS11` and `TPM2` return
`ErrMissingPIN`. `Login` has already required a live password, so through `Login`
only `YubiKey` can return one of these.

If destroying a credential fails, that error is joined to the result. `Login`
can therefore return an error for a login that a backend accepted.

## HOTP

`OTP` calls the authenticator's `Authenticate`, which checks an HOTP code
against the fixed `otp.Config.Counter`. The adapter keeps no counter, so it is
not suitable for HOTP. Use a custom handler around
`(*otp.Authenticator).ValidateCounter`, and store the counter that it returns.

## Observability

The package emits no logs or metrics. The returned error is the only signal, and
a successful `Login` says nothing about how it succeeded: not which backend
accepted, nor that earlier ones failed. If you need that, name the backend in
each request, or wrap each `Handler` and record its result.

Record the username, the requested backend, the duration and the outcome. A
login that every selected backend refused joins one error per backend, each
prefixed with the backend's name. The text after the prefix comes from the
backend, and can include text from its server.

`Login` can also return an error after a backend accepted, when a credential
could not be wiped. Record that as a fault, not as a refused login.

## Tests

`pkg/api/api_test.go` covers selection, order, error aggregation and
cancellation with stub handlers, each adapter with a fake authenticator,
and credential ownership on success and failure. `pkg/api/adapters_test.go`
covers what the TACACS+ and OAuth adapters forward: the username, and the
password or, without a live one, the OTP. `pkg/api/newservice_test.go` covers each
`ErrInvalidBackend` refusal of `NewService`, and every adapter over a nil
authenticator. The `ErrNoBackends` of `NewService` and a failed destroy are not
tested. The tests need no server:

```bash
CGO_ENABLED=0 go test ./pkg/api/
```

`make test` runs lint and the backend packages' tests, not these. `make test-race`
includes them, and needs cgo and the libpam headers. The PKCS #11 and OAuth
integration tests under `test/integration/` also log in through a `Service`.
