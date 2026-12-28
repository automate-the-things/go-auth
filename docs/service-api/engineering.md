# Service API engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

The feature is in `pkg/api/api.go`, and the classification of its errors in
`pkg/api/rejection.go`. The credential checks and the destruction it calls are in
`pkg/internal/credential`.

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

var ErrRejected error // the login was refused; see "Refused logins"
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

### Refused logins

`ErrRejected` means that the user or the credential was not accepted. Each
adapter makes its backend's refusal match it. The error keeps the backend's text,
and the backend's own value still matches:

| Adapter | Matches `ErrRejected` when the backend's error matches |
|---|---|
| `PAM` | `pam.ErrRejected` |
| `RADIUS` | `radius.ErrRejected` |
| `TACACS` | `tacacs.ErrAuthenticationFailed` |
| `LDAP` | `ldapauth.ErrInvalidCredentials` |
| `OAuth` | `oauth.ErrInvalidToken`, `ErrExpiredToken` or `ErrInvalidClaims`, and neither `ErrIntrospectionFailed` nor `ErrJWKSFetchFailed` |
| `OTP` | `otp.ErrInvalidCode`, with no other cause wrapped beside it |
| `PKCS11` | `pkcs11.ErrInvalidPIN`, which the native provider returns for `CKR_PIN_INCORRECT`, `CKR_PIN_INVALID` and `CKR_PIN_LEN_RANGE`; not `CKR_PIN_LOCKED` or `CKR_PIN_EXPIRED` |
| `TPM2` | `tpm2.ErrInvalidPassword` |
| `YubiKey` | `yubikey.ErrInvalidOTP` |

Every other backend error is a failure: the backend could not decide. The errors
of `Login`'s own checks and a context's error do not match `ErrRejected` either.
An adapter called directly returns the backend's error wrapped, so compare with
`errors.Is`, not `==`.

Two backends report some failures with their value for a refusal, so these match
`ErrRejected` too:

- `oauth.ErrInvalidToken`, when the key set of a JWT could not be fetched
- `yubikey.ErrInvalidOTP`, for every answer of the validation service but `OK`,
  including `BACKEND_ERROR` and an HTTP error page

When `Login` joins several backend errors, each counts as one of three:

- refused: it matches `ErrRejected`
- skipped: it is `ErrMissingOTP` or `ErrMissingPIN`, with no other cause beside it
- failed: anything else

| Refused | Failed | The joined error matches `ErrRejected` |
|---|---|---|
| At least one | None | Yes |
| At least one | At least one | No |
| None | Any number | No |

Skipped backends change nothing. The text always holds every backend's error, and
`errors.Is` and `errors.As` find each backend's own error in all cases. A joined
error with both a refusal and a failure has no `Unwrap() []error` method.

A failed destroy is joined after this decision and does not change it: a refused
login still matches `ErrRejected`, and an accepted one does not.

A custom `Handler` reports a refusal by returning or wrapping `ErrRejected`. Any
other error that it returns counts as a failure, even a backend's own value such
as `otp.ErrInvalidCode`, unless an adapter produced it.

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

Record the username, the requested backend, the duration and the outcome:
refused when the error matches `ErrRejected`, and not decided otherwise. A login
that no selected backend accepted joins one error per backend, each prefixed with the backend's name. The text after the prefix comes from the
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
authenticator. `pkg/api/rejection_test.go` covers `ErrRejected`: a refusal and
the failures of each backend through its real authenticator, missing input, the
joined-error rule and custom handlers. Its servers are on loopback. In FIPS
140-only mode it skips RADIUS, TACACS+ and YubiKey, which refuse to work there.
The `ErrNoBackends` of `NewService` is not tested. The tests need no external
server:

```bash
CGO_ENABLED=0 go test ./pkg/api/
```

`make test` runs lint and the backend packages' tests, not these. `make test-race`
includes them, and needs cgo and the libpam headers. The PKCS #11 and OAuth
integration tests under `test/integration/` also log in through a `Service`.
