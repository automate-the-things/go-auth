# PAM engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Package `github.com/jeremyhahn/go-auth/pkg/pam`. Design and trust boundaries are
in [architecture.md](architecture.md).

## Exported surface

```go
func NewAuthenticator(service string, opener SessionOpener) (*Authenticator, error)
func (a *Authenticator) Authenticate(ctx context.Context, username string, password enclave.ByteAccess) error

type SessionOpener interface {
	Open(ctx context.Context, service, username string) (Session, error)
}

type Session interface {
	Authenticate(ctx context.Context, password enclave.ByteAccess) error
	Close() error
}
```

An `Authenticator` holds no resources and has no `Close`. `api.PAM` adapts it to
an `api.Service` backend, by convention under the name `api.BackendPAM`.

## Build variants

| Build | `NewAuthenticator(service, nil)` | With an injected opener |
|---|---|---|
| cgo | Uses libpam through `github.com/msteinert/pam/v2` | Works |
| no cgo | Fails: `pam: system session opener unavailable; requires cgo build with PAM support` | Works |

The libpam opener is in `pam_default_cgo.go` (`//go:build cgo`), which registers
it at init. There is no separate build tag. A cgo build needs the PAM headers,
and fails to compile without them. The unavailable error is not exported, so
`errors.Is` cannot match it. An empty service name is reported first.

## Invariants

- `Authenticate` and `Session` implementations borrow the password. They must
  not retain or destroy it.
- Checks run in the order username, password, context. The context is checked
  again after `Open`. A nil context is treated as `context.Background()`.
- After a successful `Open`, the session is always closed. A close error is
  joined to the authentication error, or returned alone.
- The libpam session answers a prompt only while its `Authenticate` runs. The
  reply is wiped when the PAM calls return.
- Both PAM calls pass the `Silent` flag only. `DisallowNullAuthtok` is not set,
  so the service file decides whether accounts with empty passwords may log in.

## Errors

| Error | Cause |
|---|---|
| `ErrEmptyServiceName` | Empty service name |
| `ErrMissingUsername` | Empty username |
| `ErrMissingPassword` | Nil or destroyed password. A destroyed one also matches `enclave.ErrEnclaveDestroyed` |

Context errors match `context.Canceled` and `context.DeadlineExceeded`.

There is no sentinel for a rejected login. The default opener returns libpam
failures unwrapped, as `Error` values of `github.com/msteinert/pam/v2`. Code
built with cgo can match them with `errors.Is`, for example `ErrAuth`,
`ErrUserUnknown`, `ErrAcctExpired` or `ErrNewAuthtokReqd`. A refused prompt
appears as `ErrConv`. The text comes from the platform's libpam.

## Observability

The package emits no logs or metrics. PAM modules log to the host's system log.

## Tests

| Command | Covers |
|---|---|
| `make pam-test` | Unit tests without cgo, using fake openers |
| `make pam-integration-test` | Tests with the `integration` build tag, in Docker, against real libpam and `pam_unix` |

The integration suite covers success, a wrong password, an unknown user, an
expired account, cancellation before the call, and password borrowing. It is
the only suite that runs the libpam code. No test covers the error for a
missing system opener.

To test code that uses this package, pass a fake `SessionOpener`.
