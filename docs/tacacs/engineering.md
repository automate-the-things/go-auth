# TACACS+ engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Package `github.com/jeremyhahn/go-auth/pkg/tacacs`. Design and trust boundaries
are in [architecture.md](architecture.md).

## Exported surface

```go
func NewAuthenticator(addr string, sharedSecret enclave.ByteAccess, opts ...Option) (*Authenticator, error)
func (a *Authenticator) Authenticate(ctx context.Context, username string, password enclave.ByteAccess) error
func (a *Authenticator) Close() error

type Option func(*Authenticator)
func WithPrivLevel(level uint8) Option
func WithTimeout(d time.Duration) Option
func WithDialContext(dial func(ctx context.Context, network, addr string) (net.Conn, error)) Option
```

`api.TACACS` adapts an `*Authenticator` to an `api.Service` backend, by
convention under the name `api.BackendTACACS`.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `addr` | required | Server `host:port`. The port is not defaulted; TACACS+ normally uses 49 |
| `sharedSecret` | required | Live enclave holding the shared secret |
| `WithPrivLevel` | 1 | Sent unchanged, with no range check |
| `WithTimeout` | 0 (none) | Per-packet read and write timeout; see below |
| `WithDialContext` | standard dialer | Opens the connection for each call |

Nil options are ignored.

`WithTimeout` does **not** bound the wait for a reply; only the context does.
Always pass a context with a deadline. `Close` waits for calls in progress.

## Invariants

- `NewAuthenticator` owns `sharedSecret` on every return path. If it returns an
  error, the enclave has been destroyed. Each authenticator needs its own.
- `Authenticate` borrows `password` and never destroys it.
- `Authenticate` is safe for concurrent use. `Close` waits for calls in flight,
  destroys the secret and is idempotent.
- A nil context is treated as `context.Background()`.
- Checks run in a fixed order. Constructor: FIPS, address, secret.
  `Authenticate`: FIPS, closed, username, password, context.
- `tacplus` v0.0.3 must read `ConnConfig.Secret` only on the goroutine that
  called `SendAuthenStart` or `Continue`. `Close` unmaps those pages, so an
  upgrade of `tacplus` must re-verify this.

## Errors

Match these with `errors.Is`:

| Error | Cause |
|---|---|
| `ErrAuthenticationFailed` | The server replied FAIL |
| `ErrFIPSUnsupported` | MD5 is unavailable because FIPS is enforced |
| `ErrEmptyAddress` | Empty `addr` |
| `ErrMissingSharedSecret` | Nil or destroyed shared secret |
| `ErrMissingUsername` | Empty username |
| `ErrMissingPassword` | Nil or destroyed password |
| `ErrClosed` | `Authenticate` after `Close` |

A destroyed enclave also matches `enclave.ErrEnclaveDestroyed`. Context errors
match `context.Canceled` and `context.DeadlineExceeded`.

Everything else is an untyped error or a dial or `tacplus` error returned
unwrapped. The TACACS+ replies among them are:

| Reply | Result |
|---|---|
| ERROR | `tacacs: <server message>`, or `tacacs: authentication error` when the message is empty |
| RESTART | Always an error. `tacplus` ends the session on this status, so there is nothing to continue |
| Any other status | `tacacs: unsupported reply status` |

A wrong shared secret garbles packets instead of producing a FAIL. It normally
surfaces as `bad secret or packet`, an unsupported status or a closed session,
not as `ErrAuthenticationFailed`.

## Observability

The package emits no logs or metrics. `tacplus` writes some connection-level
errors to the standard library's default `log` logger.

## Tests

| Command | Covers |
|---|---|
| `make tacacs-test` | Unit tests, against an in-process TACACS+ server on loopback |
| `make tacacs-integration-test` | Tests with the `integration` build tag, in Docker, also against an in-process server: success, wrong password, unknown user |

Prompt handling, deadlines, server errors, enclave ownership and `Close`
ordering are covered by the unit tests. The GETUSER, RESTART and FOLLOW
statuses are not tested over the wire. `TestFIPSActivationRefusesTACACS`
re-runs the test binary under `GODEBUG=fips140=only`. No test uses a
third-party TACACS+ server.

To test code that uses this package, inject a connection with
`WithDialContext`.
