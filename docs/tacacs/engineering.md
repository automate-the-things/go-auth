# TACACS+ engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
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
convention under the name `api.BackendTACACS`. The handler passes the password,
or the OTP when there is no live password.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `addr` | required | Server `host:port`. The port is not defaulted; TACACS+ normally uses 49 |
| `sharedSecret` | required | Live enclave holding the shared secret |
| `WithPrivLevel` | 1 | Sent unchanged, with no range check |
| `WithTimeout` | 0 (none) | Per-packet read and write timeout; see below |
| `WithDialContext` | standard dialer | Opens the connection for each call |

Nil options are ignored.

`WithTimeout` does **not** bound the connection attempt or the wait for a
reply. The context bounds both, and a dialer from `WithDialContext` can add its
own limit to the connection attempt. The read timeout starts when the first
bytes of a packet arrive. Always pass a context with a deadline. Cancelling the context
also ends the call. `Close` waits for calls in progress.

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
  upgrade of `tacplus` must re-verify this. In v0.0.3 the connection's own
  goroutines move only obfuscated packets, and a packet that belongs to no
  session fails its sequence checks before the key is read.

## Errors

Match these with `errors.Is`. A constructor error can be joined with an error
from destroying the secret:

| Error | Text | Cause |
|---|---|---|
| `ErrAuthenticationFailed` | `tacacs: authentication failed` | The server replied FAIL, or FOLLOW or RESTART, which [RFC 8907 section 5.4.3](https://www.rfc-editor.org/rfc/rfc8907#section-5.4.3) says to treat as FAIL |
| `ErrFIPSUnsupported` | starts with `tacacs: unavailable under FIPS 140-only mode` | MD5 is unavailable because FIPS is enforced |
| `ErrEmptyAddress` | `tacacs: address must not be empty` | Empty `addr` |
| `ErrMissingSharedSecret` | `tacacs: secret must not be empty` | Nil or destroyed shared secret |
| `ErrMissingUsername` | `tacacs: username must not be empty` | Empty username |
| `ErrMissingPassword` | `tacacs: password must not be empty` | Nil or destroyed password |
| `ErrClosed` | `tacacs: authenticator is closed` | `Authenticate` after `Close` |

A destroyed enclave also matches `enclave.ErrEnclaveDestroyed`. Context errors
match `context.Canceled` and `context.DeadlineExceeded`.

Everything else is an untyped error or a dial or `tacplus` error returned
unwrapped. The TACACS+ replies among them are:

| Reply | Result |
|---|---|
| ERROR | `tacacs: <server message>`, or `tacacs: authentication error` when the message is empty |
| Any other status | `tacacs: unsupported reply status` |

A username longer than 255 bytes fails with `User field too large`. The
connection is opened first, but nothing is sent on it.

A wrong shared secret garbles packets instead of producing a FAIL. It normally
surfaces as `bad secret or packet`, an unsupported status or a closed session,
not as `ErrAuthenticationFailed`.

## Observability

The package emits no logs or metrics. `tacplus` writes two kinds of error to the
standard library's default `log` logger: an error from closing the connection,
and an error for a packet that belongs to no session.

## Tests

| Command | Covers |
|---|---|
| `make tacacs-test` | Unit tests, against an in-process TACACS+ server on loopback |
| `make tacacs-integration-test` | Tests in `test/integration/tacacs` with the `integration` build tag, in Docker, also against an in-process server: success, wrong password, unknown user |

Neither command needs environment variables.

Password and data prompts, deadlines, server errors, enclave ownership and `Close`
ordering are covered by the unit tests. So are the START fields, the default
privilege level, cancellation, and the GETUSER, RESTART and FOLLOW statuses,
all over the wire. `TestFIPSActivationRefusesTACACS`
re-runs the test binary under `GODEBUG=fips140=only`. No test uses a
third-party TACACS+ server.

To test code that uses this package, inject a connection with
`WithDialContext`.
