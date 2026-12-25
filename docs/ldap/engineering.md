# LDAP: engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The contract of `github.com/jeremyhahn/go-auth/pkg/ldap`. The package name is `ldapauth`. Design is in [architecture.md](architecture.md), usage in [user.md](user.md).

## Exported surface

```go
type Authenticator struct{ /* unexported */ }
type Option func(*Authenticator)

func NewAuthenticator(url string, opts ...Option) (*Authenticator, error)
func (a *Authenticator) Authenticate(ctx context.Context, username string, password enclave.ByteAccess) error
func (a *Authenticator) Close() error
```

| Option | Default | Effect |
|---|---|---|
| `WithUserDNTemplate(string)` | none, required | `fmt` format for the user DN, with one `%s` for the username. The count is not checked: any other number of verbs builds a wrong DN, without an error |
| `WithServiceAccount(dn string, password enclave.ByteAccess)` | none | Binds as `dn` before the user bind |
| `WithStartTLS()` | off | Upgrades an `ldap://` connection; ignored for `ldaps://` |
| `WithTLSConfig(*tls.Config)` | TLS 1.2 minimum, nothing else set | TLS settings for `ldaps://` and StartTLS |
| `WithTimeout(time.Duration)` | none | Bounds the connect; for `ldaps://` also the TLS handshake |
| `WithDialContext(func(context.Context) (ldapConn, error))` | go-ldap dialer | Test seam. `ldapConn` is unexported, so only tests inside the package can use it |

Nil options are skipped. The URL scheme selects the transport: `ldaps://` (in any case) is TLS from the first byte. go-ldap uses port 389 for `ldap://` and 636 for `ldaps://` when the URL has none.

## Configuration that is not checked for you

- A missing template is reported by `Authenticate`, not `NewAuthenticator`.
- The number of `%s` verbs in the template is not checked. Any number other than one yields a malformed DN.
- **StartTLS needs `ServerName`.** The default TLS configuration has none, and with StartTLS nothing fills it in, so `crypto/tls` refuses the handshake. For `ldaps://` it is taken from the URL's host.
- A caller-supplied `tls.Config` is used as given; the TLS 1.2 minimum above is not merged into it.

## Invariants

- **Ownership.** `NewAuthenticator` owns the service-account password on every return path: it destroys it on error, and `Close` destroys it otherwise. Applying `WithServiceAccount` twice destroys the first password. The password given to `Authenticate` is borrowed and never destroyed.
- **Connections.** Each `Authenticate` opens one connection and closes it before returning.
- **Concurrency.** `Authenticate` may be called concurrently. `Close` waits for calls in flight, is idempotent, and makes later calls fail with `ErrClosed`.
- **Context.** `ctx` is checked once, on entry. Neither cancellation nor a deadline interrupts a connect, StartTLS or bind already under way. StartTLS and binds have no timeout at all, so a server that accepts the connection and then goes silent blocks the call, and `Close` with it. A nil `ctx` means `context.Background()`.

## Errors

Every error is a refusal; only nil means the user bind succeeded.

| Error | Returned by | When |
|---|---|---|
| `ErrEmptyURL` | `NewAuthenticator` | The URL is blank |
| `ErrServicePasswordRequired` | `NewAuthenticator` | A service DN was given without a live password |
| `ErrMissingTemplate` | `Authenticate` | No DN template was configured |
| `ErrMissingCredentials` | `Authenticate` | The username is blank, or the password is nil or destroyed |
| `ErrClosed` | `Authenticate` | `Close` was called |
| `ctx.Err()` | `Authenticate` | The context was already done on entry |

A destroyed password also matches `enclave.ErrEnclaveDestroyed`.

Network and directory failures have no sentinel. They carry one of these prefixes and wrap the go-ldap error:

- `ldap: dial failed: `
- `ldap: starttls failed: `
- `ldap: service bind failed: `
- `ldap: user bind failed: `

Match the wrapped error with `ldap.IsErrorWithCode` from go-ldap, which looks through wrapping. `LDAPResultInvalidCredentials` alone does not say which bind failed: a wrong service-account password gives the same code.

## Observability

The package emits no logs or metrics. The returned error is the only signal.

Record the username, the server, the duration and the outcome of each login.
Keep the prefix of the error: `dial failed`, `starttls failed` and
`service bind failed` are faults to alert on, while `user bind failed` is
usually a wrong password. The LDAP result code alone does not tell the last two
apart.

## Tests

| Command | Runs |
|---|---|
| `make ldap-test` | Unit tests, with cgo off and a fake connection |
| `make ldap-integration-test` | Integration tests, in Docker |
| `go test -tags integration ./test/integration/ldap/...` | The same integration tests, directly |

The integration tests start an LDAP stub server in the test process, so they need no directory and no environment variables.

- **Unit:** step order, input validation, dial and bind errors, that the timeout option is stored, password ownership (`TestNewAuthenticatorDestroysServicePasswordOnRefusal`, `TestWithServiceAccountTwiceDestroysTheReplacedPassword`), wiping of bind strings (`TestBindStringsAreWipedAfterAuthenticate`) and closing during a call (`TestCloseWaitsForInFlightAuthenticate`).
- **Integration:** success, a wrong password, a failed service bind, LDAPS, StartTLS, and a refused StartTLS that must not bind in clear (`TestLDAPAuthenticateStartTLSRefused`). `TestLDAPSearch` and `TestLDAPStubShutdownWithLiveClient` exercise go-ldap and the stub, not this package.

The TLS tests set `InsecureSkipVerify`, so certificate verification is not covered.
