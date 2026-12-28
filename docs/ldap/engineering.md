# LDAP: engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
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
| `WithUserDNTemplate(string)` | none, required | `fmt` format for the user DN, with one `%s` for the username. See below |
| `WithServiceAccount(dn string, password enclave.ByteAccess)` | none | Binds as `dn` before the user bind. An empty `dn` means no service bind |
| `WithStartTLS()` | off | Upgrades an `ldap://` connection; ignored for `ldaps://` |
| `WithTLSConfig(*tls.Config)` | TLS 1.2 minimum, nothing else set | TLS settings for `ldaps://` and StartTLS |
| `WithTimeout(time.Duration)` | none; zero or less means none | Bounds the connect; for `ldaps://` also the TLS handshake |
| `WithDialContext(func(context.Context) (ldapConn, error))` | go-ldap dialer | Test seam. `ldapConn` is unexported, so only tests inside the package can use it |

Nil options are skipped. The URL scheme selects the transport: `ldaps://` (in any case) is TLS from the first byte. go-ldap uses port 389 for `ldap://` and 636 for `ldaps://` when the URL has none.

## Configuration that is not checked for you

- A missing template is reported by `Authenticate`, not `NewAuthenticator`.
- `NewAuthenticator` refuses only a blank URL. A malformed URL or an unknown scheme is reported by `Authenticate`, as `ldap: dial failed: `.
- The number of `%s` verbs in the template is not checked. Any number other than one yields a malformed DN, without an error of its own.
- **StartTLS needs `ServerName`.** The default TLS configuration has none, and with StartTLS nothing fills it in, so `crypto/tls` refuses the handshake. For `ldaps://` it is taken from the URL's host.
- A caller-supplied `tls.Config` is used as given; the TLS 1.2 minimum above is not merged into it.

## Invariants

- **Ownership.** `NewAuthenticator` owns the service-account password on every return path: it destroys it on error, and `Close` destroys it otherwise. Applying `WithServiceAccount` again with another password destroys the first one. The password given to `Authenticate` is borrowed and never destroyed.
- **Connections.** Each `Authenticate` opens one connection and closes it before returning.
- **Concurrency.** `Authenticate` may be called concurrently. `Close` waits for calls in flight, is idempotent, and makes later calls fail with `ErrClosed`.
- **Context.** `ctx` is checked once, on entry. Neither cancellation nor a deadline interrupts a connect, StartTLS or bind already under way, and `WithTimeout` does not bound StartTLS or a bind. A nil `ctx` means `context.Background()`.

## Errors

Only nil means the user bind succeeded: deny the login on every error. `ErrInvalidCredentials` alone says that the directory refused the user's credentials; every other error is a failure that left the login undecided.

| Error | Message | Returned by | When |
|---|---|---|---|
| `ErrEmptyURL` | `ldap: url must not be empty` | `NewAuthenticator` | The URL is blank |
| `ErrServicePasswordRequired` | `ldap: service account password must be provided` | `NewAuthenticator` | A service DN was given without a live password |
| `ErrMissingTemplate` | `ldap: user DN template must be configured` | `Authenticate` | No DN template was configured |
| `ErrMissingCredentials` | `ldap: username and password must not be empty` | `Authenticate` | The username is blank, or the password is nil or destroyed |
| `ErrInvalidCredentials` | `ldap: invalid credentials` | `Authenticate` | The directory answered the user bind with `LDAPResultInvalidCredentials` (49) |
| `ErrClosed` | `ldap: authenticator is closed` | `Authenticate` | `Close` was called |
| `ctx.Err()` | the context's own | `Authenticate` | The context was already done on entry |

A destroyed password also matches `enclave.ErrEnclaveDestroyed`. If destroying the service-account password fails, `Close` returns that error, and `NewAuthenticator` joins it to its own.

Other network and directory failures have no sentinel. Every error from the directory or the connection, a refused user bind included, carries one of these prefixes and wraps the go-ldap error, or `enclave.ErrEnclaveDestroyed` when a password was destroyed during the call:

- `ldap: dial failed: `
- `ldap: starttls failed: `
- `ldap: service bind failed: `
- `ldap: user bind failed: `

A refused user bind reads `ldap: user bind failed: ldap: invalid credentials: ` and then the go-ldap error.

Match `ErrInvalidCredentials` with `errors.Is` to find a refused user. For any other result code, match the wrapped error with `ldap.IsErrorWithCode` from go-ldap, which looks through wrapping. Do not use it with `LDAPResultInvalidCredentials`: a wrong service-account password gives the same code, and does not match `ErrInvalidCredentials`.

## Observability

The package emits no logs or metrics. The returned error is the only signal.

Record the username, the server, the duration and the outcome of each login.
An error that matches `ErrInvalidCredentials` is a refused user. Any other
error from the directory or the connection is a fault to alert on; keep its
prefix, which names the step that failed.

## Tests

| Command | Runs |
|---|---|
| `make ldap-test` | Unit tests, with cgo off and a fake connection |
| `make ldap-integration-test` | Integration tests, in Docker |
| `go test -tags integration ./test/integration/ldap/...` | The same integration tests, directly |

The integration tests start an LDAP stub server in the test process, so they need no directory and no environment variables.

- **Unit:** step order, input validation, dial and bind errors, that only a refused user bind matches `ErrInvalidCredentials` (`TestAuthenticate_UserBindInvalidCredentials`, `TestAuthenticate_ServiceBindInvalidCredentialsIsNotARefusal`, `TestAuthenticate_OtherFailuresAreNotRefusals`), that the timeout option is stored, password ownership (`TestNewAuthenticatorDestroysServicePasswordOnRefusal`, `TestWithServiceAccountTwiceDestroysTheReplacedPassword`), wiping of bind strings (`TestBindStringsAreWipedAfterAuthenticate`) and closing during a call (`TestCloseWaitsForInFlightAuthenticate`).
- **Integration:** success, a wrong password, a failed service bind, LDAPS, StartTLS, and a refused StartTLS that must not bind in clear (`TestLDAPAuthenticateStartTLSRefused`). `TestLDAPSearch` exercises go-ldap and the stub, not this package. `TestLDAPStubShutdownWithLiveClient` checks that the stub shuts down cleanly; it makes one login on the way.

The TLS integration tests set `InsecureSkipVerify`, so certificate verification is not covered.
