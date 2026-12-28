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
| `WithUserDNTemplate(string)` | none, required | `fmt` format for the user DN, with exactly one `%s` for the username and no other verb; `%%` is a percent sign |
| `WithServiceAccount(dn string, password enclave.ByteAccess)` | none | Binds as `dn` before the user bind. A blank `dn` is refused |
| `WithStartTLS()` | off | Upgrades an `ldap://` connection; ignored for `ldaps://` |
| `WithTLSConfig(*tls.Config)` | TLS 1.2 minimum, nothing else set | TLS settings for `ldaps://` and StartTLS. Copied; an empty `ServerName` becomes the URL's host |
| `WithTimeout(time.Duration)` | none; zero or less means none | Bounds each `Authenticate` as a whole, from the connect to the user bind |
| `WithDialContext(func(context.Context) (ldapConn, error))` | the package's own dialer | Test seam. `ldapConn` is unexported, so only tests inside the package can use it |

Nil options are skipped. The URL scheme selects the transport: `ldaps://` (in any case) is TLS from the first byte. Port 389 is used for `ldap://` and 636 for `ldaps://` when the URL has none.

## Configuration that is not checked for you

- `NewAuthenticator` refuses only a blank URL. A malformed URL, an unknown scheme, or an `ldap`, `ldaps` or `cldap` URL that names no host is reported by `Authenticate`, as `ldap: dial failed: `.
- The TLS 1.2 minimum above is not merged into a caller-supplied `tls.Config`.

## Invariants

- **Ownership.** `NewAuthenticator` owns the service-account password on every return path: it destroys it on error, and `Close` destroys it otherwise. Applying `WithServiceAccount` again with another password destroys the first one. The password given to `Authenticate` is borrowed and never destroyed.
- **TLS configuration.** The caller's `tls.Config` is never changed. `NewAuthenticator` takes a copy with its own certificate pools, certificates, lists (`NextProtos`, `CipherSuites`, `CurvePreferences`, `EncryptedClientHelloConfigList`, `EncryptedClientHelloKeys`) and `NameToCertificate` map, so later changes to the original or to those values have no effect; a CA added to the original `RootCAs` afterwards is not trusted. A certificate's parsed `Leaf` is parsed again from the copied chain, or left out when the chain does not parse, so changing the caller's leaf has no effect either. Callbacks, `Rand`, `KeyLogWriter`, `ClientSessionCache`, private keys, the `*x509.Certificate` values already in `RootCAs` and `ClientCAs`, and the session ticket keys `tls.Config.Clone` keeps for a server are shared, not copied. In the copy an empty `ServerName` becomes the URL's host, for StartTLS as for `ldaps://`; a `ServerName` that is set is kept.
- **Connections.** Each `Authenticate` opens one connection and closes it before returning.
- **Concurrency.** `Authenticate` may be called concurrently. `Close` waits for calls in flight and is idempotent. A call made once `Close` has begun fails with `ErrClosed` at once. `Close` can wait as long as the longest call, so give every call a deadline or set `WithTimeout`.
- **Context.** A login ends when `ctx` or the `WithTimeout` limit does, whichever is first, at any step: connect, TLS handshake, StartTLS or bind. The network connection is closed under go-ldap, never the go-ldap connection itself, which is not safe to close during StartTLS. With neither a deadline nor a timeout, a silent server holds the login for ever. A nil `ctx` means `context.Background()`.

## Errors

Only nil means the user bind succeeded: deny the login on every error. `ErrInvalidCredentials` alone says that the directory refused the user's credentials; every other error is a failure that left the login undecided. Undecided does not mean the password went unseen: an error behind `ldap: user bind failed: ` may come after the server counted it, so do not try it on another server ([user.md](user.md#use-several-servers)).

| Error | Message | Returned by | When |
|---|---|---|---|
| `ErrEmptyURL` | `ldap: url must not be empty` | `NewAuthenticator` | The URL is blank |
| `ErrServiceDNRequired` | `ldap: service account DN must be provided` | `NewAuthenticator` | `WithServiceAccount` was given a blank DN |
| `ErrServicePasswordRequired` | `ldap: service account password must be provided` | `NewAuthenticator` | A service DN was given without a live password |
| `ErrMissingTemplate` | `ldap: user DN template must be configured` | `NewAuthenticator`; `Authenticate` on a zero `Authenticator` | No DN template was configured |
| `ErrInvalidTemplate` | `ldap: user DN template must contain exactly one %s and no other verb` | `NewAuthenticator` | The template has no `%s`, more than one, or another verb |
| `ErrMissingCredentials` | `ldap: username and password must not be empty` | `Authenticate` | The username is blank, or the password is nil or destroyed |
| `ErrInvalidCredentials` | `ldap: invalid credentials` | `Authenticate` | The directory answered the user bind with `LDAPResultInvalidCredentials` (49) before the context ended and before `Close` began |
| `ErrClosed` | `ldap: authenticator is closed` | `Authenticate` | `Close` was called |
| `ctx.Err()` | the context's own | `Authenticate` | The context was already done on entry |

A destroyed password also matches `enclave.ErrEnclaveDestroyed`. If destroying the service-account password fails, `Close` returns that error, and `NewAuthenticator` joins it to its own.

A login that ends early matches `context.DeadlineExceeded` or `context.Canceled`, behind the prefix of the step it was in. If the directory had already answered, its result code is returned instead: a refusal is never reported as a timeout. A user bind that succeeds after the context ended is not a login: it returns the context's error behind `ldap: user bind failed: `. Such a late answer does not match `ErrInvalidCredentials`, even when it is result code 49, and neither does one that arrives once `Close` has begun: the login was not decided while it was live.

Other network and directory failures have no sentinel. Every error from the directory or the connection, a refused user bind included, carries one of these prefixes and wraps the go-ldap error, or `enclave.ErrEnclaveDestroyed` when a password was destroyed during the call:

- `ldap: dial failed: `
- `ldap: starttls failed: `
- `ldap: service bind failed: `
- `ldap: user bind failed: `

A refused user bind reads `ldap: user bind failed: ldap: invalid credentials: ` and then the go-ldap error.

Match `ErrInvalidCredentials` with `errors.Is` to find a refused user. For any other result code, match the wrapped error with `ldap.IsErrorWithCode` from go-ldap, which looks through wrapping. To ask whether the user was refused, do not use it with `LDAPResultInvalidCredentials`: a wrong service-account password gives the same code, and so does a refusal that arrived after the context ended or once `Close` began, and neither matches `ErrInvalidCredentials`. To ask whether another server may be tried, do use it: stop on any code 49, as on `ErrInvalidCredentials` and on any error behind `ldap: user bind failed: `, so that one password is not counted on several servers.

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

- **Unit:** step order, input validation, dial and bind errors, that only a refused user bind matches `ErrInvalidCredentials` (`TestAuthenticate_UserBindInvalidCredentials`, `TestAuthenticate_ServiceBindInvalidCredentialsIsNotARefusal`, `TestAuthenticate_OtherFailuresAreNotRefusals`) and not one that ends after the context or during `Close` (`TestAuthenticate_InvalidCredentialsAfterContextEndIsNotARefusal`, `TestAuthenticate_InvalidCredentialsDuringCloseIsNotARefusal`), URL parsing (`TestParseTarget`, `TestURLWithoutHostIsADialError`, `TestTLSIsChosenFromTheParsedURL`), an ldapi URL that reaches the socket go-ldap's `DialURL` reaches (`TestLDAPISocketMatchesGoLDAP`), a URL go-ldap cannot parse reported at the dial (`TestMalformedURLIsADialError`), template and service-account checks (`TestNewAuthenticatorChecksTheTemplate`, `TestNewAuthenticatorRequiresServiceDN`), the copied TLS configuration (`TestTLSConfigIsCopied`, `TestTrustAddedAfterConstructionIsIgnored`, `TestTLSConfigListsAreCopied`, `TestUnparsableCertificateLeafIsDropped`), a server that never answers (`TestAuthenticateEndsWithItsContext`), a refusal kept apart from a timeout and no success after the context ended (`TestRefusalIsNotATimeout`), password ownership (`TestNewAuthenticatorDestroysServicePasswordOnRefusal`, `TestWithServiceAccountTwiceDestroysTheReplacedPassword`), wiping of bind strings (`TestBindStringsAreWipedAfterAuthenticate`) and closing during a call (`TestCloseWaitsForInFlightAuthenticate`).
- **Integration:** success, a wrong password, a failed service bind, certificate verification over LDAPS and StartTLS, with no bind after a refused certificate (`TestLDAPVerifiedTLS`), a server stalled at each step (`TestLDAPLoginEndsOnTime`), a referral that is not followed (`TestLDAPAuthenticateReferralRefused`), an empty password (`TestLDAPAuthenticateEmptyPasswordRefused`), and a refused StartTLS that must not bind in clear (`TestLDAPAuthenticateStartTLSRefused`). `TestLDAPSearch` exercises go-ldap and the stub, not this package. `TestLDAPStubShutdownWithLiveClient` checks that the stub shuts down cleanly; it makes one login on the way.
