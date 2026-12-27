# PAM engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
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
an `api.Service` backend, by convention under the name `api.BackendPAM`. The
handler passes the password, or the OTP when there is no live password.

With the libpam opener, one `Authenticator` can run logins at the same time: each
login has its own session and transaction. An injected opener must allow this
itself.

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
  again after `Open`, and by the libpam session before it calls PAM. A nil
  context is treated as `context.Background()`.
- After a successful `Open`, the session is always closed, also when the context
  ended meanwhile. A close error is joined to the earlier error, or returned
  alone.
- The libpam session answers a prompt only while its `Authenticate` runs. The
  reply is wiped when the PAM calls return.
- Error and information messages get an empty reply. A visible prompt, a binary
  prompt and an unknown message style are refused.

## Errors

| Error | Text | Cause |
|---|---|---|
| `ErrEmptyServiceName` | `pam: service name must not be empty` | Empty service name |
| `ErrMissingUsername` | `pam: username must not be empty` | Empty username |
| `ErrMissingPassword` | `pam: password must not be empty` | Nil or destroyed password. A destroyed one also matches `enclave.ErrEnclaveDestroyed` |
| `ErrRejected` | `pam: login rejected` | PAM refused the user or the password |

A live password of zero length does not give `ErrMissingPassword`. The libpam
session refuses a hidden prompt when the password is empty.

Context errors match `context.Canceled` and `context.DeadlineExceeded`.

The default opener wraps the libpam error with `ErrRejected` for these answers:

| PAM code | `github.com/msteinert/pam/v2` value |
|---|---|
| `PAM_AUTH_ERR` | `ErrAuth` |
| `PAM_USER_UNKNOWN` | `ErrUserUnknown` |
| `PAM_MAXTRIES` | `ErrMaxtries` |
| `PAM_ACCT_EXPIRED` | `ErrAcctExpired` |
| `PAM_NEW_AUTHTOK_REQD` | `ErrNewAuthtokReqd` |
| `PAM_PERM_DENIED` | `ErrPermDenied` |

It returns every other libpam failure unwrapped: PAM could not decide the login.
In both cases code built with cgo can match the libpam value with `errors.Is`.
An injected `Session` returns `ErrRejected`, bare or wrapped, for a refused
login, and any other error for a failure.

The PAM stack chooses the code. One that ends in `pam_deny` can report a failed
module as `PAM_AUTH_ERR`, which matches `ErrRejected`. The errors for a refused
prompt are not exported. The module that asked decides which PAM error follows,
for example `ErrConv`. `pam_unix` reports a locked password as `ErrAuth`, the
same as a wrong one. The text after `pam: login rejected: ` comes from the
platform's libpam.

## Observability

The package emits no logs or metrics. PAM modules log to the host's system log.

## Tests

| Command | Covers |
|---|---|
| `make pam-test` | Unit tests without cgo, using fake openers, and the error for a missing system opener |
| `make test-race` | The unit tests with cgo, which add the answer to every prompt style, separate replies for concurrent logins, and libpam errors that reach the caller unchanged. Needs the PAM headers |
| `make pam-integration-test` | Tests in `test/integration/pam` with the `integration` build tag, in Docker, against real libpam and `pam_unix` |
| `build/docker/devcontainer/compose.sh run --rm integration pam` | The same tests in the devcontainer's `integration` image, as a user other than root |

The integration suite covers success, a wrong password, an unknown user, an
expired account, a locked account, a password that must be changed, concurrent
logins, cancellation before the call, password borrowing and a destroyed
password. It is the only suite that runs a libpam transaction.

The tests only log in; they create, change and remove no account. The
accounts they use (`pamuser`, `otheruser`, `expireduser`, `lockeduser` and
`changeuser`) and the `go-auth-test` service are made when the image is built,
from `pkg/pam/Dockerfile` or `build/docker/devcontainer/Dockerfile`. When the
service or an account is missing, the tests in `pam_accounts_integration_test.go`
stop before any login with a message that names `pkg/pam/Dockerfile`. The tests in
`pam_integration_test.go` do not check for them. The suite needs no root: a user that can read
`/etc/shadow`, such as a member of the `shadow` group, is enough.
`test/ci` fails if a string in a Go file under `test/integration` names an
account-management command, such as `useradd`.

To test code that uses this package, pass a fake `SessionOpener`. It works with
and without cgo:

```go
type fakeOpener struct{ session pam.Session }

func (f fakeOpener) Open(context.Context, string, string) (pam.Session, error) {
	return f.session, nil
}

type fakeSession struct{ err error }

// The password is borrowed: do not keep or destroy it.
func (f fakeSession) Authenticate(context.Context, enclave.ByteAccess) error { return f.err }
func (f fakeSession) Close() error                                           { return nil }

auth, err := pam.NewAuthenticator("test", fakeOpener{session: fakeSession{}})
```

## References

- [Linux-PAM application developer's guide](http://www.linux-pam.org/Linux-PAM-html/adg-introduction.html)
