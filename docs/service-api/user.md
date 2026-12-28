# Service API user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Use the service API to offer one or more authentication backends through a
single `Login` call. The [project README](../../README.md#install) covers installation.
[multi_backend_example.go](../../examples/api/multi_backend_example.go) has
longer examples. Credentials need locked memory; see the
[operational requirements](../credential-memory/user.md#operational-requirements).

## Register backends

Build each authenticator with its own package, wrap it in the matching adapter
and give it a name. You keep ownership of the authenticators. At shutdown, close
those that have a `Close` method: all except PAM, PKCS #11 and TPM 2.0. The LDAP
`Close` waits for logins in flight, and a login that starts later fails with
`ldapauth.ErrClosed`.

```go
import (
	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/api"
	ldapauth "github.com/jeremyhahn/go-auth/pkg/ldap"
	"github.com/jeremyhahn/go-auth/pkg/otp"
)

directory, err := ldapauth.NewAuthenticator(
	"ldaps://ldap.example.com",
	ldapauth.WithUserDNTemplate("uid=%s,ou=users,dc=example,dc=com"),
)
if err != nil {
	return err
}
defer directory.Close()

// seed is an enclave.ByteAccess that holds this user's TOTP seed.
totp, err := otp.NewAuthenticator(otp.Config{
	Type:        otp.TypeTOTP,
	Seed:        seed,
	Issuer:      "ExampleApp",
	AccountName: "jdoe",
})
if err != nil {
	return err
}
defer totp.Close()

service, err := api.NewService(api.Config{
	Backends: []api.Backend{
		{Name: api.BackendLDAP, Handler: api.LDAP(directory)},
		{Name: api.BackendOTP, Handler: api.OTP(totp)},
	},
})
if err != nil {
	return err
}
```

An OTP authenticator holds one seed, so it serves one account.

## Log in with a chosen backend

Set `Backend` to the registered name. Put the credential in locked memory
first; `NewMemory` wipes the slice you give it.

```go
password, err := enclave.NewMemory(passwordBytes)
if err != nil {
	return err
}
err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendLDAP,
	Username: "jdoe",
	Password: password,
})
```

`Login` destroys the credentials whatever the result. Build new ones for each
attempt.

`Username` and `Password` are always required. What to put in them depends on
the backend:

| Backend | `Password` | `OTP` |
|---|---|---|
| LDAP, PAM, RADIUS with PAP, TACACS+ | The user's password | |
| RADIUS with EAP-TLS | Any non-empty value; the client certificate is the credential | |
| OAuth | The bearer token | |
| PKCS #11 | The PIN | |
| TPM 2.0 | The authorization value of the sealed object | |
| OTP | The code, or any non-empty value if the code is in `OTP` | The code, if you prefer to send it here |
| YubiKey | Any non-empty value; it is not checked | The YubiKey output |

OAuth, OTP, PKCS #11, TPM 2.0 and YubiKey do not check `Username`. Confirm
yourself that the token or device belongs to the user.

The other backends receive `Username` exactly as you set it. For LDAP, validate
and escape it first; see the [LDAP guide](../ldap/user.md#handle-usernames-safely).

## Fall back through several backends

Leave `Backend` empty to try every backend in the order you registered them.
The first success wins. Each backend that is tried can receive the password, so
register only backends that may see it. Do not mix in one that ignores the
username, or one that ignores the password, as RADIUS with EAP-TLS does.

## Require two factors

The service accepts a login as soon as one backend does. To require two
factors, call `Login` once for each, name the backend each time, and accept the
user only if both succeed.

To accept each TOTP code only once, record the codes you have accepted: `api.OTP`
keeps no state. Register this handler in place of `api.OTP(totp)`. It records the
code itself, because `Login` destroys the code before it returns:

```go
totpOnce := api.HandlerFunc(func(ctx context.Context, username string, code, _ enclave.ByteAccess) error {
	// totp is the user's *otp.Authenticator.
	if err := totp.Authenticate(ctx, code); err != nil {
		return err
	}
	// UseCode is yours to write: it reports false when the code was used before.
	first, err := store.UseCode(ctx, username, code)
	if err != nil {
		return err
	}
	if !first {
		return otp.ErrInvalidCode
	}
	return nil
})

backend := api.Backend{Name: api.BackendOTP, Handler: totpOnce}
```

`UseCode` must check and record in one atomic step for each account, or two
requests with the same code could both succeed. Record the code under the
account, not the username as typed: a directory may accept both `jdoe` and
`JDoe`. Store a keyed hash of the code, not the code, until it leaves the
window: about 90 seconds with the defaults.

Then require both, with the code in `Password`:

```go
err := service.Login(ctx, api.LoginRequest{
	Backend: api.BackendLDAP, Username: "jdoe", Password: password,
})
if err != nil {
	// The second call never runs, so nothing else destroys the code.
	return errors.Join(err, code.Destroy())
}
return service.Login(ctx, api.LoginRequest{
	Backend: api.BackendOTP, Username: "jdoe", Password: code,
})
```

Grant access only when this returns nil. Each call destroys only the
credentials passed to it. If the first call fails, destroy `code` yourself, as
shown.

## Add your own backend

Any function with the handler signature works. Read the password only inside
`WithBytes`, and do not keep or destroy it.

```go
custom := api.HandlerFunc(func(ctx context.Context, username string, password, _ enclave.ByteAccess) error {
	if password == nil {
		return api.ErrMissingCredentials
	}
	return password.WithBytes(func(p []byte) error {
		return checkPassword(ctx, username, p)
	})
})

backend := api.Backend{Name: "custom", Handler: custom}
```

The same approach serves counter-based (HOTP) codes, which need a stored
counter. Do not use `api.OTP` for them: it keeps no counter. See
[hotp_example.go](../../examples/otp/hotp_example.go).

## Handle failures

A failed login can carry errors from several backends. Test for the ones you
care about with `errors.Is`:

```go
switch {
case err == nil:
	// Authenticated.
case errors.Is(err, context.DeadlineExceeded):
	// The deadline passed. Some backends, such as PAM and OAuth, can report
	// another error, or none, when it passes during a call. LDAP reports
	// this one, unless the directory had already refused the login.
case errors.Is(err, radius.ErrRejected):
	// The RADIUS server refused the credentials.
default:
	// Show the user a generic message. The error can carry text from a
	// backend's server.
}
```

The service does not limit attempts or log them. Do both in your application.

## Troubleshooting

| Error | Cause and fix |
|---|---|
| `api: no authentication backends configured` | The backend list is empty. Register at least one. |
| `api: invalid backend at index N: no handler` | That entry's `Handler` is nil. |
| `api: invalid backend at index N: nil handler function` | That entry's `Handler` is a nil `api.HandlerFunc`. |
| `api: invalid backend at index N: ... adapter over a nil authenticator` | The authenticator given to the adapter is nil. Check the error of the backend's constructor before you use its result. |
| `api: invalid backend at index N: empty name` | That entry has no `Name`. Set one. |
| `api: invalid backend at index N: duplicate name "..."` | An earlier backend has the same name. Names are free-form, so give each its own. |
| `api: requested backend not configured` | `Backend` does not match a registered name. |
| `api: username and password are required` | One is missing, or the password was already used in an earlier `Login`. |
| `api: otp required` | The YubiKey output belongs in `OTP`, not `Password`. |
| Build fails on a missing PAM header | `pkg/api` imports `pkg/pam`, which needs the libpam headers when cgo is on. Install them (`libpam0g-dev` on Debian and Ubuntu), or build with `CGO_ENABLED=0` if you need neither the system PAM stack nor the native PKCS #11 provider: both need cgo. |
