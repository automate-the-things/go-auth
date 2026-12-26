# Service API user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Use the service API to offer one or more authentication backends through a
single `Login` call. The [project README](../../README.md) covers installation
and has a complete first program.

## Register backends

Build each authenticator with its own package, wrap it in the matching adapter
and give it a name. You keep ownership of the authenticators, so close them at
shutdown.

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
| OTP | The code | The code, if you prefer to send it here |
| YubiKey | Any non-empty value; it is not checked | The YubiKey output |

OAuth, OTP, PKCS #11, TPM 2.0 and YubiKey do not check `Username`. Confirm
yourself that the token or device belongs to the user.

## Fall back through several backends

Leave `Backend` empty to try every backend in the order you registered them.
The first success wins. Each backend that is tried receives the password, so
register only backends that may see it, and do not mix in one that ignores the
username.

## Require two factors

The service accepts a login as soon as one backend does. To require two
factors, call `Login` once for each, name the backend each time, and accept the
user only if both succeed.

`api.OTP` does not remember accepted codes, so a TOTP code would work again
until it leaves the skew window. Register this handler in place of
`api.OTP(totp)`. It records the code itself, because `Login` destroys the code
before it returns:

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
counter. Do not use `api.OTP` for them: it keeps no counter. See `examples/otp/hotp_example.go`.

## Handle failures

A failed login can carry errors from several backends. Test for the ones you
care about with `errors.Is`:

```go
switch {
case err == nil:
	// Authenticated.
case errors.Is(err, context.DeadlineExceeded):
	// The deadline passed. Some backends, such as LDAP, PAM and OAuth, can
	// report another error, or none, when it passes during a call.
case errors.Is(err, radius.ErrRejected):
	// The RADIUS server refused the credentials.
default:
	// Show the user a generic message. Before you log err, check each
	// backend's engineering page: some errors must not be logged as they are.
}
```

The service does not limit attempts or log them. Do both in your application.

## Troubleshooting

| Error | Cause and fix |
|---|---|
| `api: no authentication backends configured` | The backend list is empty. Register at least one. |
| `api: duplicate backend name "..."` | Two backends share a name. Names are free-form, so give each its own. |
| `api: backend at index N has no handler` | That entry's `Handler` is nil. |
| `api: requested backend not configured` | `Backend` does not match a registered name. |
| `api: username and password are required` | One is missing, or the password was already used in an earlier `Login`. |
| `api: otp required` | The YubiKey code belongs in `OTP`, not `Password`. |
| Build fails on a missing PAM header | See [Build tags and cgo](../../README.md#build-tags-and-cgo). |
