# LDAP: user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

Check a username and password against an LDAP directory such as OpenLDAP or Active Directory.

## Before you start

You need:

- The directory's URL, such as `ldaps://ldap.example.com`.
- The DN pattern your users share, such as `uid=%s,ou=users,dc=example,dc=com`. If they do not share one, this backend cannot find them: it does not search.
- The CA certificate that signed the directory's certificate, unless the system already trusts it.
- Permission to lock memory; see [credentials](../credential-memory/user.md#operational-requirements).

## First login

```go
package main

import (
	"context"
	"log"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"

	ldapauth "github.com/jeremyhahn/go-auth/pkg/ldap"
)

func main() {
	auth, err := ldapauth.NewAuthenticator(
		"ldaps://ldap.example.com",
		ldapauth.WithUserDNTemplate("uid=%s,ou=users,dc=example,dc=com"),
		ldapauth.WithTimeout(5*time.Second),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close()

	// A literal is only for this example. Read real passwords into a []byte;
	// NewMemory wipes it.
	password, err := enclave.NewMemory([]byte("password"))
	if err != nil {
		log.Print(err)
		return
	}
	defer password.Destroy()

	if err := auth.Authenticate(context.Background(), "alice", password); err != nil {
		log.Printf("login refused: %v", err)
		return
	}
	log.Println("login accepted")
}
```

Create one authenticator and reuse it for all logins. The later snippets leave out imports and error checks already shown.

## Choose a transport

| Transport | URL | Extra options |
|---|---|---|
| LDAPS | `ldaps://ldap.example.com` | none |
| StartTLS | `ldap://ldap.example.com` | `WithStartTLS` |
| Clear text | `ldap://ldap.example.com` | none; passwords cross the network readable |

Use LDAPS where the directory offers it, and never use clear text in production.

### Trust a private CA

```go
caPEM, err := os.ReadFile("ca.pem")
if err != nil {
	log.Fatal(err)
}
roots := x509.NewCertPool()
if !roots.AppendCertsFromPEM(caPEM) {
	log.Fatal("no certificate found in ca.pem")
}
tlsConfig := &tls.Config{
	RootCAs:    roots,
	MinVersion: tls.VersionTLS12,
}

auth, err := ldapauth.NewAuthenticator(
	"ldaps://ldap.example.com",
	ldapauth.WithUserDNTemplate("uid=%s,ou=users,dc=example,dc=com"),
	ldapauth.WithTLSConfig(tlsConfig),
)
```

The certificate must carry the host name in the URL. If it carries another name, such as when you connect by IP address, set `ServerName` to that name.

If the directory asks for a client certificate, load it with `tls.LoadX509KeyPair` and add it to `Certificates`. Never set `InsecureSkipVerify` outside a test.

### Use StartTLS

```go
auth, err := ldapauth.NewAuthenticator(
	"ldap://ldap.example.com",
	ldapauth.WithUserDNTemplate("uid=%s,ou=users,dc=example,dc=com"),
	ldapauth.WithStartTLS(),
	ldapauth.WithTLSConfig(tlsConfig), // only for a private CA, as above
)
```

## Handle usernames safely

Before each login, accept only the characters your usernames use, and escape the name with go-ldap:

```go
import "github.com/go-ldap/ldap/v3"

err := auth.Authenticate(ctx, ldap.EscapeDN(username), password)
```

Escape only when the template builds a DN, not for the Active Directory `user@domain` form below.

## Bind a service account first

```go
raw, err := os.ReadFile("/run/secrets/ldap-service-password")
if err != nil {
	log.Fatal(err)
}
servicePassword, err := enclave.NewMemory(bytes.TrimSpace(raw)) // wipes the bytes it is given
if err != nil {
	log.Fatal(err)
}
auth, err := ldapauth.NewAuthenticator(
	"ldaps://ldap.example.com",
	ldapauth.WithUserDNTemplate("uid=%s,ou=users,dc=example,dc=com"),
	ldapauth.WithServiceAccount("cn=service,dc=example,dc=com", servicePassword),
)
```

The authenticator takes over `servicePassword`. `Close` destroys it, and so does `NewAuthenticator` when it fails. Do not reuse it.

Give the service account no more rights than the bind needs. The backend looks nothing up with it.

## Connect to Active Directory

Active Directory also accepts a user principal name in place of a DN, so the template can be:

```go
ldapauth.WithUserDNTemplate("%s@example.com")
```

A DN template such as `cn=%s,cn=Users,dc=example,dc=com` works only if the username is the entry's common name. For the global catalog, put its port in the URL: `ldaps://dc.example.com:3269`.

## Limit how long a login takes

Set `WithTimeout`, or give each call a context with a deadline. Either one ends the login wherever it is, and the shorter one wins. With neither, a server that stops answering holds the login, and `Close`, for ever.

## Tell a wrong password from an outage

```go
err := auth.Authenticate(ctx, username, password)
switch {
case err == nil:
	// logged in
case errors.Is(err, ldapauth.ErrInvalidCredentials):
	// the directory refused this username and password
case errors.Is(err, context.DeadlineExceeded):
	// no answer in time: refuse the login, and alert
default:
	// anything else, a refused service account included:
	// refuse the login, and log err
}
```

Show users the same message in every case. Log the details.

## Use several servers

The backend talks to one server. To fail over, create one authenticator per server and give each its own service-account password.

Try the next server only when the error matches neither `ldapauth.ErrInvalidCredentials` nor result code 49, and does not start with `ldap: user bind failed`; otherwise one mistyped password can count several times towards an account lockout. A code 49 that arrives after the context ended or once `Close` began does not match `ErrInvalidCredentials`, yet the directory did refuse the password; a code 49 from a refused service account is a configuration fault to repair, so stopping there is right too. An error that starts with `ldap: user bind failed` leaves it open whether the server counted the password, so the safe choice is not to try it on another server.

```go
import "github.com/go-ldap/ldap/v3"

func tryNextServer(err error) bool {
	return !errors.Is(err, ldapauth.ErrInvalidCredentials) &&
		!ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) &&
		!strings.HasPrefix(err.Error(), "ldap: user bind failed")
}
```

## Use it through the service API

```go
service, err := api.NewService(api.Config{
	Backends: []api.Backend{{Name: api.BackendLDAP, Handler: api.LDAP(auth)}},
})
if err != nil {
	// Login was not reached, so the password is still yours to destroy.
	return errors.Join(err, password.Destroy())
}
err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendLDAP,
	Username: username,
	Password: password,
})
```

`Login` destroys the password it is given, so do not use it again.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `ldap: user DN template must be configured` (`ErrMissingTemplate`) | `WithUserDNTemplate` is missing |
| `ldap: user DN template must contain exactly one %s` (`ErrInvalidTemplate`) | The template has no `%s`, more than one, or another `%` verb. `NewAuthenticator` refuses it. Write a percent sign as `%%` |
| `ldap: service account DN must be provided` | `WithServiceAccount` was given an empty name. Leave the option out if you need no service bind |
| `ldap: dial failed` | A malformed URL, an unknown scheme or a URL without a host, a wrong host or port, a firewall, or, with `ldaps://`, a certificate that is untrusted or does not match the host |
| `ldap: starttls failed` | The server does not offer StartTLS, or its certificate is untrusted or does not match the host |
| `ldap: service bind failed` | Wrong service-account DN or password, or the connection failed during the bind |
| `ldap: user bind failed` with a password known to be right | The template does not match the user's real DN, the account is locked or expired, or the connection failed during the bind. The template must contain `%s` exactly once; one that does not fails in `NewAuthenticator` with `ErrInvalidTemplate`, before any login |
| `context deadline exceeded` | The server did not answer in time. The start of the message names the step |
| A login hangs | The server is not answering, and neither `WithTimeout` nor a context deadline is set |
| `enclave.ErrLockedMemoryUnavailable` | The process may not lock enough memory; see [credentials](../credential-memory/user.md#operational-requirements) |

To check a DN and password outside your program, `-W` prompts for the password:

```bash
ldapwhoami -x -H ldaps://ldap.example.com -D "uid=alice,ou=users,dc=example,dc=com" -W
```
