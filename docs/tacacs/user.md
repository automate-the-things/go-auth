# Using TACACS+

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Use this backend to check logins against an existing TACACS+ server, typically
one that already controls access to network devices.
[RADIUS](../radius/user.md) is the usual alternative for Wi-Fi and VPN access.

## Before you start

You need:

- the server's host name and port, normally TCP 49;
- the shared secret the server holds for this client;
- a server that accepts ASCII logins from this host;
- a protected network path, such as a VPN, IPsec or an isolated management
  network. TACACS+ obfuscates traffic but does not secure it;
- a deployment that does not enforce FIPS 140-3. TACACS+ cannot run there; see
  [FIPS 140-3](../fips/user.md).

Use a random secret of 32 characters or more, a different one for each client,
and change it from time to time. Keep it in a secret manager or a file with
restricted permissions. Let only the clients reach TCP 49 on the server.

## Check a login

```go
package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/tacacs"
)

func main() {
	raw, err := os.ReadFile("/run/secrets/tacacs-secret")
	if err != nil {
		log.Fatal(err)
	}
	sharedSecret, err := enclave.NewMemory(bytes.TrimSpace(raw))
	if err != nil {
		log.Fatal(err)
	}

	// The authenticator now owns sharedSecret. Do not reuse or destroy it.
	auth, err := tacacs.NewAuthenticator("tacacs.example.com:49", sharedSecret,
		tacacs.WithTimeout(5*time.Second))
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close()

	password, err := enclave.NewMemory([]byte("password"))
	if err != nil {
		log.Fatal(err)
	}
	defer password.Destroy() // the password stays yours

	// Always set a deadline: it is the only limit on a silent server.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = auth.Authenticate(ctx, "alice", password)
	switch {
	case err == nil:
		log.Println("accepted")
	case errors.Is(err, tacacs.ErrAuthenticationFailed):
		log.Println("rejected")
	default:
		// The error can hold text from the server. %q stops it forging log lines.
		log.Printf("could not check the login: %q", err)
	}
}
```

Create the authenticator once and share it between requests.
[Credentials](../credential-memory/user.md) explains how to load secrets safely, and its
[operational requirements](../credential-memory/user.md#operational-requirements) cover
locked memory.

## Request a privilege level

The default level is 1. By convention 0 is minimal, 1 is a normal user and 15
is full administration. Levels 2 to 14 are free for your own use. The server
decides what each means.

```go
auth, err := tacacs.NewAuthenticator("tacacs.example.com:49", sharedSecret,
	tacacs.WithPrivLevel(15))
```

The level is fixed for the authenticator. For a second level, create a second
authenticator with its own copy of the secret.

## Use a custom connection

Supply a dialer to go through a proxy or set socket options:

```go
dialer := &net.Dialer{Timeout: 5 * time.Second}
auth, err := tacacs.NewAuthenticator("tacacs.example.com:49", sharedSecret,
	tacacs.WithDialContext(dialer.DialContext))
```

## Fail over between servers

Create one authenticator per server, each with its own copy of the secret, and
try them in order. Stop when a server rejects the login. Trying the next one
would turn one wrong password into several failed attempts.

```go
func login(ctx context.Context, servers []*tacacs.Authenticator, user string, password enclave.ByteAccess) error {
	err := errors.New("no TACACS+ servers configured")
	for _, server := range servers {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = server.Authenticate(attempt, user, password)
		cancel()
		if err == nil || errors.Is(err, tacacs.ErrAuthenticationFailed) {
			return err
		}
	}
	return err
}
```

## Use it as a service backend

```go
service, err := api.NewService(api.Config{
	Backends: []api.Backend{
		{Name: api.BackendTACACS, Handler: api.TACACS(auth)},
	},
})
if err != nil {
	// Login was not reached, so the password is still yours to destroy.
	return errors.Join(err, password.Destroy())
}

// Login takes ownership of the password and destroys it.
err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendTACACS,
	Username: "alice",
	Password: password,
})
```

## Troubleshooting

| Symptom | What to check |
|---|---|
| `connection refused` | The address and port, that the server is running, and firewall rules for TCP 49 |
| `tacacs: authentication failed` | The server rejected the login: check the password, the account and the privilege level it may use, then the server's log |
| `bad secret or packet`, `session closed` or `tacacs: unsupported reply status` | Most often the shared secret differs from the server's, or the server does not know this client. `unsupported reply status` can also mean that the server sent FOLLOW, which points to another server. `session closed` can also mean that the server closed the connection without a reply, or asked to restart the login after a prompt, which is not supported |
| `context deadline exceeded`, or `i/o timeout` from `dial` | The server did not accept the connection or answer before your context deadline. Check its load and the network, or allow more time in the context. Raising `WithTimeout` does not help |
| `i/o timeout` from `read` | A reply started but did not finish within `WithTimeout`. Check the network, or raise `WithTimeout` |
| The call never returns | No deadline was set on the context |
| `tacacs: session unexpectedly nil during restart` | The server asked to restart the login, which is not supported. Check that it allows ASCII logins |
| `tacacs: ` followed by other text | An error message from the server; see its log |
| An error matching `tacacs.ErrFIPSUnsupported` | FIPS is enforced in this deployment. Use another backend |
