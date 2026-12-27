# RADIUS: user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Check logins against a RADIUS server, by password or by client certificate.

## Before you start

You need:

- The server's address with its port. The usual ports are 1812 for UDP and 2083 for RadSec.
- The shared secret the server has for this client. For UDP, use at least 32 random characters, a different secret for each client, and change it from time to time. For RadSec, RFC 6614 fixes it to `radsec`.
- For RadSec, the CA that signed the server's certificate, and a client certificate and key if the server asks for them. RFC 6614 §2.3 requires mutual authentication, so expect it to ask.
- For EAP-TLS, a client certificate and key, and the CA and name of the server's EAP certificate. EAP-TLS must be enabled on the server for this user. It need not be the method the server offers first: the client asks for it.
- Permission to lock memory; see [credentials](../credential-memory/user.md#operational-requirements).

This backend is not available when FIPS is active (`GODEBUG=fips140=only`); see [FIPS](../fips/user.md).

## First login with a password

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

	"github.com/jeremyhahn/go-auth/pkg/radius"
)

func main() {
	raw, err := os.ReadFile("radius-secret")
	if err != nil {
		log.Fatal(err)
	}
	sharedSecret, err := enclave.NewMemory(bytes.TrimSpace(raw)) // wipes what it is given
	if err != nil {
		log.Fatal(err)
	}

	// The authenticator takes over sharedSecret and destroys it, even on error.
	auth, err := radius.NewAuthenticator(
		"radius.example.com:1812",
		sharedSecret,
		radius.WithRetry(3*time.Second),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close()

	// A literal is only for this example.
	password, err := enclave.NewMemory([]byte("password"))
	if err != nil {
		log.Fatal(err)
	}
	defer password.Destroy() // Authenticate only borrows it

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = auth.Authenticate(ctx, "alice", password)
	switch {
	case err == nil:
		log.Println("login accepted")
	case errors.Is(err, radius.ErrRejected):
		log.Println("login refused by the server")
	case errors.Is(err, context.DeadlineExceeded):
		log.Println("no valid answer in time")
	default:
		log.Printf("login failed: %v", err)
	}
}
```

Create one authenticator and reuse it for all logins; it is safe for concurrent use. It does not limit or record login attempts, so do both in your application. The later snippets leave out imports and error checks already shown.

**Always set a deadline.** Without one, a server that does not answer blocks the login forever. UDP can lose packets, so also set `WithRetry` to an interval shorter than the deadline; by default nothing is sent again.

## Encrypt the traffic with RadSec

Plain RADIUS shows usernames to anyone on the path and protects passwords only weakly. Prefer RadSec where the server supports it.

```go
caPEM, err := os.ReadFile("ca.pem")
if err != nil {
	log.Fatal(err)
}
roots := x509.NewCertPool()
if !roots.AppendCertsFromPEM(caPEM) {
	log.Fatal("no certificate found in ca.pem")
}

auth, err := radius.NewAuthenticator(
	"radius.example.com:2083",
	sharedSecret,
	radius.WithTLSConfig(&tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	}),
	radius.WithDialTimeout(5*time.Second),
)
```

If the server asks for a client certificate, load it with `tls.LoadX509KeyPair` and add it to `Certificates`. The shared secret is still required and must match the server's: use `radsec`, the value RFC 6614 §2.3 sets, unless the server is configured with another. That value is public, so the certificate check is what proves the server's identity: never set `InsecureSkipVerify` in production. Leave `WithRetry` out here: TCP already resends.

## Log in with a certificate (EAP-TLS)

```go
cert, err := tls.LoadX509KeyPair("client.pem", "client.key")
if err != nil {
	log.Fatal(err)
}

auth, err := radius.NewAuthenticator(
	"radius.example.com:1812",
	sharedSecret,
	radius.WithEAPTLS(&radius.EAPTLSConfig{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      roots,
			ServerName:   "radius.example.com", // the name in the server's EAP certificate
			MinVersion:   tls.VersionTLS12,
		},
	}),
	radius.WithRetry(3*time.Second),
)
if err != nil {
	log.Fatal(err)
}

err = auth.Authenticate(ctx, "alice@example.com", nil) // no password
```

- Set `ServerName`; without it the handshake fails.
- The certificate belongs to the authenticator, so every login through it proves the same identity. Do not use one authenticator to tell several users apart.
- Setting `Identity` sends that name and ignores the username you pass. Leave it empty unless you want that.
- `OuterIdentity` changes only the RADIUS User-Name. It does not hide the identity, which is still sent in clear. For privacy, combine EAP-TLS with RadSec by adding `WithTLSConfig`.
- Lower `FragmentSize` from its default of 1010 if packets are dropped on a path with a small MTU. There is rarely a reason to raise it.

## Use several servers

Create one authenticator per server, each with its own copy of the shared secret, and give each attempt its own deadline. Try the next server on any error except `radius.ErrRejected`: a rejection is an answer, and repeating it elsewhere can lock the account.

## Use it through the service API

```go
service, err := api.NewService(api.Config{
	Backends: []api.Backend{{Name: api.BackendRADIUS, Handler: api.RADIUS(auth)}},
})
if err != nil {
	// Login was not reached, so the password is still yours to destroy.
	return errors.Join(err, password.Destroy())
}
err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendRADIUS,
	Username: username,
	Password: password,
})
```

`Login` destroys the password it is given, so do not use it again. It also insists on a password, so an EAP-TLS login made this way needs a placeholder, which is not sent.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `radius: access rejected` | Wrong username or password, a locked or expired account, or server policy. With EAP-TLS, usually also a failed handshake: an untrusted or expired certificate on either side, or a wrong or missing `ServerName` |
| The deadline passes | Wrong address, a firewall, a server that does not know this client, or a **wrong shared secret**: replies that do not verify are ignored |
| `radius: non-authentic response` | Wrong shared secret, seen when `WithMaxPacketErrors` is set. Setting it to a small number is a quick way to tell this from a dead server |
| `connection refused` over UDP | Nothing listens on that port. The login can fail at once, even with `WithRetry` |
| A TLS or certificate error at once | RadSec: the server's certificate is untrusted or does not match the address |
| `radius: eap-tls exceeded the maximum number of round trips` | The EAP-TLS conversation does not end. Check that EAP-TLS is enabled on the server, the certificates and `ServerName`, then the server's log. The server may also be answering without a valid Message-Authenticator, for example because it does not support EAP: such replies are discarded |
| `radius: unexpected response code Access-Challenge` | The server wants a second step, such as a one-time code. This is not supported with a password login |
| `radius: secret must not be empty` | No shared secret was given, or it was already used and destroyed. Each authenticator needs its own |
| `radius.ErrFIPSUnsupported` | FIPS is active; use another backend. No RADIUS option or transport avoids this |
| `enclave.ErrLockedMemoryUnavailable` | The process may not lock enough memory; see [credentials](../credential-memory/user.md#operational-requirements) |

To test the server and secret outside your program, FreeRADIUS ships a client. Its arguments show in the process list, so use a test account:

```bash
radtest alice password radius.example.com 0 shared-secret
```

Two complete programs are in the repository: `examples/radius/pap_example.go` and `examples/radius/eap_tls_example.go`.

On a FreeRADIUS server, `radiusd -X` (`freeradius -X` on Debian) prints each request and the reason for its answer.
