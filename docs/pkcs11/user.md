# PKCS#11 user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

Check a user's PIN against a smart card, USB token or HSM.

## Prerequisites

- The token's PKCS#11 library, installed on the host and built for the same
  architecture as your program.
- An initialized token with a user PIN.
- A C toolchain, and a build with cgo and the `pkcs11` tag:

  ```bash
  CGO_ENABLED=1 go build -tags pkcs11 ./...
  ```

Libraries are commonly installed at these Linux paths; check your own system:

| Token | Library |
|---|---|
| SoftHSM | `/usr/lib/softhsm/libsofthsm2.so` |
| OpenSC smart cards | `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` |
| YubiKey PIV | `/usr/local/lib/libykcs11.so` |

On macOS, common paths are `/usr/local/lib/softhsm/libsofthsm2.so`,
`/Library/OpenSC/lib/opensc-pkcs11.so` and `/usr/local/lib/libykcs11.so`. On
Windows, the YubiKey library is commonly
`C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll`.

For an HSM, use the path in the vendor's client documentation.

## First login

Create a software token to try it out:

```bash
softhsm2-util --init-token --free --label MyToken --so-pin 5678 --pin 1234
```

Then log in to it:

```go
package main

import (
	"context"
	"log"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/pkcs11"
)

func main() {
	auth, err := pkcs11.NewAuthenticator(pkcs11.Config{
		ModulePath: "/usr/lib/softhsm/libsofthsm2.so",
		TokenLabel: "MyToken",
	}, nil)
	if err != nil {
		log.Fatal(err)
	}

	// Use a literal only to try it out. In a real program, pass the bytes you
	// read; NewMemory wipes them.
	pin, err := enclave.NewMemory([]byte("1234"))
	if err != nil {
		log.Fatal(err)
	}
	defer pin.Destroy()

	if err := auth.Authenticate(context.Background(), pin); err != nil {
		log.Printf("login failed: %v", err)
		return
	}
	log.Print("login succeeded")
}
```

`Authenticate` borrows the PIN and never destroys it, so destroy it yourself.
[Credentials](../credential-memory/user.md) explains how to hold the PIN.

`NewMemory` fails with `enclave.ErrLockedMemoryUnavailable` when the system
refuses to lock memory. See the
[operational requirements](../credential-memory/user.md#operational-requirements).

A longer program is in `examples/pkcs11`.

## Choose the token

Set `TokenLabel` or `Slot`. Prefer the label. To select by slot, set `Slot` to
the slot ID as a decimal string, for example `"0"`. The slot ID is not the
position in the list of slots. If both are set, `Slot` is used. List the tokens
and their labels with:

```bash
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --list-slots
```

For several tokens, build one `Authenticator` for each. Do not try one PIN on
each token in turn: every wrong PIN can use up an attempt on that token.

## Tell a wrong PIN from other failures

A wrong PIN matches `pkcs11.ErrInvalidPIN`. The built-in provider returns it for
the token's codes `CKR_PIN_INCORRECT`, `CKR_PIN_INVALID` and `CKR_PIN_LEN_RANGE`,
and the token's own code still matches beside it. For other answers, such as a
locked PIN, compare the error with the token's code. Use `errors.Is`, not `==`.

```go
import p11 "github.com/miekg/pkcs11" // needs cgo

switch {
case err == nil:
	// logged in
case errors.Is(err, pkcs11.ErrInvalidPIN):
	// wrong PIN; the token may count this attempt
case errors.Is(err, p11.Error(p11.CKR_PIN_LOCKED)):
	// too many failures; the PIN must be reset
default:
	// not logged in: for example the module, the token or the deadline failed
}
```

## Set a deadline

```go
ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()
err := auth.Authenticate(ctx, pin)
```

The deadline is checked while the login waits for its turn, before the PIN is
sent and before the logout. If it passes during the login, the call fails even when the token
accepted the PIN. It does not interrupt a token that is slow to answer.

The error then matches `context.DeadlineExceeded`, or `context.Canceled` if you
cancelled the context.

## Serve several logins

You can call `Authenticate` from several goroutines. The built-in provider runs
one login at a time in the process, also across `Authenticator` values and
libraries, and the others wait. A token that is slow to answer delays them, so
[set a deadline](#set-a-deadline): a login still waiting when it passes fails
without using up a PIN attempt.

Other code in your program must not use the same library during a login.

## Use it with the login service

The [login service](../service-api/user.md) takes the PIN in the `Password`
field. Its package also imports the PAM backend, so a build with cgo needs the
PAM headers (`libpam0g-dev` on Debian and Ubuntu).

```go
service, err := api.NewService(api.Config{
	Backends: []api.Backend{
		{Name: api.BackendPKCS11, Handler: api.PKCS11(auth)},
	},
})
if err != nil {
	// Login was not reached, so the PIN is still yours to destroy.
	return errors.Join(err, pin.Destroy())
}

err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendPKCS11,
	Username: "alice", // required, but not checked against the token
	Password: pin,     // Login takes ownership and destroys it
})
```

Name the backend in each request. Without it, the service tries its backends in
order and may offer another backend's password to the token as a PIN, which can
use up the token's attempts.

## Avoid lockouts

- Limit attempts in your application to fewer than the token allows. Many
  tokens lock after a handful of failures.
- Change factory PINs before use, such as `123456` on a YubiKey PIV.
- Decide who holds the PUK or SO PIN needed to unlock a token.
- Let only administrators write the library file or change its path.

## Troubleshooting

| Message | What to do |
|---|---|
| `pkcs11: system provider unavailable; …` | Build with cgo and `-tags pkcs11`. |
| `pkcs11: module path must not be empty` | Set `ModulePath`. |
| `pkcs11: either token label or slot must be specified` | Set `TokenLabel` or `Slot`. |
| `pkcs11: invalid slot: …` | Set `Slot` to a decimal slot ID, such as `0`. |
| `pkcs11: pin must not be empty` | Pass a PIN that is not nil and not destroyed. |
| `pkcs11: failed to load module` | Check that the file exists, is readable, is a PKCS#11 library, and matches the program's architecture (`file <path>`). |
| `pkcs11: token not found` | Insert the token, check that it is initialized, then compare its label with your configuration. |
| `CKR_SLOT_ID_INVALID`, `CKR_TOKEN_NOT_PRESENT` | Compare `Slot` with the [slot IDs](#choose-the-token), and check that the token is inserted. |
| `pkcs11: invalid PIN: …` (`CKR_PIN_INCORRECT`, `CKR_PIN_INVALID`, `CKR_PIN_LEN_RANGE`) | Check the PIN before trying again. |
| `CKR_PIN_LOCKED` | Unlock the token with its PUK or SO PIN, using the vendor's tool. Reinitializing a token destroys its keys. |
| `CKR_CRYPTOKI_ALREADY_INITIALIZED` | Other code in the process is using the library. Do not use it during a login. |
| `CKR_SESSION_HANDLE_INVALID`, `CKR_DEVICE_REMOVED` | Check that the token stays connected, then log in again. |

## References

- [PKCS#11 v2.40 base specification](http://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/pkcs11-base-v2.40.html)
- [SoftHSM](https://www.opendnssec.org/softhsm/)
- [OpenSC](https://github.com/OpenSC/OpenSC/wiki)
- [YubiKey PIV](https://developers.yubico.com/PIV/)
