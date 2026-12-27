# go-auth

go-auth is a Go library that checks credentials against external
authentication systems and hardware tokens. Each backend is its own package,
and `pkg/api` puts any number of them behind one `Login` call.

Passwords, PINs, one-time codes, shared secrets, API keys, seeds and tokens are
passed in locked, non-swappable memory as a
[go-enclave](https://github.com/jeremyhahn/go-enclave) `enclave.ByteAccess`.
[Using credential memory](docs/credential-memory/user.md) explains how to build
one and who destroys it. Some dependencies still copy a credential into ordinary
memory; the [residue register](docs/security/credential-residues.md) lists those
places. TLS private keys are not covered: they stay in the `tls.Config` you
supply.

## Features

| Feature | Package | What it does |
|---|---|---|
| [Service API](docs/service-api/user.md) | `pkg/api` | Routes a login to one named backend, or tries each in order |
| [LDAP](docs/ldap/user.md) | `pkg/ldap` | Binds as the user, over LDAPS, StartTLS or plain LDAP |
| [OAuth 2.0 / OIDC](docs/oauth.md) | `pkg/oauth` | Validates tokens and runs the client credentials, password and authorization code (PKCE) flows |
| [OTP](docs/otp/user.md) | `pkg/otp` | Generates and checks TOTP and HOTP codes |
| [PAM](docs/pam/user.md) | `pkg/pam` | Authenticates against the system's PAM stack |
| [PKCS #11](docs/pkcs11/user.md) | `pkg/pkcs11` | Logs in to a smart card or HSM with a PIN |
| [RADIUS](docs/radius/user.md) | `pkg/radius` | PAP and EAP-TLS, over UDP or TLS (RadSec). For EAP-TLS, the server must offer it as its first EAP method |
| [TACACS+](docs/tacacs/user.md) | `pkg/tacacs` | ASCII login at a chosen privilege level |
| [TPM 2.0](docs/tpm2/user.md) | `pkg/tpm2` | Unseals a PCR-bound object through a TPM provider that you supply |
| [YubiKey OTP](docs/yubikey/user.md) | `pkg/yubikey` | Checks a YubiKey one-time password with YubiCloud or your own validator |

The library verifies credentials. It does not manage users, sessions or
permissions.

## Install

```bash
go get github.com/jeremyhahn/go-auth/pkg/api
```

go-auth needs Go 1.27.5 or newer, and a host that lets the process lock
memory. If memory cannot be locked, building a credential fails with
`enclave.ErrLockedMemoryUnavailable`; see
[Operational requirements](docs/credential-memory/user.md#operational-requirements) for
the limit to set.

## Quick start

This program checks a TOTP code through the service API. It needs no server.
Save it as `main.go` in your module, then run `go mod tidy` and `go run .`:

```go
package main

import (
	"context"
	"fmt"
	"log"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/api"
	"github.com/jeremyhahn/go-auth/pkg/otp"
)

func main() {
	seed, err := otp.GenerateProtectedSecret()
	if err != nil {
		log.Fatal(err)
	}

	// The authenticator owns the seed from here; Close destroys it.
	totp, err := otp.NewAuthenticator(otp.Config{
		Type:        otp.TypeTOTP,
		Seed:        seed,
		Issuer:      "ExampleApp",
		AccountName: "user@example.com",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer totp.Close()

	service, err := api.NewService(api.Config{
		Backends: []api.Backend{{Name: api.BackendOTP, Handler: api.OTP(totp)}},
	})
	if err != nil {
		log.Print(err)
		return
	}

	// Stand in for the code a user reads from an authenticator app.
	code, err := totp.Generate()
	if err != nil {
		log.Print(err)
		return
	}
	submitted, err := enclave.NewMemory([]byte(code))
	if err != nil {
		log.Print(err)
		return
	}

	// Login owns the submitted code and destroys it before returning.
	err = service.Login(context.Background(), api.LoginRequest{
		Backend:  api.BackendOTP,
		Username: "user@example.com",
		Password: submitted,
	})
	if err != nil {
		log.Print(err)
		return
	}
	fmt.Println("authenticated")
}
```

A TOTP code stays valid for about 90 seconds with the defaults, and go-auth
keeps no record of the codes it accepted. In a real service, first check the
code, then record it as used, and refuse the login if it was used before. See
[Check a TOTP code](docs/otp/user.md#check-a-totp-code).

[examples/](examples/README.md) has a program for each backend.

## Build tags and cgo

| Feature | Real implementation is built with | Otherwise |
|---|---|---|
| PAM | cgo and the libpam headers (`libpam0g-dev` on Debian) | Compiles, but needs a `SessionOpener` that you supply |
| PKCS #11 | cgo and the `pkcs11` build tag | Compiles, but needs a `SessionProvider` that you supply |
| All others | No cgo, no tag | |

`pkg/api` imports every backend, so a program that uses it with cgo enabled
needs the libpam headers even if it never calls PAM. Build with
`CGO_ENABLED=0` if you need neither PAM nor PKCS #11:

```bash
CGO_ENABLED=0 go build ./...
CGO_ENABLED=1 go build -tags pkcs11 ./...   # with PAM and PKCS #11
```

FIPS 140-3 needs no separate build tag. RADIUS, TACACS+ and the YubiCloud
validator refuse to run under `GODEBUG=fips140=only`, but not under
`fips140=on`. OTP then needs SHA-256 or SHA-512 and a seed of at least 14 bytes,
so the quick start above, which uses the SHA-1 default, is refused. See
[Using FIPS 140-3](docs/fips/user.md#check-your-backends).

## Documentation

- [Documentation index](docs/README.md)
- [Roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md)

## Development

```bash
make build              # compile every package
make lint               # formatting, linters and workflow checks
make test               # lint, then the unit tests of the backend packages
make integration-test   # integration suites; all but OTP and YubiKey need Docker
```

## Support

Please consider supporting this project for ongoing success and sustainability. I'm a passionate open source contributor making a professional living creating free, secure, scalable, robust, enterprise grade, distributed systems and cloud native solutions.

I'm also available for international consulting opportunities. Please let me know how I can assist you or your organization in achieving your desired security posture and technology goals.

https://github.com/sponsors/jeremyhahn

https://www.linkedin.com/in/jeremyhahn

## License

Apache License 2.0; see [LICENSE.md](LICENSE.md).
