# go-auth examples

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

One or more small programs for each authentication backend. They use
placeholder servers and credentials, so edit the values before you expect a
login to succeed. The [user guides](../docs/README.md) explain each backend.

## Available examples

| Backend | Program | Shows | Needs | Guide |
|---|---|---|---|---|
| Service API | `api/multi_backend_example.go` | OTP and OAuth backends, fallback and choosing a backend | [libpam headers or no cgo](#programs-that-import-the-service-api) | [service API](../docs/service-api/user.md) |
| OAuth | `oauth/token_validation_example.go` | Validating a JWT with JWKS, directly and through the service API | A token from your provider; [libpam headers or no cgo](#programs-that-import-the-service-api) | [OAuth](../docs/oauth/user.md) |
| | `oauth/client_credentials_example.go` | Getting a token for a service | A client ID and secret | [OAuth](../docs/oauth/user.md#get-a-token-for-a-service) |
| | `oauth/pkce_example.go` | Building the login URL with PKCE; the callback and code exchange are shown only as text | A client with a redirect URI | [OAuth](../docs/oauth/user.md#log-a-user-in) |
| OTP | `otp/totp_example.go` | Time-based codes | Nothing | [OTP](../docs/otp/user.md) |
| | `otp/hotp_example.go` | Counter-based codes | Nothing | [OTP](../docs/otp/user.md) |
| PAM | `pam/basic_example.go` | A system login | cgo, the libpam headers, a system user | [PAM](../docs/pam/user.md) |
| LDAP | `ldap/basic_example.go` | A bind over `ldap://`, then one with StartTLS | An LDAP server | [LDAP](../docs/ldap/user.md) |
| RADIUS | `radius/pap_example.go` | A PAP login | A RADIUS server | [RADIUS](../docs/radius/user.md) |
| | `radius/eap_tls_example.go` | A certificate login with EAP-TLS | A RADIUS server, a client certificate and key | [RADIUS](../docs/radius/user.md#log-in-with-a-certificate-eap-tls) |
| TACACS+ | `tacacs/basic_example.go` | A login, then one with a privilege level | A TACACS+ server | [TACACS+](../docs/tacacs/user.md) |
| PKCS#11 | `pkcs11/basic_example.go` | A PIN login, by token label and by slot | A PKCS#11 library, a token, cgo and the `pkcs11` build tag | [PKCS#11](../docs/pkcs11/user.md) |
| YubiKey | `yubikey/basic_example.go` | Checking a YubiKey OTP | A YubiKey and YubiCloud API credentials | [YubiKey](../docs/yubikey/user.md) |
| TPM 2.0 | `tpm2/basic_example.go` | Unsealing an object with PCR checks | A TPM, and a provider that you supply | [TPM 2.0](../docs/tpm2/user.md) |

## Run an example

You need Go 1.27.5 or later. Run a program by its file name, from its own
directory:

```bash
cd examples/otp
go run totp_example.go
```

Some directories hold several programs, so `go run .` does not work everywhere.

The process must be allowed to lock memory. If a program fails with a
locked-memory error, see
[operational requirements](../docs/credential-memory/user.md#operational-requirements).

### Programs that import the service API

`pkg/api` imports every backend, including PAM. With cgo enabled, the build
needs the libpam headers. Either install them (see [PAM](#pam)) or turn cgo off:

```bash
cd examples/api
CGO_ENABLED=0 go run multi_backend_example.go
```

The same applies to `oauth/token_validation_example.go`.

### PAM

```bash
apt-get install libpam0g-dev # Debian and Ubuntu
cd examples/pam
CGO_ENABLED=1 go run basic_example.go
```

### OAuth and YubiKey

Some of these programs log the error from a failed login as it is. Do not copy
that into a service: the text can contain request details or the provider's
response. The [OAuth](../docs/oauth/engineering.md#observability) and
[YubiKey](../docs/yubikey/engineering.md) pages say what to log instead.

The JWT configurations in `oauth/token_validation_example.go` and
`api/multi_backend_example.go` leave out checks that a service needs. Set
`Issuer` and `Audience`, and add `exp` to `RequiredClaims`; see
[Accept bearer tokens](../docs/oauth/user.md).

### LDAP

Set the server URL and the user DN template.

The second half of the example uses StartTLS, which also needs the server's name
to check its certificate. Import `crypto/tls` and add this option next to
`WithStartTLS()`, with your server's name:

```go
ldapauth.WithTLSConfig(&tls.Config{
	ServerName: "ldap.example.com",
	MinVersion: tls.VersionTLS12,
}),
```

### RADIUS and TACACS+

Set the server address and the shared secret. The address must include the port;
there is no default. Servers usually listen on 1812 for RADIUS and 49 for
TACACS+.

For EAP-TLS, also set the client certificate and key paths. In the example's
`tls.Config`, set `RootCAs` to your CA, `ServerName` to the name in the RADIUS
server's certificate, and `InsecureSkipVerify` to `false`.

### PKCS#11

SoftHSM is enough to try it. This creates a token with the label and PIN that
the first half of the example uses:

```bash
apt-get install softhsm2
softhsm2-util --init-token --free --label MyToken --so-pin 5678 --pin 1234
cd examples/pkcs11
CGO_ENABLED=1 go run -tags pkcs11 basic_example.go
```

Set the module path to your library. The second half selects a token by slot;
take the slot number from `softhsm2-util --show-slots`.

### YubiKey

Get a client ID and API key from <https://upgrade.yubico.com/getapikey/>, set
them in the example, and replace the OTP with a fresh one from your key.

go-auth's tests do not contact the live YubiCloud service, so confirm a login
with your own credentials and key first.

### TPM 2.0

go-auth ships no TPM provider. As written, the example stops with
`tpm2: system provider unavailable; configure a TPM provider`. Pass your own
`tpm2.TPMProvider` to `tpm2.NewAuthenticator` in place of `nil`. The
[integration test](../test/integration/tpm2/tpm2_integration_test.go) has one
built on go-tpm.

The example expects an object at handle `0x81000001`, sealed to SHA-256 PCRs 7
and 14, on `/dev/tpmrm0`. Change these values to match the object that you
[seal](../docs/tpm2/user.md#seal-an-object).

## What the examples have in common

- **Credentials.** Passwords, PINs, codes, secrets and tokens are go-enclave
  `enclave.ByteAccess` values. The authenticator takes ownership of a secret in
  its configuration.
  `Authenticate` only borrows the credential of a login, so the caller destroys
  it. `Service.Login` is different: it destroys the credentials in the request.
  See [credentials](../docs/credential-memory/architecture.md).
- **Literals.** The examples seal string literals to stay short. In your code,
  read a secret into a `[]byte` and pass it to `enclave.NewMemory`, which wipes
  the slice.
- **Deadlines.** Pass a context with a timeout to every login.
- **Usernames.** PKCS#11, TPM 2.0, YubiKey and OTP take none.
- **Closing.** LDAP, RADIUS, TACACS+, YubiKey, OTP and OAuth authenticators have
  a `Close` method. PAM, PKCS#11 and TPM 2.0 have none.
- **Errors.** Compare with `errors.Is`, for example with `radius.ErrRejected`,
  `tacacs.ErrAuthenticationFailed` or `yubikey.ErrInvalidOTP`. For a PKCS#11
  PIN, see [tell a wrong PIN from other failures](../docs/pkcs11/user.md#tell-a-wrong-pin-from-other-failures).

## Test your own code

Four backends accept a replacement for the part that talks to the system or
the network. Pass a fake as the last argument of the constructor:

| Constructor | Interface to fake |
|---|---|
| `pam.NewAuthenticator(service, opener)` | `pam.SessionOpener` |
| `pkcs11.NewAuthenticator(cfg, provider)` | `pkcs11.SessionProvider` |
| `tpm2.NewAuthenticator(cfg, provider)` | `tpm2.TPMProvider` |
| `yubikey.NewAuthenticator(cfg, validator)` | `yubikey.OTPValidator` |

The integration tests in `test/integration/` are further working code. Run one
suite with `make <backend>-integration-test`, for example
`make ldap-integration-test`. All need Docker except `otp` and `yubikey`, which
run on the host. YubiKey has no directory there; its target runs the package
tests.

## Troubleshooting

| Message | What to do |
|---|---|
| `system session opener unavailable; requires cgo build with PAM support` | Build with `CGO_ENABLED=1`, or pass your own `SessionOpener`. |
| `ldap: user DN template must be configured` | Pass `WithUserDNTemplate("uid=%s,ou=users,dc=example,dc=com")`. `Authenticate` reports this, not the constructor. |
| RADIUS timeout | Check the address, the port, any firewall, and that both sides use the same shared secret. |
| PKCS#11 `module path must not be empty` | Set the path of the token's library. |
| PKCS#11 `system provider unavailable` | Build with `CGO_ENABLED=1` and `-tags pkcs11`. |
| `tpm2: system provider unavailable` | Pass a provider. See [TPM 2.0](#tpm-20). |
| `ErrFIPSUnsupported` | FIPS mode is active and the backend needs an algorithm it forbids. See [FIPS](../docs/fips/architecture.md). |
| `tpm2: device unavailable` | Check that `/dev/tpmrm0` exists and that you may open it. |

Each [user guide](../docs/README.md) has a longer list.

## Add an example

1. Follow the existing programs, and aim for 50 to 150 lines.
2. Comment each step, and handle every error.
3. Add the program and what it needs to this page.
