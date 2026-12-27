# go-auth

A Go library that checks credentials against external authentication systems and
hardware tokens. Each backend is its own package, and `pkg/api` puts any number
of them behind one `Login` call. There is no server and no command-line tool.

## Backends
LDAP, OAuth 2.0 / OIDC, OTP (TOTP, HOTP), PAM, PKCS #11, RADIUS, TACACS+,
TPM 2.0, YubiKey OTP. `docs/SPEC.md` has the status and requirements of each,
and the boundaries of the project.

## Tech Stack
- Go 1.27.5 (`go.mod`), module `github.com/jeremyhahn/go-auth`
- Credentials are passed as `enclave.ByteAccess` from `github.com/jeremyhahn/go-enclave`.
  The host must let the process lock memory: `docs/credential-memory/user.md`
- PAM needs cgo and the libpam headers. PKCS #11 needs cgo and the `pkcs11` build tag.
  Without them both packages compile, but the caller must supply the session.
- `pkg/tpm2` ships no TPM provider; the caller supplies one.
- FIPS 140-3 has no build tag: `docs/fips/user.md`

## Start here
`README.md`, then `docs/README.md` (index of all pages).
