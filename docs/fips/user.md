# Using FIPS 140-3

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Use this guide to run a service that uses go-auth with Go's FIPS 140-3 modes.

go-auth is not itself FIPS validated or certified. The cryptography comes from
the Go Cryptographic Module. Which module version and mode satisfy your
requirements is a question for your own compliance assessment.

## Before you start

- Read [Go's FIPS 140-3 guide](https://go.dev/doc/security/fips140). It
  explains the module versions and modes.
- Decide which mode you need. `fips140=on` still permits MD5 and SHA-1, and
  go-auth refuses nothing. `fips140=only` blocks them. Go intends `only` for
  testing and assessment, not for production.
- Check the servers you reach over TLS, such as an LDAP directory or an OAuth
  provider. In both modes, Go negotiates only approved TLS versions, cipher
  suites, signature algorithms and key exchanges.
- List the go-auth backends you use and check them against the next section.

## Check your backends

With `fips140=only`:

| You use | What happens | What to do |
|---|---|---|
| RADIUS, including RadSec | Refused at startup | Use another backend |
| TACACS+ | Refused at startup | Use another backend |
| YubiKey with the default YubiCloud validator | Refused at startup | [Supply your own validator](#use-a-yubikey-without-yubicloud) |
| One-time passwords with SHA-1, or with no algorithm set | Refused when the authenticator is created | [Move users to SHA-256 or SHA-512](#prepare-one-time-passwords) |
| One-time passwords with SHA-256 or SHA-512 | Works with seeds of at least 14 bytes | Nothing |
| TPM 2.0 with `HashAlgorithm: "SHA1"` | Refused when the authenticator is created | Seal the object to a SHA-256, SHA-384 or SHA-512 bank and configure it. See the [TPM guide](../tpm2/user.md#seal-an-object) |
| TPM 2.0 with another `HashAlgorithm`, or none | Not refused | Check that your provider reads an empty value as SHA-256 |

The other backends have no FIPS-specific refusal. Test the ones you use, with
your own configuration, before you depend on them.

## Build and run

You do not need a build tag or a separate version of go-auth.

```sh
# Build with the Go Cryptographic Module in FIPS mode by default.
GOFIPS140=latest go build -o your-service .

# Run with non-approved algorithms blocked.
GODEBUG=fips140=only ./your-service
```

`latest` uses the module version in your Go toolchain. Go's guide explains how
to select a frozen or validated version.

Run your own tests the same way:

```sh
GOFIPS140=latest GODEBUG=fips140=only go test -count=1 ./...
```

## Handle a refusal at startup

A blocked backend or configuration returns `ErrFIPSUnsupported` from its constructor. Create
your backends at startup so that you see the error then. An OTP authenticator
holds one user's seed, so you see its error when you create it for that user.

```go
auth, err := radius.NewAuthenticator(addr, sharedSecret) // sharedSecret: enclave.ByteAccess
if errors.Is(err, radius.ErrFIPSUnsupported) {
	// FIPS is activated. RADIUS cannot be offered in this deployment.
}
if err != nil {
	return err
}
defer auth.Close()
```

Each package has its own value: `radius.ErrFIPSUnsupported`,
`tacacs.ErrFIPSUnsupported`, `yubikey.ErrFIPSUnsupported`,
`otp.ErrFIPSUnsupported` and `tpm2.ErrFIPSUnsupported`. The constructor has
already destroyed any credential you passed, so do not use it again.

## Prepare one-time passwords

Do this before you turn on `fips140=only`:

1. Set `Algorithm` explicitly to `otp.AlgorithmSHA256` or
   `otp.AlgorithmSHA512`. Leaving it empty means SHA-1 and is refused.
2. Enroll users again if they enrolled with SHA-1.
3. Enroll users again if their seed is shorter than 112 bits (14 bytes). The
   widely copied example seed `JBSWY3DPEHPK3PXP` is only 80 bits. Seeds from
   `otp.GenerateProtectedSecret` are 160 bits and need no change.
4. Check that your users' authenticator apps support the algorithm. An app that
   supports only SHA-1 will not work.

```go
seed, err := otp.GenerateProtectedSecret()
if err != nil {
	return err
}
auth, err := otp.NewAuthenticator(otp.Config{
	Type:        otp.TypeTOTP,
	Seed:        seed, // the authenticator now owns seed
	Issuer:      "MyApp",
	AccountName: "alice@example.com",
	Algorithm:   otp.AlgorithmSHA256,
})
if err != nil {
	return err
}
defer auth.Close()
```

See the [OTP guide](../otp/user.md#enroll-a-user) for the full enrollment steps.

## Use a YubiKey without YubiCloud

The built-in `HTTPValidator` signs requests with HMAC-SHA-1, so it is refused
even when it points to your own server. Implement `yubikey.OTPValidator`
against a validation service that uses an approved algorithm:

```go
type OTPValidator interface {
	Validate(ctx context.Context, clientID string, apiKey, otp enclave.ByteAccess) error
}
```

Pass it as the second argument to `yubikey.NewAuthenticator`. The `ClientID` and
`APIKey` in the configuration are still required. If you pass `nil`,
the package default is used, which is YubiCloud unless you replaced it. See the
[YubiKey guide](../yubikey/user.md) for the rest of the setup.

## Troubleshooting

| Symptom | What to check |
|---|---|
| An error matching `radius.ErrFIPSUnsupported` or `tacacs.ErrFIPSUnsupported` | FIPS is activated. These backends cannot run; use another one |
| An error matching `yubikey.ErrFIPSUnsupported` | The authenticator uses the built-in `HTTPValidator`, which is the default. Supply your own |
| An error matching `otp.ErrFIPSUnsupported` | Read the message: the algorithm is SHA-1 or not set, or the seed is too short |
| An error matching `tpm2.ErrFIPSUnsupported` | `HashAlgorithm` is `SHA1`. Seal the object to another bank and configure that one |
| Refusals, but `GODEBUG` is not set in the environment | The main package may contain a `//go:debug fips140=only` directive, or the main module's `go.mod` a `godebug fips140=only` line |
| No refusal although the binary was built with `GOFIPS140=latest` | That build setting alone gives `fips140=on`, which still permits MD5 and SHA-1 |
| A TLS handshake fails under `fips140=on` or `fips140=only`, but works without them | The server offers no approved TLS version, cipher suite, signature algorithm or key exchange. Change the server's TLS settings |
| One-time codes are rejected after changing the algorithm | The user enrolled with the old one. Enroll the user again |
| An error matching `enclave.ErrLockedMemoryUnavailable` | Not a FIPS problem: the system refused to lock memory. See [operational requirements](../credential-memory/user.md#operational-requirements) |
