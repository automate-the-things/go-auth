# FIPS 140-3 engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This document is for people who change go-auth. See
[architecture](architecture.md) for the reasons behind the design and
[user](user.md) for deployment.

## Exported surface

Five packages export one sentinel error each. There is no FIPS option, function
or build tag.

| Error | Returned by |
|---|---|
| `radius.ErrFIPSUnsupported` | `NewAuthenticator` |
| `tacacs.ErrFIPSUnsupported` | `NewAuthenticator`, `Authenticate` |
| `yubikey.ErrFIPSUnsupported` | `NewAuthenticator`, `HTTPValidator.Validate` |
| `otp.ErrFIPSUnsupported` | `NewAuthenticator`; also the check before each code is derived |
| `tpm2.ErrFIPSUnsupported` | `NewAuthenticator` |

They are five separate values. Match the one from the package you called, with
`errors.Is`. The OTP constructor wraps its refusal in `otp.ErrInvalidConfig`
too, so test for `otp.ErrFIPSUnsupported` first.

## Invariants

- **Measure, do not infer.** Each package decides by running its own primitive,
  as [detecting activation](architecture.md#detecting-activation) explains.
- **One probe, at package initialization.** Each package runs its probe once,
  when the package is initialized, and its gate reads that answer. The probe
  input is fixed and not secret.
- **The process's setting decides, not the goroutine's.** The gate does not
  follow `crypto/fips140.WithoutEnforcement`, so a caller inside it is refused
  as well. A probe on first use, such as one cached with `sync.OnceValue`, would
  take its answer from the first caller's goroutine. A first call inside
  `WithoutEnforcement` would then switch the refusal off for the process, and
  later callers would meet the runtime's panic, or in `pkg/tpm2` an accepted
  SHA-1 bank. A probe in a new goroutine does not help either, because
  goroutines started inside `WithoutEnforcement` inherit it.
- **The probe tests the digest.** The HMAC probes use a key above the 112-bit
  floor, so a refusal is never caused by a short key.
- **Refuse at construction.** The constructor returns an error before the
  runtime can panic on the primitive. The one exception is a wrapped
  `HTTPValidator`; see [YubiCloud](#yubicloud). In `pkg/tpm2` the TPM computes
  the digest, so nothing would panic and the constructor's check is the only
  one.
- **No silent substitute.** A refused primitive is never replaced by another.
- **The credential is destroyed.** The constructor owns the enclave it was
  given on every return path, including a refusal. The `pkg/tpm2` constructor
  takes none.

| Package | Probe | File |
|---|---|---|
| `pkg/radius` | HMAC-MD5 | `pkg/radius/fips.go` |
| `pkg/tacacs` | MD5 | `pkg/tacacs/fips.go` |
| `pkg/yubikey` | HMAC-SHA-1 | `pkg/yubikey/fips.go` |
| `pkg/otp` | HMAC-SHA-1 | `pkg/otp/fips.go` |
| `pkg/tpm2` | SHA-1 | `pkg/tpm2/fips.go` |

## Refusals by component

| Component | Refused under activation | Still works |
|---|---|---|
| [RADIUS](#radius) | The whole backend, RadSec included | Nothing |
| [TACACS+](#tacacs) | The whole backend | Nothing |
| [YubiCloud](#yubicloud) | `HTTPValidator` | `pkg/yubikey` with a validator you supply |
| [OTP](#otp) | SHA-1, an omitted algorithm, seeds under 112 bits | SHA-256 and SHA-512 |
| [TPM 2.0](#tpm-20) | The SHA-1 PCR bank | SHA-256, SHA-384 and SHA-512 |

### RADIUS

| | |
|---|---|
| Primitive | MD5 and HMAC-MD5 |
| Required by | RFC 2865 §3: Response Authenticator = `MD5(Code \|\| ID \|\| Length \|\| RequestAuth \|\| Attributes \|\| Secret)`. RFC 2869 §5.14 and RFC 3579 §3.2: Message-Authenticator = HMAC-MD5 |
| Scope | The whole backend. Every exchange depends on MD5, so no code path avoids it |
| Refusal | `NewAuthenticator` returns `radius.ErrFIPSUnsupported` ahead of every argument check and destroys the shared secret |

RadSec (RFC 6614) does not change this. It carries RADIUS inside TLS, but the
inner packet still uses MD5, so a RadSec client would panic just as a UDP
client would.

### TACACS+

| | |
|---|---|
| Primitive | MD5 |
| Required by | RFC 8907 §4.5: the packet body is XORed with a chained keystream, `MD5(session_id \|\| key \|\| version \|\| seq_no \|\| prev_hash)` |
| Scope | The whole backend. It is the only body encoding the protocol defines for production use |
| Refusal | `NewAuthenticator` returns `tacacs.ErrFIPSUnsupported` ahead of every argument check and destroys the shared secret. `Authenticate` returns it too, before it builds a packet |

### YubiCloud

| | |
|---|---|
| Primitive | HMAC-SHA-1 |
| Required by | Yubico Validation Protocol 2.0: requests and responses are signed with HMAC-SHA-1 over the sorted parameter list, and the service rejects any other digest |
| Scope | `HTTPValidator` only, whatever endpoint it points to. The rest of `pkg/yubikey` is not affected |
| Refusal | `NewAuthenticator` returns `yubikey.ErrFIPSUnsupported` when the validator it would use is an `HTTPValidator`. This check comes before the configuration checks, and the API key is destroyed. `HTTPValidator.Validate` returns it before it builds a request |

`init()` installs the YubiCloud validator as the package default in every
build, and `SetSystemValidator` can replace it. With the original default,
`NewAuthenticator(cfg, nil)` therefore fails at construction when FIPS is
activated.

The constructor recognizes an `HTTPValidator` by its type. One that is wrapped
inside another `OTPValidator` passes construction and is refused by its own
`Validate` instead.

An application that supplies an `OTPValidator` for a service using an approved
digest keeps the full YubiKey login path.

### OTP

| | |
|---|---|
| Primitive | HMAC-SHA-1 |
| Required by | RFC 4226 §5.3: HOTP is HMAC-SHA-1. RFC 6238 §1.2: SHA-1 is the TOTP default, and it is what mainstream authenticator apps use |
| Scope | `AlgorithmSHA1`, an omitted `Algorithm`, and seeds under 112 bits (14 bytes) |
| Refusal | `NewAuthenticator` returns `otp.ErrFIPSUnsupported`, wrapped in `otp.ErrInvalidConfig`, and destroys the seed |

RFC 6238 §1.2 also permits SHA-256 and SHA-512. `pkg/otp` supports both, and
`fips140=only` allows HMAC over SHA-2 and SHA-3, so OTP works with either.

The omitted algorithm is checked first. SHA-1 and the seed length are checked
last, so a configuration with another mistake can return `otp.ErrInvalidConfig`
without `otp.ErrFIPSUnsupported`.

- **`AlgorithmSHA1`** is refused with an error that names the approved
  alternatives.
- **An omitted `Algorithm`** is refused before defaults are applied. The
  default is SHA-1. Replacing it silently would check codes with a different
  digest from the one used at enrollment, and every login would fail with no
  error that explains why.
- **A seed under 112 bits** is refused because the runtime enforces that floor
  for HMAC keys: 13 bytes panics and 14 does not. The constructor reads the
  length with `Size()`, which does not open the key.

These checks belong in the constructor because `crypto/hmac` does not return an
error for SHA-1 or a short key under `fips140=only`. It panics. Without the
checks, a login attempt that reached `Generate`, `Authenticate` or
`ValidateCounter` would crash the process. The derivation repeats the check
immediately before it keys HMAC.

### TPM 2.0

| | |
|---|---|
| Primitive | SHA-1, as the digest of a PCR bank |
| Required by | Nothing. TPM 2.0 also defines SHA-2 banks. An object sealed to the SHA-1 bank must be sealed again |
| Scope | `HashAlgorithm: "SHA1"` only |
| Refusal | `NewAuthenticator` returns `tpm2.ErrFIPSUnsupported`, wrapped with the approved alternatives, and does not call the provider |

The check comes last among the configuration checks, so a configuration with
another mistake returns that error instead. It comes before the check for a
missing provider.

An empty `HashAlgorithm` is not refused. It reaches the provider as an empty
string in both modes, and the
[provider contract](../tpm2/engineering.md#configuration) says to read it as
SHA-256. The package checks only the configured name. It does not see which bank
the provider uses or how the object was sealed.

## Configuration

go-auth reads no FIPS configuration. The Go toolchain and runtime do:

| Setting | When | Effect |
|---|---|---|
| `GOFIPS140=latest` | Build | Builds with the toolchain's own copy of the Go Cryptographic Module and makes `fips140=on` the default |
| `GODEBUG=fips140=only` | Run | Refuses non-approved algorithms |
| `//go:debug fips140=only` | Build, in the main package | The same, compiled in as the default |
| `godebug fips140=only` | Build, in the main module's `go.mod` | The same, compiled in as the default |

## Observability

go-auth emits no log line or metric when it refuses. The returned error is the
only signal.

## Tests

The `fips` job in `.github/workflows/ci.yml` builds the module and runs its
tests with FIPS activated:

```sh
export GOFIPS140=latest GODEBUG=fips140=only
go build ./...
go test -count=1 -timeout=900s ./...
```

The company convention `configuration.md` §5 sets this mode. There is no make
target for the job, but each command can be run by hand with `CGO_ENABLED=0`,
which the workflow sets for every job. The CI gate requires the job to pass.

The job covers every package that builds without cgo or build tags. It does not
build the cgo-only PAM default (`pkg/pam/pam_default_cgo.go`), the PKCS#11
system provider (`pkg/pkcs11/system_provider_pkcs11.go`) or the tests tagged
`integration`. It uses `GOFIPS140=latest`, so it does not test a frozen
or validated module version.

These tests start the test binary again under `GODEBUG=fips140=only`, so an
ordinary `make test` also exercises the real runtime refusal:

| Package | Test |
|---|---|
| `pkg/radius` | `TestFIPSActivationRefusesRADIUS` |
| `pkg/tacacs` | `TestFIPSActivationRefusesTACACS` |
| `pkg/yubikey` | `TestFIPSActivationRefusesYubiCloud` |
| `pkg/otp` | `TestFIPSActivation` |
| `pkg/tpm2` | `TestFIPSActivation`, which also runs under `fips140=on` and `fips140=off` |

Each of the five packages also has `TestFIPSGateIgnoresWithoutEnforcement`. Its
child process makes the package's first gate call inside
`fips140.WithoutEnforcement` and calls again after leaving it. Under
`fips140=only` both calls must be refused with the package's
`ErrFIPSUnsupported`. Under `fips140=on` neither may be refused.

`TestYubiCloudIsTheDefaultValidator` checks that the YubiCloud validator is the
default, and `TestFIPSActivationRefusesYubiCloud` reaches the refusal through
that default. Keep both: tests that inject a fake validator never run the
HMAC-SHA-1 path.

In the FIPS job:

- RADIUS, TACACS+ and YubiCloud tests that drive the refused primitive skip
  themselves, and the refusal tests run instead.
- OTP tests that need some digest take it from the probe: SHA-1 normally,
  SHA-256 when FIPS is activated.
- `TestDeriveCodeRFC4226Vectors` and `TestDeriveCodeRFC6238Vectors` expect the
  typed refusal for their SHA-1 vectors. `TestRFC6238VectorsThroughAuthenticator`
  skips its SHA-1 rows.
- `TestOmittedAlgorithmRefusedUnderFIPS` and `TestShortSeedRefusedUnderFIPS`
  check the other two OTP refusals.

## When the FIPS job fails

Do not make the job pass by:

- setting `GODEBUG` back to `fips140=on`;
- adding a build tag that skips the job;
- narrowing the test scope so that the failing package is not covered.

A gate that cannot fail on the thing it exists to catch protects nothing. Fix
the failure. If a protocol truly requires the primitive, add a typed refusal
and document the exemption here. If neither is possible, escalate the failure.
