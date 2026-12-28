# OTP: engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

Import path: `github.com/jeremyhahn/go-auth/pkg/otp`. Enclave types come from
`github.com/jeremyhahn/go-enclave`.

## Exported surface

```go
type Type string      // TypeTOTP "totp", TypeHOTP "hotp"
type Algorithm string // AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512

func NewAuthenticator(cfg Config) (*Authenticator, error)

func (a *Authenticator) Authenticate(ctx context.Context, code enclave.ByteAccess) error
func (a *Authenticator) ValidateCounter(ctx context.Context, code enclave.ByteAccess, counter uint64) (uint64, error)
func (a *Authenticator) Generate(counter ...uint64) (string, error)
func (a *Authenticator) ProvisioningURI() (string, error)
func (a *Authenticator) Close() error

func GenerateProtectedSecret() (enclave.ByteAccess, error)
func DecodeSeed(encoded string) (enclave.ByteAccess, error)
func EncodeSecret(seed enclave.ByteAccess) (string, error)
```

| Call | Behavior |
|---|---|
| `Authenticate` | TOTP: checks the current step and `Skew` steps each side; steps before the Unix epoch do not exist and are left out. HOTP: checks at `Config.Counter`, which never advances |
| `ValidateCounter` | HOTP only. Returns `counter + 1` on success and 0 on any error |
| `Generate` | TOTP: the code for now; any argument is ignored. HOTP: needs a counter |
| `ProvisioningURI` | The `otpauth://` URI for enrollment, seed included. Fails if the seed cannot be read, or if `Issuer` or `AccountName` contains a colon |
| `GenerateProtectedSecret` | 20 random bytes (160 bits), written directly into locked memory |
| `DecodeSeed` | Base32, any case, padding optional, surrounding whitespace trimmed. Refuses empty input, embedded whitespace, other characters and a length that does not encode whole bytes. A seed cut at a valid length is accepted |
| `EncodeSecret` | Unpadded base32. Borrows the seed |

## Configuration

| `Config` field | Type | Default | Accepted |
|---|---|---|---|
| `Type` | `Type` | none, required | `TypeTOTP`, `TypeHOTP` |
| `Seed` | `enclave.ByteAccess` | none, required | a live enclave |
| `Issuer`, `AccountName` | `string` | empty | used only in the provisioning URI. `NewAuthenticator` accepts any value; `ProvisioningURI` refuses a colon |
| `Digits` | `uint` | 6 | 6, 7, 8 |
| `Period` | `uint` | 30 | seconds; TOTP |
| `Counter` | `uint64` | 0 | HOTP |
| `Algorithm` | `Algorithm` | `AlgorithmSHA1` | the three constants |
| `Skew` | `uint` | 1 | up to 10 steps. Used by TOTP; the limit is checked for both types |

Zero means "use the default" for `Digits`, `Period` and `Skew`, so a skew of
exactly zero steps cannot be configured.

`ProvisioningURI` follows the
[Key URI Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format).
The format separates issuer and account name with a colon, so neither may contain
one. A space is written as `%20`, never as `+`. An HOTP URI has `counter` in
place of `period`:

```text
otpauth://totp/MyApp:user@example.com?algorithm=SHA1&digits=6&issuer=MyApp&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
```

## Invariants

- `NewAuthenticator` owns `Config.Seed` on every return path. On error it has
  already destroyed the seed. Two authenticators need two enclaves.
- `Authenticate` and `ValidateCounter` borrow the code; the caller destroys it.
- `Close` waits for calls in flight, wipes the seed and is idempotent. Its error
  is the enclave's, such as `enclave.ErrReleasedWithoutWipe`. A second `Close`
  returns nil even if the first one failed.
- After `Close`, `Authenticate`, `ValidateCounter`, `Generate` and
  `ProvisioningURI` return `ErrClosed` before they check anything else.
- Use only an `Authenticator` from `NewAuthenticator`. The zero value has no
  seed: it accepts no code, and its `ProvisioningURI` panics.
- The context is checked once, on entry. A nil context is treated as
  `context.Background()`.
- An `Authenticator` is safe for concurrent use.

## Errors

Match with `errors.Is`.

| Error | Meaning |
|---|---|
| `ErrInvalidCode` | The code is wrong or missing, or the code or the seed cannot be read |
| `ErrMissingCode` | No code, or a destroyed one. Joined with `ErrInvalidCode` |
| `ErrInvalidConfig` | Bad `Config`, undecodable seed, nil seed in `EncodeSecret`, a colon in `Issuer` or `AccountName` in `ProvisioningURI`, or `ValidateCounter` on TOTP |
| `ErrFIPSUnsupported` | Refused under FIPS. From the constructor it also matches `ErrInvalidConfig` |
| `ErrCounterRequired` | `Generate` on HOTP without a counter |
| `ErrClosed` | Method other than `Close` called after `Close`. Never joined with `ErrInvalidCode` |
| `ErrNilAuthenticator` | Method called on a nil `*Authenticator` |
| `ErrExpiredCode` | Declared, but never returned. A code outside the window is `ErrInvalidCode` |

`GenerateProtectedSecret`, `DecodeSeed`, `EncodeSecret` and `ProvisioningURI`
allocate locked memory. They return an error matching
`enclave.ErrLockedMemoryUnavailable` when memory cannot be locked. There is no
fallback to ordinary memory. A seed that was already destroyed matches
`enclave.ErrEnclaveDestroyed`; `NewAuthenticator` joins it with
`ErrInvalidConfig`. A canceled context is returned as the context's own
error.

## FIPS

The package tests for enforcement by running HMAC-SHA-1 once, at package
initialization (`hmacSHA1Unavailable` in `pkg/otp/fips.go`). A caller inside
`fips140.WithoutEnforcement` is refused as well. That operation is refused under
`GODEBUG=fips140=only`, not under `fips140=on` or a `GOFIPS140` build alone.
While enforced:

| Input | Result |
|---|---|
| `Algorithm` omitted | refused: the default is SHA-1 |
| `AlgorithmSHA1` | refused |
| Seed under 14 bytes (112 bits), any algorithm | refused |
| `AlgorithmSHA256`, `AlgorithmSHA512` with a longer seed | works |

`NewAuthenticator` refuses with `ErrFIPSUnsupported`. The same check runs again
immediately before the HMAC is keyed. Outside enforcement none of these limits
apply. Seeds from `GenerateProtectedSecret` are always long enough.

The rules for all packages are in [FIPS 140-3](../fips/engineering.md).

## Observability

The package emits no logs or metrics. The returned error is the only signal.

Record the user, the outcome and the time of each attempt, and count failures
per user: the package does not limit attempts. `ErrInvalidCode` also covers a
missing or destroyed code. Test for `ErrMissingCode` and
`enclave.ErrEnclaveDestroyed` first to keep those out of the failure count. A
closed authenticator returns `ErrClosed`, which is not a failed attempt.

Never log what `Generate`, `EncodeSecret` or `ProvisioningURI` return. The first
is a live code and the other two contain the seed.

## Tests

| Command | Runs |
|---|---|
| `make otp-test` | unit tests |
| `make otp-integration-test` | `test/integration/otp`, build tag `integration`; no Docker |
| `make -C pkg/otp coverage` | unit tests with a coverage report |

- RFC vectors: `TestDeriveCodeRFC4226Vectors`, `TestDeriveCodeRFC6238Vectors`,
  `TestRFC6238VectorsThroughAuthenticator`. Under `fips140=only` the first two
  assert the refusal of SHA-1 instead; the third skips its SHA-1 case.
- FIPS: `TestFIPSActivation` re-runs the test binary under
  `GODEBUG=fips140=only`; `TestShortSeedRefusedUnderFIPS` and
  `TestDeriveCodeNeverReachesTheHMACPanic` cover the refusals. The CI job `FIPS`
  runs all unit tests with `GOFIPS140=latest` and `GODEBUG=fips140=only`.
- Provisioning URI: `TestProvisioningURI`, `TestProvisioningURIEncodesIssuer`,
  `TestProvisioningURIRefusesColon`.
- Validation window: `TestValidateTOTPSkewWindow`,
  `TestValidateTOTPWindowNearEpoch`.
- Ownership: `TestNewAuthenticatorTakesOwnership`,
  `TestDestroyedSeedFailsClosed`, `TestSubmittedCodeIsBorrowed`.
- Close: `TestClose_AuthenticateReturnsErrClosed`,
  `TestClose_SeedMethodsReturnErrClosed`, `TestClose_Idempotent`,
  `TestClose_ConcurrentAuthenticate`, `TestClose_WaitsForAuthenticate`.

## References

- [RFC 4226](../reference/rfc4226.txt): HOTP.
- [RFC 6238](../reference/rfc6238.txt): TOTP.
