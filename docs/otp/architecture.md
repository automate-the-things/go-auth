# OTP: architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

`pkg/otp` generates and validates one-time passwords: HOTP (RFC 4226) and TOTP
(RFC 6238). It holds one user's seed in locked memory for the life of an
authenticator and answers one question: is this submitted code correct for this
seed at this time or counter?

## Shape

- One `Authenticator` wraps one seed and one set of parameters. The application
  looks up the user, loads the seed, builds an authenticator and closes it.
- The derivation is implemented here, on `crypto/hmac`, because the key must be
  handed to the HMAC as bytes borrowed from an enclave. Checking a code never
  turns the seed into a string.
- A submitted code also arrives in an enclave. It is a credential for as long as
  it is valid.

```text
stored seed ──DecodeSeed──▶ enclave ──NewAuthenticator──▶ Authenticator
                                                              │ borrow
submitted code ──▶ enclave ──Authenticate / ValidateCounter──▶ HMAC, compare
```

Seed memory protection comes from the enclave; see
[credential memory](../credential-memory/architecture.md#what-a-memory-enclave-is).

## Trust boundaries

- **The submitted code is untrusted.** It is compared in constant time. TOTP
  derives and compares every step in the skew window even after a match, so
  timing does not show which step matched.
- **Text forms of the seed leave locked memory.** Enrollment and storage need
  base32, so `ProvisioningURI` and `EncodeSecret` return strings, and
  `DecodeSeed` accepts one. `Generate` returns the code as a string. These are
  R7 and R8 in the
  [credential residue register](../security/credential-residues.md).
- **The HMAC implementation** keeps its own key-derived state outside the
  enclave, until the garbage collector reclaims it.

## FIPS

The package has one build shape and adapts at run time. When the Go
Cryptographic Module enforces approved-only operation, the package refuses SHA-1, an
omitted algorithm and short seeds with an error instead of letting `crypto/hmac` panic during a login.
The conditions are in [engineering.md](engineering.md#fips); the
project-wide policy is in [FIPS 140-3](../fips/architecture.md).

## Rejected alternatives

- **A third-party OTP library.** `github.com/pquerna/otp` takes the seed as a
  base32 string, which cannot be wiped. The package implements TOTP and HOTP over
  the seed's raw bytes, with the standard library's HMAC.
- **Changing the digest when SHA-1 is refused.** The user's authenticator app was
  enrolled with SHA-1, so every code would fail. The call fails instead.
- **A build tag to select FIPS behavior.** One binary serves both modes.
- **`fips140.Enabled()` to detect enforcement.** It is also true where SHA-1 still
  works. The package runs the HMAC and sees whether it is refused.

## What it does not do

These belong to the application:

- **Replay protection.** A TOTP code stays valid for the whole skew window and
  can be accepted more than once.
- **Rate limiting and lockout.**
- **HOTP counter storage and look-ahead.** Only the given counter is checked;
  there is no resynchronization.
- **Seed storage and encryption at rest.**
- **QR code rendering.**
