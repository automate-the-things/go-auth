# OTP: architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`pkg/otp` generates and validates one-time passwords: HOTP (RFC 4226) and TOTP
(RFC 6238). It holds one user's seed in locked memory for the life of an
authenticator and answers one question: is this submitted code correct for this
seed at this time or counter?

## Shape

- One `Authenticator` wraps one seed and one set of parameters. The application
  looks up the user, loads the seed, builds an authenticator and closes it.
- The derivation is implemented here, on `crypto/hmac`, because the key must be
  handed to the HMAC as bytes borrowed from an enclave. The seed is never a
  string inside the authenticator.
- A submitted code also arrives in an enclave. It is a credential for as long as
  it is valid.

```text
stored seed ──DecodeSeed──▶ enclave ──NewAuthenticator──▶ Authenticator
                                                              │ borrow
submitted code ──▶ enclave ──Authenticate / ValidateCounter──▶ HMAC, compare
```

Seed memory protection comes from the enclave; see
[credential memory](../credential-memory/architecture.md).

## Trust boundaries

- **The submitted code is untrusted.** It is compared in constant time. TOTP
  derives and compares every step in the skew window even after a match, so
  timing does not show which step matched.
- **Text forms of the seed leave locked memory.** Enrollment and storage need
  base32, so `ProvisioningURI` and `EncodeSecret` return strings, and
  `DecodeSeed` accepts one. `Generate` returns the code as a string. These are
  R7 and R8 in the
  [credential residue register](../security/credential-residues.md).
- **The HMAC implementation** keeps its own key-derived state while it runs,
  outside the enclave.

## FIPS

The package has one build shape and adapts at run time. When the Go
Cryptographic Module enforces approved-only operation, it refuses SHA-1 and
short seeds with an error instead of letting `crypto/hmac` panic during a login.
The conditions are in [engineering.md](engineering.md#fips); the
project-wide policy is in [FIPS 140-3](../fips/architecture.md).

## Design choices

- The package implements TOTP and HOTP over the seed's raw bytes and uses no
  third-party OTP library.
- The HMAC is the standard library's.
- When SHA-1 is refused, the call fails. The digest is never changed, because the
  user's authenticator app was enrolled with it.
- FIPS support is decided at run time by running the HMAC, not by a build tag.

## What it does not do

These belong to the application:

- **Replay protection.** A TOTP code stays valid for the whole skew window and
  can be accepted more than once.
- **Rate limiting and lockout.**
- **HOTP counter storage and look-ahead.** Only the given counter is checked;
  there is no resynchronization.
- **Seed storage and encryption at rest.**
- **QR code rendering.**
