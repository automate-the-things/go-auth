# go-auth documentation

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Start with the [project README](../README.md) for installation, a working
example and build requirements.

## Features

The user guide covers setup and common tasks. Architecture covers the design
and its trust boundaries. Engineering covers the exported API, invariants,
errors and tests.

| Feature | User guide | Architecture | Engineering |
|---|---|---|---|
| Service API | [user](service-api/user.md) | [architecture](service-api/architecture.md) | [engineering](service-api/engineering.md) |
| LDAP | [user](ldap/user.md) | [architecture](ldap/architecture.md) | [engineering](ldap/engineering.md) |
| OAuth 2.0 / OIDC | [user](oauth/user.md) | [architecture](oauth/architecture.md) | [engineering](oauth/engineering.md) |
| OTP (TOTP, HOTP) | [user](otp/user.md) | [architecture](otp/architecture.md) | [engineering](otp/engineering.md) |
| PAM | [user](pam/user.md) | [architecture](pam/architecture.md) | [engineering](pam/engineering.md) |
| PKCS #11 | [user](pkcs11/user.md) | [architecture](pkcs11/architecture.md) | [engineering](pkcs11/engineering.md) |
| RADIUS | [user](radius/user.md) | [architecture](radius/architecture.md) | [engineering](radius/engineering.md) |
| TACACS+ | [user](tacacs/user.md) | [architecture](tacacs/architecture.md) | [engineering](tacacs/engineering.md) |
| TPM 2.0 | [user](tpm2/user.md) | [architecture](tpm2/architecture.md) | [engineering](tpm2/engineering.md) |
| YubiKey OTP | [user](yubikey/user.md) | [architecture](yubikey/architecture.md) | [engineering](yubikey/engineering.md) |

## Shared topics

- Credential memory ([user](credential-memory/user.md),
  [architecture](credential-memory/architecture.md),
  [engineering](credential-memory/engineering.md)): how to build a credential,
  who destroys it, and the locked-memory limit to set.
- [Credential residue register](security/credential-residues.md): the places
  where a dependency forces plaintext out of locked memory.
- FIPS 140-3 ([user](fips/user.md), [architecture](fips/architecture.md),
  [engineering](fips/engineering.md)): how to activate it, and which backends
  refuse to run.
- [Standards reference](reference/README.md): the standards go-auth implements,
  and which package or dependency implements each.

## Examples

[examples/](../examples/README.md) has runnable programs and their
prerequisites.
