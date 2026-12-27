# go-auth roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-12-23
> Changes are proposed by docs-only PR. Features and boundaries: [docs/SPEC.md](docs/SPEC.md).

## Mission

Layer 0 library of external authentication backends: LDAP, PAM, TACACS+ and RADIUS.
Also provides OAuth 2.0 / OIDC, OTP, PKCS#11, TPM 2.0 and YubiKey checks behind one service API.
Every credential is held in go-enclave locked memory, never as a plaintext string.

## Milestones

- [Dev complete](../../milestone/1) — target kind RC — no projected date

## Complete

- **service-api** — one login call for every backend — [v0.5.3-alpha](../../tree/v0.5.3-alpha) — done
- **credential-memory** — every credential in locked memory — [#52](../../issues/52) — done
- **fips** — one build, with typed refusals under FIPS — [#18](../../issues/18) — done
- **ldap** — directory bind over LDAP, LDAPS and StartTLS — [v0.5.3-alpha](../../tree/v0.5.3-alpha) — done
- **oauth** — OAuth 2.0 flows and OIDC — [#51](../../issues/51) — done
- **otp** — TOTP and HOTP — [#50](../../issues/50) — done
- **pam** — host PAM stack — [v0.5.3-alpha](../../tree/v0.5.3-alpha) — done
- **pkcs11** — token PIN login — [v0.5.3-alpha](../../tree/v0.5.3-alpha) — done
- **radius** — PAP, EAP-TLS and RadSec — [v0.5.3-alpha](../../tree/v0.5.3-alpha) — done
- **tacacs** — ASCII login — [v0.5.3-alpha](../../tree/v0.5.3-alpha) — done
- **tpm2** — PCR-bound unseal through a caller's provider — [v0.5.3-alpha](../../tree/v0.5.3-alpha) — done

## Now

- **yubikey** — a valid OTP passes against YubiCloud — [#109](../../issues/109) — blocked: owner approval
- **docs-match-main** — every document describes what main does today — [#113](../../issues/113) — open

## Next

Nothing queued.

## Later

- **tls-1.3** — TLS 1.3 is the minimum on every connection — [#108](../../issues/108) — open
- **sbom** — signed SBOM per release and a licence check per pull request — [#107](../../issues/107) — open
- **release-readiness** — the published tree names nothing internal, and CI keeps it so — [#45](../../issues/45) — open

## Future

None.

## Dependencies

- Up: go-enclave — pinned v0.13.25-alpha
- Down: go-quicbaas (`pkg/otp`); go-trusted-platform indirectly
- Standards watch: none pinned
