# go-auth specification

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Purpose

go-auth is a Go library that checks credentials against external authentication systems.
It is a Layer 0 library: it depends on go-enclave for credential memory and on no other project of the stack.
go-quicbaas consumes `pkg/otp`; go-trusted-platform consumes the library indirectly. `pkg/oauth` has consumers too.

## Boundaries

- Owns the LDAP, PAM, TACACS+ and RADIUS backends, and the OAuth 2.0 / OIDC client.
- Owns the OTP, PKCS#11, TPM 2.0 and YubiKey OTP credential checks, and the service that puts every backend behind one login call.
- Never owns credential memory protection: go-enclave does.
- Never owns users, identities, roles, permissions or sessions: consumers do.
- Never owns WebAuthn, FIDO2 or PIV factors, or hardware key management: go-xkms does.
- Never runs a server: it exposes no HTTP, gRPC or command-line surface.

## Features

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| service-api | shipped | One `api.Service` routes a login to the configured backend by name. Each backend has a handler adapter. A login that names no backend tries every configured backend in order and succeeds at the first that accepts it. The caller sees one login call and one error contract whatever the backend. Open work: [#132](../../../issues/132). | [service-api/](service-api/) |
| credential-memory | shipped | Every password, PIN, code, secret, seed and token is a go-enclave `enclave.ByteAccess`; no exported API takes or returns one as a string. Every place where a dependency forces plaintext out of locked memory is in the [residue register](security/credential-residues.md). A test fails when a site is not registered. Open work: [#134](../../../issues/134). | [credential-memory/](credential-memory/) |
| fips | shipped | One build serves FIPS and non-FIPS deployments; FIPS is activated when the program runs with `GODEBUG=fips140=only`. Under FIPS a backend whose protocol needs a non-approved algorithm refuses with `ErrFIPSUnsupported` and never falls back. Open work: [#134](../../../issues/134); the FIPS build check and tests use the Go Cryptographic Module v1.26.0 and also run on `latest` ([#256](../../../issues/256)). | [fips/](fips/) |
| ldap | shipped | Authenticates by binding as the user, whose DN is derived from a configured template. A service account can bind first. Supports LDAP, LDAPS and StartTLS, with timeouts. Open work: [#128](../../../issues/128). | [ldap/](ldap/) |
| oauth | shipped | Supports token validation, client credentials, password, authorization code with PKCE, and refresh. Validates tokens by JWT and JWKS, by introspection, or by JWT first with introspection as the fallback. `none` and the HMAC family are never accepted as a token's signature algorithm. Supports OIDC discovery, ID tokens with nonce, and UserInfo. Ships provider presets and accepts a custom provider. Open work: [#133](../../../issues/133); the accepted signature algorithms are a setting ([#257](../../../issues/257)). | [oauth.md](oauth.md) |
| otp | shipped | Validates TOTP (RFC 6238) and HOTP (RFC 4226) codes with SHA-1, SHA-256 or SHA-512. Generates secrets and `otpauth://` provisioning URIs. Seeds stay in locked memory. Refuses SHA-1 and short seeds under FIPS. | [otp/](otp/) |
| pam | shipped | Authenticates against the host's PAM stack for a named service. Needs a cgo build; a build without cgo reports PAM as unavailable. | [pam/](pam/) |
| pkcs11 | shipped | Authenticates by PIN login to a token chosen by label or slot. Needs cgo and the `pkcs11` build tag; other builds report the backend as unavailable. | [pkcs11/](pkcs11/) |
| radius | shipped | Authenticates by PAP or EAP-TLS over UDP, or over TLS (RadSec), with retry. Refuses under FIPS. Open work: [#129](../../../issues/129). | [radius/](radius/) |
| tacacs | shipped | Authenticates by TACACS+ ASCII login at a chosen privilege level. Refuses under FIPS. | [tacacs/](tacacs/) |
| tpm2 | shipped | Authenticates by unsealing a secret bound to selected PCR values and a required password. The caller supplies the `TPMProvider`; the library ships none. | [tpm2/](tpm2/) |
| yubikey | in progress | Validates a YubiKey OTP through an `OTPValidator`, with YubiCloud as the default. A valid OTP passes against the YubiCloud service. Every request carries a fresh random nonce of 16 to 40 ASCII letters and digits, and an answer counts only when it repeats that nonce ([#109](../../../issues/109)). A caller can inject another validator. The default validator refuses under FIPS. Tests: the nonce of every request is inside that rule and two requests have different nonces; the test server answers `MISSING_PARAMETER` to a nonce outside the rule, as Yubico's validation server does, and accepts a valid OTP from the default validator. | [yubikey/](yubikey/) |
| tls-1.3 | planned | Every TLS connection the library opens or configures requires TLS 1.3 as its minimum version ([#108](../../../issues/108)). | none |
| sbom | planned | Every released artifact has a signed CycloneDX SBOM. Every pull request checks dependency licences against an allowlist ([#107](../../../issues/107)). | none |
| docs-match-main | in progress | The SPEC statuses, every docs/<feature>/ folder, the README, the API and SDK reference and the operator guides describe what main does today ([#113](../../../issues/113)). | none |
| release-readiness | planned | The repository is ready for public release ([#45](../../../issues/45)). The published tree holds no internal addresses, host names, workstation paths or local agent settings, and no workflow that serves only the private development process. CI fails a change that adds one. | none |

## Interfaces

- Go SDK: `pkg/api` and one package per backend under `pkg/`. The exported surfaces of `pkg/otp` and `pkg/oauth` are contracts with their consumers.
- CLI: none.
- API transports: none.

## Release criteria

The release-candidate bar is the [Dev complete](../../../milestone/1) milestone.

- Every feature above is `shipped`.
- The exported Go API is stable.
- Unit tests, integration suites, the FIPS job and the security scans are green on main.
- CI, the toolchain and every dependency are at the versions the standards require ([#91](../../../issues/91), [#97](../../../issues/97), [#104](../../../issues/104)).
- Every build target honours the build tags it is given ([#79](../../../issues/79)).
- No private key is committed to the repository, test keys included ([#80](../../../issues/80)).
- Public release readiness is confirmed ([#45](../../../issues/45)).
