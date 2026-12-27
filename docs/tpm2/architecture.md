# TPM 2.0 architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A password check says nothing about the machine it runs on. A TPM 2.0 device
can seal an object so that it is released only for the right authorization
value, only while the platform is in a measured state, or both. go-auth uses
the release of such an object as a login step.

## Shape

```
Authenticator ──> TPMProvider.Open ──> TPMSession.Unseal / TPMSession.Close
                        │
                        └─ supplied by the application ──> TPM
```

- `Authenticator` validates the configuration and runs one login: open a
  session, unseal the configured object, destroy the result, close the session.
- `TPMProvider` and `TPMSession` are the boundary to the device. The package
  defines them and ships no implementation; the application supplies one,
  because the right authorization session depends on how its object was sealed.

A login succeeds when the unseal succeeds. The unsealed data is only the proof:
it is not compared with anything, and it is destroyed.

## Who enforces what

| Check | Enforced by |
|---|---|
| Password | The TPM, if the object's authorization requires it and the provider presents it |
| PCR state | The TPM, if the object was sealed with a PCR policy that is its only way in |
| Which policy to run, and over which PCRs | The provider, from the configuration |
| Configuration shape, a live password, destruction of the unsealed data | The authenticator |

The authenticator does not inspect the sealed object. An object sealed without
a PCR policy unseals in any platform state, whatever `PCRSelection` says.

## Trust boundaries

- **The TPM is trusted** to enforce the object's authorization.
- **The provider is trusted.** It reports success, handles the password and the
  plaintext, and maps the TPM's answers to errors.
- **The host sees the unsealed data** while the provider moves it into locked
  memory. A compromised host that passes the PCR check can unseal the object.

## Alternatives not taken

| Alternative | Why not |
|---|---|
| Return the unsealed data from the session as a byte slice | The plaintext would stay on the ordinary heap. The session returns an enclave, and the authenticator destroys it |
| Ignore data that a session returns together with an error | It would stay alive. It is destroyed as well |
| Accept a nil pointer of a concrete type as "no data" | The authenticator tells absent from present with a nil check, which such a value passes, and a method call on it panics. A session returns a plain `nil` |

## What it does not do

- It is not a secret store: callers never see the unsealed data.
- It does not seal objects, manage handles or reseal after updates.
- It does not perform remote attestation or quote PCRs.
- It does not map a login to a user.
