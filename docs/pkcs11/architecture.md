# PKCS#11 architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A smart card, USB token or HSM partition proves its holder through a PIN that
only the device can check. When users carry their own token, a login proves two
factors: something they have, and something they know. Applications reach
such devices through a vendor library that implements the PKCS#11 (Cryptoki) C
interface. go-auth needs to use that check as a login step without forcing cgo
on every consumer.

## Shape

```
Authenticator ──> SessionProvider.Open ──> Session.Login / Session.Logout
                          │
                          └─ native provider ──> vendor module ──> token
```

- `Authenticator` holds the configuration and runs one login: open a session,
  log in with the PIN, log out.
- `SessionProvider` and `Session` are the boundary to the token. Callers can
  implement them.
- The native provider implements them over `github.com/miekg/pkcs11`. It is
  compiled only with cgo and the `pkcs11` build tag. Other builds contain the
  package without a default provider.

A login succeeds when the token accepts the PIN and the logout that follows
succeeds. Errors from closing the session are ignored. The session is not
handed to the caller.

## Trust boundaries

- **The vendor module is trusted code.** It is a shared library loaded into the
  process from the configured path, and it runs with the process's privileges.
  Whoever can write that file or choose that path controls the process.
- **The token decides.** go-auth neither checks the PIN nor counts attempts;
  retry limits and lockout belong to the token.
- **The PIN leaves locked memory at the binding.** The C interface receives a
  copy that go-auth cannot wipe. See R6 in the
  [credential residue register](../security/credential-residues.md).

## Alternatives not taken

The PIN is not given to the PKCS#11 binding as an ordinary string copy, because
a Go string cannot be wiped. The binding accepts only a string, so it is lent
one whose bytes are zeroed when the login returns. This does not reach the copy
that the binding makes for C; see [Trust boundaries](#trust-boundaries).

## What it does not do

- It does not map a token to a user. The PIN proves access to the configured
  token, not the identity behind a username.
- It does not challenge a key on the token or check a certificate.
- It does not sign, encrypt, or manage keys and PINs.
- It does not pool or reuse sessions, or run native logins in parallel. A token's
  login state is shared by the whole process, so overlapping logins could not
  tell whose PIN was accepted.
