# Service API architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

## Problem and shape

The backends take different inputs. LDAP takes a username and password, a
PKCS #11 token takes only a PIN, and a YubiKey takes only a one-time password.
An application that offers several should not need a code path for each.

`pkg/api` gives them one contract, `Handler`. An adapter function per backend
turns its authenticator into a `Handler`, and a `Service` holds an ordered list
of named handlers behind a single `Login` method.

Backends run one after another in the order given, so a login that the first
accepts never reaches the others. The caller builds each authenticator with
that package's own constructor and registers the result.

## Components

| Component | Responsibility |
|---|---|
| `pkg/api` | Request checks, backend selection, order, error aggregation, telling a refusal from a failure, and destruction of the request's credentials |
| Adapters in `pkg/api` | Choose which request fields a backend receives, and mark its refusals with `ErrRejected` |
| Backend packages | Verify the credential. They do not import `pkg/api`. |
| `pkg/internal/credential` | The check that a credential is live, and its destruction |
| Caller | Builds the authenticators, closes those that have a `Close` method, and does everything that follows a login |

`pkg/api` imports every backend package to check at compile time that each
authenticator fits its adapter. The adapters themselves accept any type with
the right `Authenticate` method.

## Data flow

1. The caller puts the credentials into locked memory and passes them to
   `Login`, which now owns them.
2. `Login` checks the request and selects the named backend, or all of them.
3. Each selected handler borrows the credentials in turn. The first success
   ends the login.
4. `Login` destroys the credentials and returns nil or the collected errors.

The service persists nothing and opens no connections of its own.

## Refused or undecided

The backends report a refused login with nine different sets of values. The
adapters map them to one, `ErrRejected`, so a caller can tell a wrong password
from an outage without knowing which backend answered. The backend's own error
stays in place beneath it.

A login that one backend refused and another failed to decide does not match
`ErrRejected`: the failed backend might have accepted it. A backend that was
skipped, because the request held no input for it, has no say. A custom handler
takes part by returning or wrapping `ErrRejected`. The
[engineering guide](engineering.md#refused-logins) has the mapping and the rule.

## Trust boundaries

- **An unnamed backend shares the credential.** When a request names no
  backend, each backend in turn can receive the password until one accepts the
  login. A password meant for the directory can reach a RADIUS server.
- **Any one backend is enough.** Backends are alternatives, not factors, so a
  login is as strong as the weakest backend it may reach.
- **Some backends do not check the username.** The OTP, PKCS #11, TPM 2.0 and
  YubiKey adapters drop it. The OAuth adapter forwards it, but
  `oauth.Authenticator` ignores it. Success there proves that the token, code or
  PIN is valid, not that it belongs to the named user. The caller must make that
  link.

## Alternatives not taken

`Login` does not hide a failure to destroy a credential, even when a backend has
accepted the login. The error is returned, so that the caller learns that the
credential could not be wiped.

## What it does not do

The service has no rate limiting, account lockout, logging, metrics, sessions
or authorization. It does not retry a backend or close an authenticator.
