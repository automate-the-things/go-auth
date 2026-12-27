# PAM architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The PAM backend checks a username and password against the host's Pluggable
Authentication Modules stack. The host's administrator decides, in a PAM
service file, what a valid login is. go-auth starts the transaction and reports
the result.

## Data flow

```
caller -> Authenticator -> SessionOpener -> Session -> libpam -> modules
              |                                          |
        service name                       auth, then account rules
```

Each authentication opens its own PAM transaction, runs the service's `auth`
rules, runs its `account` rules, and ends the transaction. Both must pass, so
an expired account is refused even when its password is right.

The opener and session are interfaces. The default pair talks to libpam through
cgo; an injected pair replaces it completely.

## Boundaries

The backend deliberately does not:

- open a login session, set credentials or change passwords. The `session` and
  `password` rules of the service file are never run. A password that must be
  changed is a failed login;
- hold a dialogue with the user. Every hidden prompt gets the same password,
  and a visible prompt is refused. A stack that asks separately for a second
  factor therefore receives the password again;
- pass on informational messages from modules. They are discarded;
- tell modules the remote host or terminal, so rules that depend on them have
  nothing to match;
- interrupt libpam. The context is checked before and after the transaction
  opens. Once PAM authentication starts, it runs to the end at its own pace.

## Trust boundaries

- **The PAM stack is fully trusted.** Modules run inside the process, with its
  privileges and with access to its memory, and they receive the plaintext
  password.
- **The service file is security policy.** go-auth accepts whatever it accepts.
- **Credentials stay in locked memory** until the PAM calls start. For those
  calls go-auth makes one ordinary memory copy and wipes it when they return.
  The binding copies it again into C memory for each prompt. The module owns
  that copy, and go-auth cannot wipe it. These copies are residue R6 in the
  [credential residue register](../security/credential-residues.md).

## Decisions

**Closing fails closed.** If the login succeeds but ending the transaction
fails, the caller gets an error.

**cgo alone selects the libpam implementation.** Without cgo the package still
compiles, and asking for the default opener is an error at construction.

## Rejected alternatives

- **Giving libpam an ordinary Go string of the password.** A Go string cannot be
  wiped by normal means. The copy used is backed by a buffer that is wiped when
  the PAM calls return.
- **Ignoring an error when the transaction closes.** The caller would see a
  success that PAM did not finish.
