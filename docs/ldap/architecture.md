# LDAP: architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The LDAP backend answers one question: does this directory accept this password for this user? It asks by binding as the user.

Related: [engineering.md](engineering.md), [user.md](user.md), [credentials](../credential-memory/architecture.md).

## Shape

The user's DN is built from a configured template and the username. The backend opens a connection, binds with that DN and the supplied password, and closes the connection. A successful bind is a successful login.

```
caller -- username, password --> authenticator
                                   | 1. build the user DN from the template
                                   | 2. connect (LDAP, or LDAPS)
                                   | 3. StartTLS, if configured
                                   | 4. bind as the service account, if configured
                                   | 5. bind as the user
                                   v
                                directory
```

A failure at any step ends the attempt. In particular, a refused StartTLS never falls back to a clear-text bind, and a failed service bind means the user bind is not tried. A referral is a failure too: it is not followed, so the password goes only to the configured server.

The attempt also ends when the caller's context or the configured timeout does, at any step.

The service bind is only a gate: nothing is looked up with it. It suits directories or policies that expect a known account to bind first on the connection.

## Boundaries

| Piece | Holds |
|---|---|
| `pkg/ldap` | DN construction, step order, TLS choice, service-account password |
| `github.com/go-ldap/ldap/v3` | LDAP protocol and connection |
| `pkg/internal/credential` | Checking, lending and destroying credentials |
| `pkg/api` | Routing a login to this backend by name |

The backend stores nothing.

## Trust boundaries

- **Network.** A simple bind sends the password as is. Only LDAPS or StartTLS protects it. The choice belongs to the caller.
- **Directory.** The server's answer to the bind is the whole decision. Whoever can impersonate the server can approve any login, so certificate verification matters as much as encryption.
- **Username.** The caller validates it and escapes it for use in a DN before the call; see [user.md](user.md#handle-usernames-safely).
- **Memory.** The backend keeps passwords in locked memory and copies one out only while a bind runs. go-ldap's own packet holds a further copy until the memory is reused: residue R1 in the [residue register](../security/credential-residues.md).

## Alternatives not taken

| Alternative | Why not |
|---|---|
| Give go-ldap an ordinary string copy of the password | A Go string cannot be wiped. go-ldap accepts only a string, so it is lent one whose bytes are zeroed when the bind returns |
| Cancel a login by closing the go-ldap connection | go-ldap swaps its connection during StartTLS without a lock, so that would be a data race. The backend opens the network connection itself and closes that |
| Check the URL before applying the options | A password passed in an option would be unknown to the constructor when it refuses, and would not be destroyed |

## What it does not do

- Search the directory, read attributes, or resolve groups and roles. All users must fit one DN pattern.
- Reuse connections. A bind changes the identity of the whole connection, so each login opens its own.
- Change passwords.
- Fail over between servers, retry, or limit login attempts.

## References

- [RFC 4511: the LDAP protocol](https://www.rfc-editor.org/rfc/rfc4511)
- [RFC 4513: LDAP authentication methods](https://www.rfc-editor.org/rfc/rfc4513)
- [RFC 4514: string form of DNs](https://www.rfc-editor.org/rfc/rfc4514)
