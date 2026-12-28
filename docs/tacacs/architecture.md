# TACACS+ architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The TACACS+ backend checks a username and password against a TACACS+ server
([RFC 8907](https://www.rfc-editor.org/rfc/rfc8907)). It answers one question, "does the server accept this login?", and
returns nothing else.

## Data flow

```
caller --username, password--> Authenticator --AuthenStart(username)--> server
                                             <--GETUSER / GETPASS / GETDATA--
                                             --Continue(username | password)->
                                             <--PASS / FAIL / ERROR----------
```

1. Each authentication opens its own TCP connection. Nothing is pooled or
   shared between calls.
2. The client sends an ASCII login start with the username and the configured
   privilege level.
3. The server may prompt any number of times, within the protocol's packet
   limit. A username prompt gets the username. A password or data prompt gets
   the password.
4. PASS succeeds, and every other final outcome is an error. FOLLOW, which names
   another server, counts as a refused login; go-auth never contacts that server.
   RESTART, which asks for another authentication type, also counts as a
   refused login, because ASCII is the only type this client sends.

The wire protocol is implemented by `github.com/nwaples/tacplus`. go-auth owns
credential handling, the FIPS check, the reply policy and the errors.

## Boundaries

The backend deliberately does not:

- perform TACACS+ authorization or accounting. The privilege level is an input
  to the server's decision; it is never read back or enforced here;
- use PAP, CHAP or MS-CHAP, or change passwords. ASCII login is the only
  authentication type;
- let the caller answer prompts. A data prompt, such as a request for a second
  factor, receives the password;
- fail over between servers or retry. One authenticator has one address;
- provide transport security.

## Trust boundaries

- **The network is untrusted, and TACACS+ does not secure it.** Packet bodies
  are obfuscated with an MD5 keystream derived from the shared secret, with no
  integrity protection. The whole body is covered, where RADIUS hides only the
  password. Anyone who can alter the traffic can tamper with
  replies. Deploy it only over a protected path.
- **The server is trusted** for the decision and for the text of its error
  messages, which go-auth passes to the caller in the returned error. Treat
  that text as untrusted when displaying or logging it.
- **Credentials stay in locked memory** until they are handed to the protocol
  library. The library takes the password only as a string, so go-auth lends it
  a temporary one and zeroes its bytes afterwards. The library also copies the
  shared secret into ordinary memory for every packet. Both are residue R3 in
  the [credential residue register](../security/credential-residues.md).

## Decisions

**The backend refuses to run when FIPS is enforced.** MD5 obfuscation is the
only body encoding the protocol defines for production use, so no option makes
it compliant. The constructor returns a typed error, because otherwise the
process would start normally and panic on the first login. See [FIPS 140-3](../fips/engineering.md#tacacs).

The backend finds out by probing MD5 itself, once, at package initialization. A caller inside
`fips140.WithoutEnforcement` is refused as well. The standard library's "enabled"
flag also reports true in FIPS-capable processes where MD5 still works.

**The protocol library borrows the shared secret's locked pages directly.** It
reads the key only on the calling goroutine, so no read outlives the call and
closing the authenticator can release the key.
