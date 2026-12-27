# RADIUS: architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The RADIUS backend is a client that asks a RADIUS server to accept or reject a login, by password (PAP) or by client certificate (EAP-TLS).

Related: [engineering.md](engineering.md), [user.md](user.md), [credentials](../credential-memory/architecture.md), [FIPS](../fips/architecture.md).

## Shape

Two choices are independent of each other:

- **Method.** PAP by default; EAP-TLS when configured.
- **Transport.** UDP by default; RadSec (RADIUS inside TLS, RFC 6614) when configured.

**PAP** is one exchange: an Access-Request with the username and the obfuscated password, answered by Access-Accept or Access-Reject.

**EAP-TLS** is a conversation. The TLS handshake is cut into fragments and carried in a series of Access-Request and Access-Challenge packets:

```
crypto/tls client <--> in-memory connection <--> EAP fragments <--> RADIUS packets <--> server
```

The Go TLS stack does the handshake and knows nothing of RADIUS. The server decides the outcome: a finished handshake is not a login until an Access-Accept arrives.

Each packet exchange opens its own connection, so an EAP-TLS login over RadSec makes one TLS connection per round trip.

## Boundaries

| Piece | Holds |
|---|---|
| `pkg/radius` | Both methods, the RadSec transport, EAP and Message-Authenticator handling, the FIPS refusal |
| `pkg/radius/internal/tlsio` | The in-memory connection between `crypto/tls` and EAP |
| `layeh.com/radius` | Packet encoding, password obfuscation, the UDP client |
| `pkg/internal/credential` | Checking, lending and destroying credentials |
| `pkg/api` | Routing a login to this backend by name |

The backend stores nothing.

## Trust boundaries

- **Shared secret.** Over UDP it is all that authenticates the server's replies. Whoever has it and sits on the network path can approve any PAP login over UDP and read any captured PAP password. Over RadSec, RFC 6614 §2.3 fixes the secret to the public string `radsec`, so there the server is authenticated by its TLS certificate, not by the secret.
- **Network, UDP.** Usernames travel in clear. PAP passwords are hidden only by an MD5 keystream derived from the shared secret (RFC 2865 §5.2). Use RadSec, or a network you trust.
- **Network, RadSec.** TLS protects the whole packet. The shared secret is still used inside it, and the packet still depends on MD5, so the whole backend refuses to run when FIPS is enforced. See [FIPS](../fips/engineering.md#radius).
- **EAP-TLS replies.** Every reply must carry a valid Message-Authenticator. One that does not is treated as never received (RFC 3579 §3.1 and §3.2), so a forged reject is not taken as an answer and a forged challenge cannot steer the login. A reply that fails the Response Authenticator check is skipped too, and counts toward `WithMaxPacketErrors` if that is set. A reply discarded for its Message-Authenticator does not count there, but uses up one of the 100 round trips.
- **EAP-TLS identity.** The identity is sent in clear, before the TLS handshake. Only RadSec hides it.
- **Memory.** The shared secret stays in locked memory and is lent for the length of a login. The password is obfuscated straight from its locked memory, so this package makes no plaintext copy of it. What the MD5 and HMAC states keep is residue R2 in the [residue register](../security/credential-residues.md).

## Rejected alternatives

- **RadSec as a way to run when FIPS is enforced.** The packet inside the TLS connection still uses MD5.
- **Ending an EAP conversation on a reply that cannot be verified.** Anyone able to inject a packet could then end a login. RFC 3579 §3.2 requires the packet to be discarded.
- **Treating a finished TLS handshake as success.** The server decides authorization, so only its verified Access-Accept counts.

## What it does not do

- Act as a RADIUS server, or send accounting.
- CHAP, MS-CHAP, or EAP methods other than TLS.
- Challenge and response prompts over PAP. An Access-Challenge there is an error.
- Return reply attributes. The caller learns only whether the login was accepted.
- Fail over between servers.
