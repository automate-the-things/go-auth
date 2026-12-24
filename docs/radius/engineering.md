# RADIUS: engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The contract of `github.com/jeremyhahn/go-auth/pkg/radius`. Design is in [architecture.md](architecture.md), usage in [user.md](user.md).

## Exported surface

```go
type Authenticator struct{ /* unexported */ }
type Option func(*authConfig)

func NewAuthenticator(address string, sharedSecret enclave.ByteAccess, opts ...Option) (*Authenticator, error)
func (a *Authenticator) Authenticate(ctx context.Context, username string, password enclave.ByteAccess) error
func (a *Authenticator) Close() error

type EAPTLSConfig struct {
	TLSConfig     *tls.Config // required
	Identity      string      // default: the username given to Authenticate
	OuterIdentity string      // default: Identity
	FragmentSize  int         // default: 1010
}
```

`address` is `host:port`; no port is assumed.

| Option | Default | Effect |
|---|---|---|
| `WithNetwork(string)` | `"udp"` | Network for the plain transport, such as `"udp4"`. Ignored with RadSec, which uses `"tcp"` |
| `WithTLSConfig(*tls.Config)` | off | Turns on RadSec. The configuration is cloned; nil is an error |
| `WithEAPTLS(*EAPTLSConfig)` | off | Uses EAP-TLS in place of PAP. **Nil leaves PAP in force, without an error** |
| `WithRetry(time.Duration)` | no resending | Interval at which an unanswered request is resent |
| `WithMaxPacketErrors(int)` | no limit | Number of malformed replies, or replies that fail the Response Authenticator check, that ends an exchange. EAP-TLS replies that fail only the Message-Authenticator check are not counted |
| `WithDialTimeout(time.Duration)` | none | Bounds connecting (with RadSec, the TLS handshake too), not waiting for a reply |
| `WithInsecureSkipVerify(bool)` | `false` | Skips the Response Authenticator check. It affects neither TLS verification nor the EAP-TLS Message-Authenticator check |
| `WithTLSDialer(dialContext)` | `tls.Dialer` | Test seam. Replaces the RadSec dialer, TLS included: a plain dialer means no TLS |
| `WithPacketExchanger(packetExchanger)` | none | Test seam, usable only inside the package. It must not keep the packet after returning |

Nil options are skipped, and zero or negative numbers leave the default.

Neither TLS configuration gets a minimum version from this package. RadSec takes a missing `ServerName` from the address. EAP-TLS has no address to take it from, so `EAPTLSConfig.TLSConfig` needs `ServerName` or `crypto/tls` refuses the handshake.

## Invariants

- **Ownership.** `NewAuthenticator` owns the shared secret on every return path: it destroys it on error, and `Close` destroys it otherwise. The password given to `Authenticate` is borrowed and never destroyed.
- **FIPS first.** Under FIPS activation the constructor returns `ErrFIPSUnsupported` before looking at any argument. Detection is described in [FIPS](../fips/architecture.md#detecting-activation).
- **Concurrency.** `Authenticate` may be called concurrently. `Close` waits for calls in flight, is idempotent, and makes later calls fail with `ErrClosed`.
- **Context.** Cancellation and deadlines are honored on entry and during an exchange. Without a deadline, a silent server blocks the call, and `Close` with it. A nil `ctx` means `context.Background()`.

### PAP

- The password may be at most 128 bytes.
- Only Access-Accept returns nil.

### EAP-TLS

- The password is ignored and may be nil.
- **The username is ignored when `Identity` is set.** The result then speaks for the configured certificate and identity, not for the username passed in.
- `Identity` goes in the EAP identity response and `OuterIdentity` in the User-Name attribute. Both are sent before any TLS.
- Success needs all three: an Access-Accept that verifies, an EAP-Success inside it, and a TLS handshake that finished without error.
- A reply that fails Message-Authenticator verification changes no state, and the request is sent again.
- A conversation ends with an error after 100 round trips.
- `FragmentSize` is capped at 4096, but a RADIUS packet is itself limited to 4096 bytes. A fragment near the cap cannot be sent.

## Errors

Every error is a refusal; only nil means the login was accepted.

| Error | Returned by | When |
|---|---|---|
| `ErrFIPSUnsupported` | `NewAuthenticator` | FIPS is active |
| `ErrEmptyAddress` | `NewAuthenticator` | The address is empty |
| `ErrMissingSharedSecret` | `NewAuthenticator` | The secret is nil or destroyed |
| `ErrRejected` | `Authenticate` | The server sent Access-Reject, or an EAP-Failure inside an Access-Accept |
| `ErrMissingUsername` | `Authenticate` | PAP with an empty username |
| `ErrMissingPassword` | `Authenticate` | PAP with a nil or destroyed password |
| `ErrClosed` | `Authenticate` | `Close` was called |
| `ctx.Err()` | `Authenticate` | The context ended before an answer arrived |

A destroyed enclave also matches `enclave.ErrEnclaveDestroyed`.

These have no sentinel in this package:

- A nil `EAPTLSConfig.TLSConfig`, or no identity at all, is reported by `Authenticate`, not the constructor.
- An unexpected reply code is `radius: unexpected response code ...`.
- When `WithMaxPacketErrors` is reached on an unverifiable reply, the error is `*radius.NonAuthenticResponseError` from `layeh.com/radius`.
- Connection errors are returned as they come from `net` or `crypto/tls`.
- A failed EAP-TLS handshake is returned only if the server then sends an Access-Accept. Otherwise the caller sees what the server did: usually `ErrRejected`, or a deadline.

## Observability

The package emits no logs or metrics. The returned error is the only signal.
Resent requests and discarded replies are not reported.

Record the username, the server, the duration and the outcome of each login.
Count `ErrRejected` apart from the rest: it is the server's refusal, while a
deadline or a connection error means that no usable answer arrived. With
EAP-TLS, record the configured identity, because the username may be ignored. A
failed EAP-TLS handshake usually shows only as `ErrRejected` or a deadline, so
look for its cause in the server's log.

## Tests

| Command | Runs |
|---|---|
| `make radius-test` | Unit tests, with cgo off |
| `make radius-integration-test` | Integration tests against FreeRADIUS, in Docker |

The integration tests carry the `integration` build tag and live in `test/integration/radius`. They expect FreeRADIUS on the loopback interface, at UDP port 1812 and RadSec port 2083. The Docker image provides it, configured from `pkg/radius/testdata/server`. The certificates in `pkg/radius/testdata/certs` are not tracked: the image issues a throwaway CA, server certificate and client certificate when it is built. The unit tests issue their own in memory.

- **Unit:** options and defaults, both transports, cancellation, secret ownership, and closing during a call. EAP-TLS runs against an in-process fake server, including forged replies (`TestAuthenticateEAPTLSDiscardsForgedReject`, `TestAuthenticateEAPTLSDiscardsForgedChallenge`) and a handshake without an accept (`TestAuthenticateEAPTLSRequiresAccessAccept`).
- **FIPS:** `TestFIPSActivationRefusesRADIUS` runs the test binary again with `GODEBUG=fips140=only` and expects the refusal.
- **Integration:** PAP success, wrong password and unknown user, each over UDP and RadSec, and EAP-TLS success over UDP.
