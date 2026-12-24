# TPM 2.0 engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Package `github.com/jeremyhahn/go-auth/pkg/tpm2`.

## Exported surface

```go
type Handle uint32

type Config struct {
	DevicePath    string
	SealedHandle  Handle
	PCRSelection  []int
	HashAlgorithm string
}

type TPMProvider interface {
	Open(ctx context.Context, cfg Config) (TPMSession, error)
}

type TPMSession interface {
	Unseal(ctx context.Context, handle Handle, password enclave.ByteAccess) (enclave.ByteAccess, error)
	Close(ctx context.Context) error
}

func NewAuthenticator(cfg Config, provider TPMProvider) (*Authenticator, error)
func (a *Authenticator) Authenticate(ctx context.Context, password enclave.ByteAccess) error
func SetSystemTPMProvider(p TPMProvider)
```

No build installs a system provider. A nil `provider` works only after
`SetSystemTPMProvider`, which is not synchronized; call it during start-up.

## Configuration

`NewAuthenticator` checks these in order, before it looks at the provider. The
errors are untyped.

| Field | Rule | Error |
|---|---|---|
| `DevicePath` | Not empty | `tpm2: device path must not be empty` |
| `SealedHandle` | Not zero | `tpm2: sealed handle must be specified` |
| `PCRSelection` | At least one entry | `tpm2: at least one PCR must be selected` |
| `PCRSelection` | Each from 0 to 23 | `tpm2: PCR <n> is invalid; must be between 0 and 23` |
| `HashAlgorithm` | Empty, `SHA1`, `SHA256`, `SHA384` or `SHA512`, in that case | `tpm2: unsupported hash algorithm: <name>` |

An empty `HashAlgorithm` reaches the provider as an empty string. The provider
must read it as SHA-256.

## Provider contract

- `Open` receives the whole configuration, including the PCR selection. The
  package does nothing else with the selection.
- `Unseal` borrows `password`: read it with `WithBytes`, do not keep or destroy
  it.
- `Unseal` returns the data in an enclave that the authenticator then owns.
  Move the TPM response there with `enclave.NewMemory`, which wipes the source.
- With nothing to return, return a plain `nil`, never a nil pointer of a
  concrete type. The authenticator would call a method on it. A nil result with
  a nil error counts as success.
- Map failures to `ErrTPMUnavailable`, `ErrInvalidPassword`, `ErrPCRMismatch`
  and `ErrInvalidHandle` where they apply.
- `Close` runs once after each successful `Open`.
- Honor the context. The authenticator checks it only before `Open`.
- Be safe for concurrent use if the application authenticates concurrently.

`test/integration/tpm2/tpm2_integration_test.go` holds a working provider over
`github.com/google/go-tpm`. When an object has a policy, that provider runs
only the PCR policy and does not present the password. A provider that must
enforce both has to satisfy a policy that includes the authorization value.

## Invariants

- `Authenticate` borrows the password and never destroys it. It always needs a
  live one, even for an object that only a PCR policy protects.
- The unsealed enclave is destroyed before `Authenticate` returns, on every
  path, including when it arrives alongside an error.
- A failed `Close` or a failed destroy fails the authentication.
- `Authenticator` has no mutable state and no `Close`.

See [Credentials](../credential-memory/architecture.md) for the ownership rules.

## Errors

| Error | Source |
|---|---|
| `ErrNilAuthenticator` | `Authenticate` on a nil receiver |
| `ErrEmptyPassword` | The password is nil or destroyed; a destroyed one also matches `enclave.ErrEnclaveDestroyed` |
| `ErrTPMUnavailable` | Provider: the device cannot be opened |
| `ErrInvalidPassword` | Provider: the authorization value was rejected |
| `ErrPCRMismatch` | Provider: the PCR policy was not satisfied |
| `ErrInvalidHandle` | Provider: no usable object at the handle |

Provider errors pass through unchanged. Several failures in one call are
joined, so use `errors.Is`. A nil `provider` with none installed gives an
untyped `tpm2: system provider unavailable; configure a TPM provider`.

## Observability

The package emits no logs or metrics. The returned error is the only signal.
What the provider logs is up to the application that supplies it.

Record the sealed handle, the outcome and the error. Alert on `ErrPCRMismatch`,
which means that the platform state has changed, and on `ErrTPMUnavailable`.
Count `ErrInvalidPassword` as a refused login. These depend on the provider
mapping its failures to them. A provider must never log the password or the
unsealed data.

## Tests

- `make tpm2-test` runs the unit tests against a mock provider. They cover
  validation, error propagation, concurrency and the destruction of unsealed
  data. They do not assert that the session is closed.
- `make tpm2-integration-test` runs `test/integration/tpm2` (build tag
  `integration`) against a software TPM in Docker. It covers right and wrong
  passwords, PCR policies, hash algorithms, bad handles, an absent device,
  contexts and concurrent logins, all through the test's own provider.
- The same tests can use a host TPM. `pkg/tpm2/setup-host-tpm.sh` provisions
  the objects and **replaces the persistent handles `0x81000000` to
  `0x81000004`**; `pkg/tpm2/cleanup-host-tpm.sh` removes them. Tests that need
  the device skip when `/dev/tpmrm0` is absent.
