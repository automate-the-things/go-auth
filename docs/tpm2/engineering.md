# TPM 2.0 engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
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
errors are untyped, except `ErrFIPSUnsupported`. It copies `PCRSelection`, so a later change to the caller's
slice has no effect.

| Field | Rule | Error |
|---|---|---|
| `DevicePath` | Not empty | `tpm2: device path must not be empty` |
| `SealedHandle` | Not zero | `tpm2: sealed handle must be specified` |
| `PCRSelection` | At least one entry | `tpm2: at least one PCR must be selected` |
| `PCRSelection` | Each from 0 to 23 | `tpm2: PCR <n> is invalid; must be between 0 and 23` |
| `HashAlgorithm` | Empty, `SHA1`, `SHA256`, `SHA384` or `SHA512`, in that case | `tpm2: unsupported hash algorithm: <name>` |
| `HashAlgorithm` | Not `SHA1` when [FIPS is activated](../fips/engineering.md#tpm-20) | `ErrFIPSUnsupported`, wrapped |

An empty `HashAlgorithm` reaches the provider as an empty string. The provider
must read it as SHA-256. FIPS activation does not change this.

## Provider contract

- `Open` receives the whole configuration, including the PCR selection. The
  package does nothing else with the selection.
- `Unseal` borrows `password`: read it with `WithBytes`, do not keep or destroy
  it.
- `Unseal` returns the data in an enclave that the authenticator then owns.
  Move the TPM response there with `enclave.NewMemory`, which wipes the source.
- Return a nil error only when the TPM released the object. Return an error in
  every other case.
- With no data to return, return a plain `nil`, never a nil pointer of a
  concrete type. The authenticator would call a method on it, which panics.
- Map failures to `ErrTPMUnavailable`, `ErrInvalidPassword`, `ErrPCRMismatch`
  and `ErrInvalidHandle` where they apply.
- `Close` runs once after each successful `Open`. It gets the login's context,
  which may already be done. Release the session anyway.
- Honor the context in `Open` and `Unseal`. The authenticator checks it only
  before `Open`, and replaces a nil context with `context.Background()`.
- Be safe for concurrent use if the application authenticates concurrently.

`test/integration/tpm2/tpm2_integration_test.go` holds a test provider over
`github.com/google/go-tpm`. That library's package is also named `tpm2`, so the
test imports this one as `tpm2auth`. The test provider does not meet every rule
above: it does not use the context and maps errors by their text. When an object has a policy, that provider
runs only the PCR policy and does not present the password. A provider that must
enforce both has to satisfy a policy that includes the authorization value.

## Invariants

- `Authenticate` borrows the password and never destroys it. It always needs a
  live one, even for an object that only a PCR policy protects.
- The unsealed enclave is destroyed before `Authenticate` returns, on every
  path, including when it arrives alongside an error.
- A failed `Close` or a failed destroy fails the authentication.
- `Authenticator` has no mutable state and no `Close`. It is safe for concurrent
  use if its provider is.

See [Credentials](../credential-memory/engineering.md#ownership-rules) for the ownership rules.

## Errors

| Error | Source |
|---|---|
| `ErrSystemProviderUnavailable` | `NewAuthenticator`: `provider` is nil and none is installed |
| `ErrFIPSUnsupported` | `NewAuthenticator`: `HashAlgorithm` is `SHA1` and FIPS is activated |
| `ErrNilAuthenticator` | `Authenticate` on a nil receiver |
| `context.Canceled`, `context.DeadlineExceeded` | The context was done before `Open`, or the provider returned it |
| `ErrEmptyPassword` | The password is nil or destroyed; a destroyed one also matches `enclave.ErrEnclaveDestroyed` |
| `ErrTPMUnavailable` | Provider: the device cannot be opened |
| `ErrInvalidPassword` | Provider: the authorization value was rejected |
| `ErrPCRMismatch` | Provider: the PCR policy was not satisfied |
| `ErrInvalidHandle` | Provider: no usable object at the handle |

Provider errors pass through unchanged. Several failures in one call are
joined, so use `errors.Is`.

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
  validation, error propagation, concurrency, the destruction of unsealed data,
  that each session is closed once and a failed `Close` fails the login, and
  that `SHA1` is refused only when FIPS is activated.
- `make tpm2-integration-test` runs `test/integration/tpm2` (build tag
  `integration`) against a software TPM in Docker. It covers right and wrong
  passwords, a PCR policy, objects sealed with SHA-256 and SHA-384, a bad
  handle, an absent device, contexts and concurrent logins, all through the
  test's own provider. That provider uses `HashAlgorithm` only for an object with
  a policy, so only the SHA-256 PCR bank is exercised. It also holds a lock, so
  that one login at a time reaches the TPM.
  The tests for several PCRs and for a bad handle check that the login fails, not
  which error it returns.
- The same tests can use a [host TPM](#run-with-a-host-tpm), or the device or
  Unix socket named in `TPM2_DEVICE_PATH`. When the variable is unset or empty
  they use `/dev/tpmrm0`, and the tests that need the device skip if it is
  absent. When the variable names a path that does not exist, those tests fail.

### Test your own code

Pass a fake `TPMProvider` to `NewAuthenticator`; no TPM is needed. Its session
returns `enclave.NewMemory(data)` for a success, or one of the errors above.
`pkg/tpm2/example_test.go` holds a small one, `mockTPMProviderExample`.

### Run with a host TPM

You need `/dev/tpmrm0`, permission to open it, and `tpm2-tools`. Run every
command from the repository root.

> **Warning:** the setup script removes whatever is stored at persistent handles
> `0x81000000` to `0x81000004`, then creates the test objects there. Check
> first with `tpm2_getcap handles-persistent`. The tests also reset the TPM's
> dictionary-attack lockout counter.

1. Create the test objects. The script asks for confirmation; answer `yes`.

   ```bash
   sudo ./pkg/tpm2/setup-host-tpm.sh
   ```

2. Run the tests:

   ```bash
   go test -v -tags integration ./test/integration/tpm2
   ```

   This uses `/dev/tpmrm0`, and the tests that need the TPM skip if it is
   absent. To use another character device or a Unix socket, name it in
   `TPM2_DEVICE_PATH`; an empty value means the default. A path you name must
   exist, or those tests fail:

   ```bash
   TPM2_DEVICE_PATH=/dev/tpmrm1 go test -v -tags integration ./test/integration/tpm2
   ```

   The setup script does not read this variable. Create the
   [test objects](#test-objects) on the TPM you name first.

3. Remove the objects when you are done:

   ```bash
   sudo ./pkg/tpm2/cleanup-host-tpm.sh
   ```

Some tests fail a login on purpose. Afterwards they reset the lockout counter,
so that later logins are not refused. They send the command to the same device
path as the logins, with an empty lockout password, so it reaches the TPM under
test and no other. `TPM2TOOLS_TCTI` and `TPM_LOCKOUT_RESET_SCRIPT` do not affect
it. A failed reset does not fail the test: it only logs a warning, which
`go test -v` shows.

### Test objects

Both the image and the setup script create these. The passwords are public test
values. Use neither the objects nor the passwords for anything else.

| Handle | Object | Password |
|---|---|---|
| `0x81000000` | RSA primary key, parent of the others | none |
| `0x81000001` | sealed data, SHA-256 | `test-password-123` |
| `0x81000002` | sealed data, SHA-256 | `different-password` |
| `0x81000003` | sealed data, SHA-256, created with a policy for PCR 7 | `test-password-123` |
| `0x81000004` | sealed data, SHA-384 | `test-password-123` |

### Integration test troubleshooting

| Message | What to do |
|---|---|
| `TPM device not available at /dev/tpmrm0` | The test was skipped. Use Docker, or a host that has this device. The tests do not try `/dev/tpm0`. |
| `failed to open TPM device` | Check `ls -l /dev/tpmrm0`. Many distributions grant access to the `tss` group; log in again after you join it. |
| `tpm2: invalid sealed object handle` | List the handles with `tpm2_getcap handles-persistent`. If the test objects are missing, run the setup script. |
| `swtpm sockets failed to appear after 30 retries` | Check that Docker has enough resources. The limit is `MAX_RETRIES`, set twice in `pkg/tpm2/Dockerfile`: once for the build and once for the test run. |
