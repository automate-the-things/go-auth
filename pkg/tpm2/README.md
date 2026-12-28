# pkg/tpm2

TPM 2.0 authentication: a login succeeds when the TPM unseals the configured
object. The application supplies the provider that talks to the TPM.
The [TPM 2.0 guide](../../docs/tpm2.md) explains how to use it.
[COVERAGE.md](../../test/integration/COVERAGE.md#tpm-20) lists what the
integration tests prove.

## Integration tests in Docker

```bash
make tpm2-integration-test
```

This builds an image from `pkg/tpm2/Dockerfile` with the software TPM swtpm and
runs `go test -tags integration ./test/integration/tpm2` inside it.

## Integration tests on a host TPM

The tests open `/dev/tpmrm0` and expect these persistent objects:

| Handle | Object | Password |
|---|---|---|
| `0x81000000` | Primary key | none |
| `0x81000001` | Sealed object | `test-password-123` |
| `0x81000002` | Sealed object | `different-password` |
| `0x81000003` | Sealed object with a PCR 7 policy | `test-password-123` |
| `0x81000004` | Sealed object, SHA-384 | `test-password-123` |

`setup-host-tpm.sh` creates them. It needs `/dev/tpmrm0` and tpm2-tools, and
asks you to type `yes`. It then removes any object already at these handles
before it creates the new ones.

```bash
cd pkg/tpm2
sudo ./setup-host-tpm.sh
cd ../..
go test -tags integration ./test/integration/tpm2
```

The objects stay in the TPM until you remove them. `cleanup-host-tpm.sh` removes
whatever is at the five handles, and does not ask first:

```bash
sudo pkg/tpm2/cleanup-host-tpm.sh
```

Neither script passes an owner password, so they do not work on a TPM that has
one.

Do not run these scripts on a TPM whose handles `0x81000000` to `0x81000004`
hold objects that you need.
