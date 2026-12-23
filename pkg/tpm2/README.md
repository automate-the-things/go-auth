# TPM 2.0 integration tests

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

How to run the `pkg/tpm2` integration tests, and the TPM objects they need. For
the package itself, read the [user guide](../../docs/tpm2/user.md),
[architecture](../../docs/tpm2/architecture.md) and
[engineering](../../docs/tpm2/engineering.md) pages.

go-auth ships no TPM provider. The tests, in `test/integration/tpm2`, use their
own, built on go-tpm. The unit tests (`make tpm2-test`) need no TPM.

## Run with a software TPM

This needs only Docker. From the repository root:

```bash
make tpm2-integration-test
```

`make -C pkg/tpm2 integration-test` does the same. The image runs swtpm, creates
the [test objects](#test-objects) when it is built, and exposes the TPM to the
tests as `/dev/tpmrm0`.

## Run with a host TPM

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

3. Remove the objects when you are done:

   ```bash
   sudo ./pkg/tpm2/cleanup-host-tpm.sh
   ```

Some tests fail a login on purpose. Afterwards they reset the lockout counter,
so that later logins are not refused. They run the script named in
`TPM_LOCKOUT_RESET_SCRIPT` if it is set, as it is in the Docker image, and
otherwise `tpm2_dictionarylockout -c`.

## Test objects

Both the image and the setup script create these. The passwords are public test
values. Use neither the objects nor the passwords for anything else.

| Handle | Object | Password |
|---|---|---|
| `0x81000000` | RSA primary key, parent of the others | none |
| `0x81000001` | sealed data, SHA-256 | `test-password-123` |
| `0x81000002` | sealed data, SHA-256 | `different-password` |
| `0x81000003` | sealed data, SHA-256, created with a policy for PCR 7 | `test-password-123` |
| `0x81000004` | sealed data, SHA-384 | `test-password-123` |

## Troubleshooting

| Message | What to do |
|---|---|
| `TPM device not available at /dev/tpmrm0` | The test was skipped. Use Docker, or a host that has this device. The tests do not try `/dev/tpm0`. |
| `failed to open TPM device` | Check `ls -l /dev/tpmrm0`. Many distributions grant access to the `tss` group; log in again after you join it. |
| `tpm2: invalid sealed object handle` | List the handles with `tpm2_getcap handles-persistent`. If the test objects are missing, run the setup script. |
| `swtpm sockets failed to appear after 30 retries` | Check that Docker has enough resources. The limit is `MAX_RETRIES`, set twice in `pkg/tpm2/Dockerfile`: once for the build and once for the test run. |

Errors from the package itself are explained in the
[user guide](../../docs/tpm2/user.md#troubleshooting).
