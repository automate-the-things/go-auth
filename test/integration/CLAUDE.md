# CLAUDE.md: integration tests

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-24
> Conflicts with this document are defects. Fix them here first.

Rules for coding agents that work on the integration tests.
[AGENTS.md](AGENTS.md) holds the same rules for other agents. Change both files
together. The rules in the [root CLAUDE.md](../../CLAUDE.md) also apply.

[COVERAGE.md](COVERAGE.md) maps each capability to the test that proves it.

## Suites

Run a suite from the repository root with its target.

| Directory | Target | Needs | Runs against |
|---|---|---|---|
| `auth` | `make pkcs11-integration-test` | Docker | SoftHSM in the container |
| `ldap` | `make ldap-integration-test` | Docker | A stub LDAP server that the test starts |
| `oauth` | `make oauth-integration-test` | Docker | Ory Hydra in the container |
| `otp` | `make otp-integration-test` | Go only | Nothing external |
| `pam` | `make pam-integration-test` | Docker | Linux-PAM with `pam_unix` and test users in the container |
| `radius` | `make radius-integration-test` | Docker | FreeRADIUS in the container, with RadSec and EAP-TLS |
| `tacacs` | `make tacacs-integration-test` | Docker | A TACACS+ server that the test starts |
| `tpm2` | `make tpm2-integration-test` | Docker | swtpm in the container, as `/dev/tpmrm0` |

- `make integration-test` runs every target.
- The PKCS#11 suite is in `auth`, not in a `pkcs11` directory.
- There is no YubiKey suite. `make yubikey-integration-test` runs only the unit
  tests of `pkg/yubikey`.
- Each Docker suite uses one container. The image is built from
  `pkg/<backend>/Dockerfile`, and the service and the tests run inside it. You
  do not start a service yourself.
- The integration workflow runs daily, on demand, and on pushes to `main` and
  `develop` that change certain paths. It does not run on pull requests. Run the
  suite of the backend you change before you open one.

## Build tags

Every file here starts with `//go:build integration`. The PKCS#11 suite uses
`//go:build integration && cgo && pkcs11`. Without the tag, `go test ./...`
does not build these tests.

The PAM, PKCS#11 and TPM 2.0 images build with cgo. The others build without it.

## Skips

Some tests skip when their service is absent, for example when there is no
`/dev/tpmrm0` or no SoftHSM library. A few OAuth tests skip in the container
too. A run that passes with skips does not prove the skipped capability. Read
the verbose output where the suite prints it, and see
[COVERAGE.md](COVERAGE.md) for the tests that do not count.

Outside its container, the TPM 2.0 suite uses the host's `/dev/tpmrm0`. Read
[docs/tpm2/engineering.md](../../docs/tpm2/engineering.md) before you run it
that way.

## Add a test

1. Add the test to the suite of its backend. Start a new file with the build tag
   of that suite.
2. Call the exported API of the backend package or of `pkg/api`.
3. Seal credentials with the helper of the suite: `sealed(t, value)`, or
   `sealForTest(t, value)` in `oauth`.
4. Assert the result. A test that only logs a value proves nothing.
5. For a refusal, check the specific error when the package has one.
6. Do not add a skip to hide a missing service. Add the service to the image.
7. Do not wait with a fixed sleep. Wait for the condition.
8. If the test needs a user, token or certificate, add it to
   `pkg/<backend>/Dockerfile` or `pkg/<backend>/testdata`.
9. Run the target of the suite.
10. Update [COVERAGE.md](COVERAGE.md) in the same pull request.

## Add a suite

1. Create `test/integration/<backend>`.
2. If it needs a service, add `pkg/<backend>/Dockerfile`. Follow
   `pkg/ldap/Dockerfile` for a test with its own server, or
   `pkg/radius/Dockerfile` for a separate service.
3. Make the `integration-test` target in `pkg/<backend>/Makefile` build the
   image and run it. The root `make <backend>-integration-test` calls that
   target.
4. Add the suite to the table above, to [AGENTS.md](AGENTS.md) and to
   [COVERAGE.md](COVERAGE.md).
