### Added

- One toolchain image, `build/docker/devcontainer/Dockerfile`, with the
  stages `base` (Go 1.27.5 pinned by digest), `toolchain` and `integration`,
  and a hardened compose service for the integration image; every tool
  version and download SHA-256 lives in `scripts/tool-pins.sh` ([#91]).
  The Makefile and CI do not use the image yet.
- `docker compose -f build/docker/devcontainer/compose.yaml run --rm
  integration <suite>` runs one `test/integration` suite through
  `build/docker/devcontainer/run-suite.sh`. It starts FreeRADIUS, ORY Hydra
  (with its test clients) or swtpm on loopback, with their state in the
  tmpfs, and fails a run in which no test ran or a TPM test was skipped
  ([#91]). The PAM accounts and service, and the RADIUS certificates, are
  made when the image is built; no key is committed. The user `dev` is in
  the `shadow` group, because `pam_unix` run as a user other than root
  cannot check another account's password otherwise under
  `no-new-privileges`.
- The `tpm2` suite is refused (exit 3) under the hardened service: the test
  opens the fixed path `/dev/tpmrm0`, and `/dev` is a root-owned tmpfs the
  non-root user cannot write. The simulator is started and provisioned
  before the refusal; the suite runs once the test reads its device path
  from the environment ([#91]).

[#91]: https://github.com/jeremyhahn/go-auth/issues/91
