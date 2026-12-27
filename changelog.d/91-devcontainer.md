### Added

- One toolchain image, `build/docker/devcontainer/Dockerfile`, with the
  stages `base` (Go 1.27.5 pinned by digest), `toolchain` and `integration`,
  and a hardened compose service for the integration image; every tool
  version and download SHA-256 lives in `scripts/tool-pins.sh` ([#91]).
  The Makefile and CI do not use the image yet.
- `build/docker/devcontainer/compose.sh run --rm integration <suite>` runs
  one `test/integration` suite through
  `build/docker/devcontainer/run-suite.sh`. It starts the daemon the suite
  needs: FreeRADIUS, ORY Hydra (with its test clients) or swtpm, which listens
  on a Unix socket. The container has no network but loopback, and the daemons
  keep their state in the tmpfs or in memory. A run fails when no top-level test ran and passed, and an `auth`
  or `tpm2` run also fails on any skipped test or when the SoftHSM module
  is missing ([#91]). Run this way, `auth`, `ldap`, `oauth`, `otp`, `pam`,
  `radius` and `tacacs` pass, and `tpm2` is refused. Hydra is pinned to its
  SQLite build, which `DSN=memory` needs. The PAM accounts and service, and
  the RADIUS certificates, are made when the image is built; no key is
  committed. The user `dev` is in
  the `shadow` group, because `pam_unix` run as a user other than root
  cannot check another account's password otherwise under
  `no-new-privileges`.
- `compose.yaml` takes the `goproxy` and `gomodauth` build secrets only from
  the variables `DEVCONTAINER_GOPROXY` and `DEVCONTAINER_GOMODAUTH`, never
  from a file, because its build context is the checkout. `compose.sh`
  reads `DEVCONTAINER_GOPROXY_FILE` and `MODULE_ENV_FILE` into them, and
  refuses a file inside the checkout, with both paths resolved physically so
  that a symlink cannot hide it, and a file with more than one hard link
  ([#91]).
- The `tpm2` suite is refused (exit 3) under the hardened service: the test
  opens the fixed path `/dev/tpmrm0`, and `/dev` is a root-owned tmpfs the
  non-root user cannot write. The simulator is started and provisioned
  before the refusal; the suite runs once the test reads its device path
  from the environment ([#91]).

[#91]: https://github.com/jeremyhahn/go-auth/issues/91
