### Changed

- `test/integration/tpm2` reads its TPM device path from `TPM2_DEVICE_PATH`.
  Unset or empty means `/dev/tpmrm0`, and the tests that need the TPM skip
  when that is absent. When the variable names a path that does not exist,
  they fail ([#91]).
- `run-suite.sh tpm2` passes the path of its simulator socket in
  `TPM2_DEVICE_PATH`. It no longer makes a link in `/dev`, and no longer
  refuses the suite because `/dev` is not writable ([#91]).
- `test/integration/tpm2` resets the lockout counter only on the TPM under
  test. For a Unix socket it uses `TPM2TOOLS_TCTI`, and the test fails when that
  is unset. It no longer uses `/tmp/swtpm-sock` because that path exists
  ([#91]).
- `test/integration/tpm2` runs `TPM_LOCKOUT_RESET_SCRIPT` only when
  `TPM2_DEVICE_PATH` is unset or names the Docker image's relay, and it fails
  first, as without a script, when a Unix socket has no `TPM2TOOLS_TCTI`.
  Elsewhere it resets through `tpm2_dictionarylockout -c` ([#91]).

[#91]: https://github.com/jeremyhahn/go-auth/issues/91
