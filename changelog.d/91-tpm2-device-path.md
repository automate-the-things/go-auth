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
- `test/integration/tpm2` resets the lockout counter with
  `tpm2_dictionarylockout -c` and no longer runs `TPM_LOCKOUT_RESET_SCRIPT`,
  which resets the simulator at a fixed socket ([#91]).

[#91]: https://github.com/jeremyhahn/go-auth/issues/91
