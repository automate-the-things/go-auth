### Added

- `pkg/pam`: `ErrRejected` tells a login that PAM refused from one that it could
  not decide. A custom `Session` returns it, bare or wrapped, for a refused
  login ([#132]).

### Changed

- **Breaking:** `pkg/pam`: the libpam session wraps the library's error with
  `ErrRejected` for `PAM_AUTH_ERR`, `PAM_USER_UNKNOWN`, `PAM_MAXTRIES`,
  `PAM_ACCT_EXPIRED`, `PAM_NEW_AUTHTOK_REQD` and `PAM_PERM_DENIED`, and the error
  text starts with `pam: login rejected: `. Match the library's error with
  `errors.Is`; comparing with `==` no longer works ([#132]).

[#132]: https://github.com/jeremyhahn/go-auth/issues/132
