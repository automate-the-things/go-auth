### Changed

- `pkg/oauth`: `Config.Validate` and `NewAuthenticator` return
  `ErrInvalidConfiguration` when OIDC is enabled without a
  `Validation.Method`, in every flow other than token validation, which keeps
  its hybrid default. Set a method, and the URL it needs, to upgrade ([#146]).

### Fixed

- `pkg/oauth`: `ValidateIDToken` returns `ErrInvalidConfiguration` instead of
  panicking when there is no token validator ([#146]).

[#146]: https://github.com/jeremyhahn/go-auth/issues/146
