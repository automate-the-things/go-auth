### Changed

- `pkg/otp`: `ProvisioningURI` returns `ErrInvalidConfig` when `Issuer` or
  `AccountName` contains a colon, which made the label ambiguous.
  `NewAuthenticator` still accepts such names, so accounts already enrolled can
  log in ([#130]).

### Fixed

- `pkg/otp`: `ProvisioningURI` writes a space in the issuer as `%20` instead of
  `+`, which authenticator apps showed to the user ([#130]).
- `pkg/otp`: TOTP validation at a time within `Skew` steps of the Unix epoch no
  longer accepts codes from more than `Skew` steps ahead ([#130]).

[#130]: https://github.com/jeremyhahn/go-auth/issues/130
