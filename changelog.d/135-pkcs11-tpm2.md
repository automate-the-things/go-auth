### Added

- `pkg/pkcs11`, `pkg/tpm2`: `ErrSystemProviderUnavailable`, returned by
  `NewAuthenticator` when no provider is given and none is installed ([#135]).
- `pkg/pkcs11`: `ErrInvalidSlot` ([#135]).

### Changed

- `pkg/pkcs11`: `NewAuthenticator` refuses a `Slot` that is not a decimal number
  that fits in 32 bits. It failed at the first login before ([#135]).

### Fixed

- `pkg/pkcs11`: concurrent logins through the built-in provider no longer
  disturb each other. They run one at a time in the process, and a login that
  waits stops when its context ends ([#135]).
- `pkg/tpm2`: changing the `PCRSelection` slice after `NewAuthenticator` no
  longer changes the authenticator ([#135]).
- `examples/tpm2` runs, with a simulated TPM, and `examples/pkcs11` no longer
  matches `ErrInvalidPIN`, which the built-in provider did not return ([#135]).

[#135]: https://github.com/jeremyhahn/go-auth/issues/135
