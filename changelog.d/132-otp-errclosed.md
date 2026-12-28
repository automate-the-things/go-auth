### Added

- `pkg/otp`: `ErrClosed` tells a closed authenticator from a refused code
  ([#132]).

### Changed

- `pkg/otp`: after `Close`, `Authenticate`, `ValidateCounter`, `Generate` and
  `ProvisioningURI` return `ErrClosed`. The error no longer matches
  `ErrInvalidCode` or `enclave.ErrEnclaveDestroyed`; callers that match those to
  detect a closed authenticator must match `ErrClosed` ([#132]).

[#132]: https://github.com/jeremyhahn/go-auth/issues/132
