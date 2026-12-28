### Added

- `pkg/api`: `ErrRejected` tells a refused login from one that could not be
  decided. Every adapter makes its backend's refusal match it, and a custom
  `Handler` returns it, bare or wrapped. When `Login` tries several backends, the
  error matches if at least one refused and none failed; a backend skipped for a
  missing OTP or PIN does not count ([#132]).

### Changed

- `pkg/api`: an adapter called directly wraps the backend's error for a refused
  login; the text is unchanged. Match it with `errors.Is`; comparing with `==`
  does not work. The error of a `Login` that one backend refused and another
  failed has no `Unwrap() []error` method; `errors.Is` and `errors.As` still find
  each backend's error ([#132]).

[#132]: https://github.com/jeremyhahn/go-auth/issues/132
