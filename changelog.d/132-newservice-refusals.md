### Added

- `pkg/api`: `ErrInvalidBackend` matches every backend that `NewService`
  refuses. The error gives the backend's index and the reason ([#132]).

### Changed

- **Breaking:** `pkg/api`: `NewService` refuses a nil `HandlerFunc`, an adapter
  over a nil authenticator and an empty backend name. It accepted all three
  before ([#132]).
- `pkg/api`: the errors of `NewService` for a nil handler and a duplicate name
  have new text and match `ErrInvalidBackend` ([#132]).

### Fixed

- `pkg/api`: an adapter over a nil authenticator returns `ErrInvalidBackend`
  when it is called. Over an untyped nil it panicked ([#132]).

[#132]: https://github.com/jeremyhahn/go-auth/issues/132
