### Changed

- **BREAKING:** the minimum Go version is now 1.27.5 (was 1.27.4), required by
  go-enclave ([#111]).
- go-enclave moves from v0.12.0-alpha to v0.13.17-alpha, and
  `golang.org/x/sys` to v0.51.0. Its linux-secretmem `Import` now refuses a
  read-only source ([#111], [#119], [#122], [#125], [#136]).

[#111]: https://github.com/jeremyhahn/go-auth/issues/111
[#119]: https://github.com/jeremyhahn/go-auth/issues/119
[#122]: https://github.com/jeremyhahn/go-auth/issues/122
[#125]: https://github.com/jeremyhahn/go-auth/issues/125
[#136]: https://github.com/jeremyhahn/go-auth/issues/136
