### Changed

- go-enclave moves from v0.13.68-alpha to v0.13.71-alpha. No go-auth library
  code changed: the one behaviour these releases change in go-enclave's root
  package is in `Sealed.OpenIn`, which go-auth does not call ([#288]).

[#288]: https://github.com/jeremyhahn/go-auth/issues/288
