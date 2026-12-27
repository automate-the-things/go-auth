### Changed

- go-enclave moves from v0.13.39-alpha to v0.13.42-alpha. The releases change
  its conformance test packages (`backendtest`, `providertest`), which go-auth
  does not import, and its documentation; no API or behaviour go-auth uses
  changed ([#203]).

[#203]: https://github.com/jeremyhahn/go-auth/issues/203
