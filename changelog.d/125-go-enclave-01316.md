### Changed

- go-enclave moves from v0.13.15-alpha to v0.13.16-alpha; the root module's
  code is unchanged. The one library change is in the separate
  `backends/armtrustzone` module, which go-auth does not require: its vault
  `Import` refuses a read-only source ([#125]).

[#125]: https://github.com/jeremyhahn/go-auth/issues/125
