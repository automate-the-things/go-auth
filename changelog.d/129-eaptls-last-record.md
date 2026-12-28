### Fixed

- `pkg/radius`: an EAP-TLS login no longer stalls until its deadline when the
  TLS handshake writes its last record, a Finished or an alert, at the moment
  the client finds nothing to send. The client sent an empty acknowledgement
  in place of that record, and the server waited for it ([#129]).

[#129]: https://github.com/jeremyhahn/go-auth/issues/129
