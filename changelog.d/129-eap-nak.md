### Changed

- `pkg/radius`: an EAP-TLS login answers a server that offers another EAP method
  first with a Nak that asks for EAP-TLS, instead of failing. The server no
  longer has to offer EAP-TLS first ([#129]).

[#129]: https://github.com/jeremyhahn/go-auth/issues/129
