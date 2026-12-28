### Fixed

- `pkg/radius`: RadSec logins with a request larger than about 1200 bytes,
  such as EAP-TLS with a client certificate, no longer fail against
  FreeRADIUS. The client split such a request over two TLS records, and
  FreeRADIUS takes each record as one whole RADIUS packet. The client now
  sends each packet in one record ([#129]).

[#129]: https://github.com/jeremyhahn/go-auth/issues/129
