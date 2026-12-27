### Changed

- **Breaking:** `ldapauth.NewAuthenticator` refuses a user DN template that is
  missing (`ErrMissingTemplate`, until now returned by `Authenticate`) or does
  not have exactly one `%s` and no other verb (`ErrInvalidTemplate`) ([#128]).
- **Breaking:** `ldapauth.WithServiceAccount` with a blank DN is refused with
  `ErrServiceDNRequired`. The service bind was silently skipped before. Leave
  the option out for no service bind ([#128]).
- **Breaking:** `ldapauth.NewAuthenticator` refuses an `ldapi://` URL with a
  query, a fragment, a host, a malformed escape or a NUL byte
  (`ErrInvalidLDAPIURL`). The query and fragment were taken as part of the
  socket path before, and the kernel ended the path at a NUL ([#128]).
- `ldapauth.WithTimeout` limits the whole login, not only the connect ([#128]).
- `ldapauth.WithTLSConfig`: the configuration is copied by `NewAuthenticator`,
  with its own `RootCAs` pool, certificates, parsed leaves, lists and
  `NameToCertificate` map, so changing them afterwards has no effect ([#128]).
- `pkg/ldap`: a login that starts while `Close` is waiting for others fails with
  `ErrClosed` at once instead of waiting too ([#128]).

### Fixed

- `pkg/ldap`: StartTLS works without a `ServerName` in the TLS configuration. It
  is taken from the host in the URL, as for `ldaps://` ([#128]).
- `pkg/ldap`: a login ends when its context or timeout does, at every step. A
  server that accepted the connection and never answered held the login, and
  `Close` behind it, for ever. The error matches `context.DeadlineExceeded` or
  `context.Canceled` ([#128]).

[#128]: https://github.com/jeremyhahn/go-auth/issues/128
