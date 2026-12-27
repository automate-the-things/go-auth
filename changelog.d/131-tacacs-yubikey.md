### Added

- `pkg/yubikey`: `ErrResponseSignatureMissing` tells a response without a
  signature from one with a bad signature. It also matches
  `ErrResponseSignatureInvalid` ([#131]).
- `pkg/yubikey`: `Validate` returns `ErrInvalidEndpoint`, naming the key, when
  the endpoint's query repeats a key the client does not set itself, and
  sends nothing. It returns the same error when the endpoint or its query does
  not parse ([#131]).

### Changed

- `pkg/tacacs`: FOLLOW and RESTART replies now match `ErrAuthenticationFailed`,
  as RFC 8907 section 5.4.3 says. FOLLOW was an untyped "unsupported reply
  status" error, and RESTART an untyped "session unexpectedly nil during
  restart" or "session closed" error ([#131]).

### Fixed

- `pkg/yubikey`: the endpoint given to `NewHTTPValidator` may already have a
  query string. Its parameters are kept and signed, except `id`, `otp`, `nonce`,
  `timestamp` and `h`, which the client replaces with its own ([#131]).
- `pkg/yubikey`: `Authenticate` on a zero-value `Authenticator` returns
  `ErrMissingClientID` instead of panicking ([#131]).
- The TACACS+ example no longer says that packets are encrypted. TACACS+ only
  obfuscates the packet body ([#131]).

[#131]: https://github.com/jeremyhahn/go-auth/issues/131
