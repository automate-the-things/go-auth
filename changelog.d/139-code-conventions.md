### Changed

- `pkg/oauth`: the errors for a malformed PKCE code verifier now start with
  `oauth: `, like the package's other errors ([#139]).
- `pkg/radius`: the RadSec packet exchanger returns an error for a nil context
  instead of panicking ([#139]).

[#139]: https://github.com/jeremyhahn/go-auth/issues/139
