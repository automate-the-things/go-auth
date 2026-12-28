### Changed

- `pkg/api`: the `OAuth` adapter passes the request's username to its
  authenticator. It passed an empty string before. `oauth.Authenticator` still
  ignores the username ([#132]).

[#132]: https://github.com/jeremyhahn/go-auth/issues/132
