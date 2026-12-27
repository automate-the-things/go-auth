### Changed

- `pkg/oauth`: `OIDC.MaxAge` and `OIDC.ACRValues` are sent as `max_age` and
  `acr_values` in the authorization URL when OIDC is enabled. A value in
  `additionalParams` overrides them ([#133]).
- `pkg/oauth`: `GenerateNonce` returns the new `ErrOIDCNonceStoreClosed` after
  `Close` when `OIDC.ValidateNonce` is on, instead of panicking ([#133]).
- `pkg/oauth`: token introspection, alone or as the fallback of hybrid
  validation, now applies the configured `Validation.Audience`: a reply whose
  `aud` does not contain it returns `ErrInvalidToken`, and so does a supplied
  empty `aud` (`[]`, `""`, `[""]` or `null`). When `aud` is repeated, the
  last occurrence decides. A reply without `aud` is still accepted; add `aud`
  to `RequiredClaims` to refuse it ([#133]).
- `pkg/oauth`: an error built from a provider's reply (token exchange,
  introspection, userinfo, discovery) keeps the status, 200 included, and,
  from a JSON reply, the `error` code only when it is a registered OAuth or
  OpenID Connect code or one of a preset provider, JSON escapes decoded. Any
  other code gives "the
  reply carries an unrecognized error code". `error_description`, any other
  reply text and the JSON decoder's text are left out, since a provider or
  gateway can repeat the submitted secret, password or token there ([#133]).

### Fixed

- `pkg/oauth`: a request that is retried after a network error, a 5xx or a 429
  is sent with its full body, and a context that ends during the wait ends the
  call at once ([#133]).
- `pkg/oauth`: when the retries run out, the error carries the provider's last
  status instead of `http: Handler timeout`. When the last attempts fail in
  the network after a provider reply, the error carries that reply's status
  and known code (`last reply: status 429: temporarily_unavailable; then:`)
  beside the network error ([#133]).
- `pkg/oauth`: a token exchange, introspection, userinfo or discovery request
  that fails because its context was canceled or ran out of time, also while
  the reply is read, returns an error that matches `context.Canceled` or
  `context.DeadlineExceeded` beside its `ErrTokenExchangeFailed`,
  `ErrIntrospectionFailed`, `ErrOIDCUserInfoFailed`, `ErrOIDCInvalidUserInfo`
  or `ErrOIDCDiscoveryFailed`. `GetUserInfo` and `ValidateIDToken` keep both
  the context error and `ErrOIDCDiscoveryFailed` when discovery fails
  ([#133]).
- `pkg/oauth`: `Close` stops the background refresh of the signing keys, and a
  second `Close` no longer panics with `OIDC.ValidateNonce` on ([#133]).
- `pkg/oauth`: an `error` in a token reply with status 200 fails the exchange,
  and the returned error carries the status and its code ([#133]).
- `pkg/oauth`: token introspection accepts a string `aud`, and a 200 reply that
  carries an `error` and does not say `"active": false` returns
  `ErrIntrospectionFailed` with the status and the code ([#133]).

[#133]: https://github.com/jeremyhahn/go-auth/issues/133
