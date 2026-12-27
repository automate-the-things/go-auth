### Changed

- `pkg/oauth`: `OIDC.MaxAge` and `OIDC.ACRValues` are sent as `max_age` and
  `acr_values` in the authorization URL when OIDC is enabled. A value in
  `additionalParams` overrides them ([#133]).
- `pkg/oauth`: `GenerateNonce` returns the new `ErrOIDCNonceStoreClosed` after
  `Close` when `OIDC.ValidateNonce` is on, instead of panicking ([#133]).
- `pkg/oauth`: token introspection, alone or as the fallback of hybrid
  validation, now applies the configured `Validation.Audience`: a reply whose
  `aud` does not contain it returns `ErrInvalidToken`. A reply without `aud`
  is still accepted; add `aud` to `RequiredClaims` to refuse it ([#133]).

### Fixed

- `pkg/oauth`: a request that is retried after a network error, a 5xx or a 429
  is sent with its full body, and a context that ends during the wait ends the
  call at once ([#133]).
- `pkg/oauth`: when the retries run out, the error carries the provider's last
  status and reply instead of `http: Handler timeout` ([#133]).
- `pkg/oauth`: a token exchange or introspection that fails because its context
  was cancelled or ran out of time returns an error that matches
  `context.Canceled` or `context.DeadlineExceeded` beside
  `ErrTokenExchangeFailed` or `ErrIntrospectionFailed` ([#133]).
- `pkg/oauth`: `Close` stops the background refresh of the signing keys, and a
  second `Close` no longer panics with `OIDC.ValidateNonce` on ([#133]).
- `pkg/oauth`: an `error` in a token reply with status 200 fails the exchange,
  and the returned error carries its code and description ([#133]).
- `pkg/oauth`: token introspection accepts a string `aud`, and a 200 reply that
  carries an `error` and does not say `"active": false` returns
  `ErrIntrospectionFailed` with the code ([#133]).

[#133]: https://github.com/jeremyhahn/go-auth/issues/133
