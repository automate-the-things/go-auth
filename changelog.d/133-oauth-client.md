### Changed

- `pkg/oauth`: `OIDC.MaxAge` and `OIDC.ACRValues` are sent as `max_age` and
  `acr_values` in the authorization URL when OIDC is enabled. A value in
  `additionalParams` overrides them. The authorization endpoint's own query
  is kept, but a parameter that this package, the configuration or
  `additionalParams` sets replaces every occurrence of its name there, so
  each one appears once; an endpoint with a fragment returns
  `ErrInvalidConfiguration` ([#133]).
- `pkg/oauth`: `GenerateNonce` returns the new `ErrOIDCNonceStoreClosed` after
  `Close` when `OIDC.ValidateNonce` is on, instead of panicking ([#133]).
- `pkg/oauth`: token introspection, alone or as the fallback of hybrid
  validation, now applies the configured `Validation.Audience`: a reply whose
  `aud` does not contain it returns `ErrInvalidToken`, and so does a supplied
  empty `aud` (`[]`, `""`, `[""]` or `null`). When `aud` is repeated, the
  last occurrence decides. A reply without `aud` is still accepted; add `aud`
  to `RequiredClaims` to refuse it ([#133]).
- `pkg/oauth`: token introspection, alone or as the fallback of hybrid
  validation, now applies the configured `Validation.Issuer` in the same way:
  a reply whose `iss` is another issuer, `""` or `null` returns
  `ErrInvalidToken`, so hybrid validation no longer accepts a JWT it refused
  for its issuer when introspection vouches for it with another `iss`. A reply
  without `iss` is still accepted; add `iss` to `RequiredClaims` to refuse it
  ([#133]).
- `pkg/oauth`: a required `email_verified` (in `RequiredClaims`) that a JWT
  or an introspection reply leaves out or sets to `null`, or that a JWT gives
  as a non-bool, now returns `ErrInvalidClaims`; it used to count as present.
  An explicit `false` is still accepted. When the member is repeated in an
  introspection reply, the last occurrence decides. Callers that require
  `email_verified` from a provider that omits it now see the token refused
  ([#133]).
- `pkg/oauth`: when the cached discovery document has expired, it stands in
  for a failed fetch only after a known failure of the connection (refused
  or broken, a host name that cannot be resolved, a timeout, or a TLS
  failure) or a status from 500 to 599; any other failure reaches the
  callers of `GetUserInfo` and `ValidateIDToken`. Among them: a reply that
  is not valid HTTP (a malformed status line or header, or headers above the
  transport's limit), also after a 5xx; a 4xx (429 included) or a status
  from 600 to 999, also one followed by network failures or by the HTTP
  client's own timeout (`Config.Timeout`) while the reply itself is read
  (the newest reply decides, across redirects too), a
  200 reply that carries an `error`, an invalid, undecodable or oversized
  document (also one whose connection breaks after more than 1 MiB, or that
  declares a longer length and breaks off before it), a 200 reply whose gzip
  data cannot be decoded (a bad header or checksum, corrupt deflate data, or
  a gzip stream that ends early, which cannot be told apart from a broken
  connection), a redirect that cannot be followed (no `Location` or a
  malformed one, a target that is not an http or https URL with a host and a
  valid port, or too many redirects), and a context that was canceled or ran
  out of time. A reply longer than 1 MiB is refused at every status, a 5xx
  included, also when it was retried and network failures followed it; a
  newer 5xx within the limit is transient again. A plain reply whose
  connection breaks still counts as a network failure, also a 5xx of unknown
  length that breaks before 1 MiB, and so does a redirect to a valid target
  that cannot be reached, whatever the length of the redirect ([#133]).
- `pkg/oauth`: every token, introspection, userinfo and discovery reply is
  read by one rule, at every status, as the final reply and as one that is
  retried. A reply that declares more than 1 MiB is refused without being
  read, and one longer than 1 MiB without being parsed. The error matches the
  endpoint's error (`ErrTokenExchangeFailed`, `ErrIntrospectionFailed`,
  `ErrOIDCUserInfoFailed`, `ErrOIDCInvalidUserInfo` for a 200, or
  `ErrOIDCDiscoveryFailed`), names the status and says "the reply is too
  large", also when the read fails with the byte past the limit, and names no
  code from the reply; when network failures follow a retried reply that is
  too large, the error says so of the last reply (`last reply: status 503:
  the reply is too large; then: ...`). Of a reply with an error status the
  first 64 KiB are kept; without a declared length the rest is read on to
  1 MiB to know its size. A reading that ends before the limit, by a broken
  connection, the caller's context or the HTTP client's own timeout, refuses
  the reply with its status, the code of the kept part when the status is not
  200, and the cause, which `errors.Is` matches (`status 503:
  temporarily_unavailable; reading the reply: timeout`); a retried reply read
  that way is the last reply with its plain status. Every buffer that held a
  refused reply is wiped. Of a redirect that is followed, the code comes from
  the first 2 KiB, which net/http reads before it follows the redirect, and
  only when the declared length is at most that; every buffer they were read
  into is wiped ([#133]).
- `pkg/oauth`: an error built from a provider's reply (token exchange,
  introspection, userinfo, discovery) names the status, 200 included, also
  when the reply cannot be read or decoded or lacks its access token or `sub`,
  and when a 200 introspection reply is refused for its issuer, its audience
  or a missing required claim (`oauth: invalid token: status 200: invalid
  issuer`). The same refusals of a JWT keep their text without a status.
  From a JSON reply it keeps the `error` code only when it is a registered
  OAuth or OpenID Connect code or one of a preset provider, JSON escapes
  decoded. Any other code, at any status, gives "the reply carries an
  unrecognized error code". The `error` member is read apart from the other
  fields, so a field of the wrong type does not hide it. When an error reply
  is cut at 64 KiB, a complete top-level `error` member before the cut is
  still reported. `error_description`,
  any other reply text and the JSON decoder's text are left out, since a
  provider or gateway can repeat the submitted secret, password or token
  there. After a redirect, when a reply is not valid HTTP and when a reply
  cannot be read, the error names only the kind of failure (`last reply:
  status 302; then: connection refused`, or `unusable redirect`), without the
  redirect's URL or any header; `errors.Is` and `errors.As` still reach the
  cause. When `GetUserInfo` takes its endpoint from the discovery document,
  an error of the request names only the kind of failure and the newest reply
  in the same way, without any part of that URL, also with a caller's own
  `HTTPClient`; a configured endpoint keeps the URL in the text ([#133]).

### Fixed

- `pkg/oauth`: a request that is retried after a network error, a 5xx or a 429
  is sent with its full body, and a context that ends during the wait ends the
  call at once ([#133]).
- `pkg/oauth`: only a known failure of the connection, a 429 and a status
  from 500 to 599 are tried again. A reply that is not valid HTTP (a
  malformed status line or header, or headers above the transport's limit)
  ends the call after one attempt, since the provider may have handled the
  request: a refresh grant, for one, is not sent twice. A status from 600 to
  999, which Go accepts, is no longer taken for a 5xx ([#133]).
- `pkg/oauth`: when the retries run out, the error carries the provider's last
  status instead of `http: Handler timeout`. When the last attempts fail in
  the network or by the HTTP client's own timeout after a provider reply, the
  error names the newest reply once, by its status and code as above (`last
  reply: status 429: temporarily_unavailable; then:`), beside the network
  error, also when that reply was a redirect and the failure came at its
  target ([#133]).
- `pkg/oauth`: a token exchange, introspection, userinfo or discovery request
  that fails because its context was canceled or ran out of time, also while
  the reply is read, after its first 64 KiB too, returns an error that matches `context.Canceled` or
  `context.DeadlineExceeded` beside its `ErrTokenExchangeFailed`,
  `ErrIntrospectionFailed`, `ErrOIDCUserInfoFailed`, `ErrOIDCInvalidUserInfo`
  or `ErrOIDCDiscoveryFailed`. `GetUserInfo` and `ValidateIDToken` keep both
  the context error and `ErrOIDCDiscoveryFailed` when discovery fails
  ([#133]).
- `pkg/oauth`: `Close` stops the background refresh of the signing keys, and a
  second `Close` no longer panics with `OIDC.ValidateNonce` on ([#133]).
- `pkg/oauth`: an `error` in a token reply with status 200 fails the exchange,
  and the returned error carries the status and its code ([#133]).
- `pkg/oauth`: a reply that repeats `access_token`, `refresh_token`,
  `id_token` or `error`, also under a key in another case, leaves no unwiped
  copy of the earlier value; the last member still counts ([#133]).
- `pkg/oauth`: token introspection accepts a string `aud`, and a 200 reply that
  carries an `error` and does not say `"active": false` returns
  `ErrIntrospectionFailed` with the status and the code ([#133]).
- `pkg/oauth`: a userinfo or discovery reply with status 200 that carries an
  `error` returns `ErrOIDCUserInfoFailed` or `ErrOIDCDiscoveryFailed` with the
  status and the code instead of being read as a success ([#133]).
- `pkg/oauth`: an introspection reply that says the token is not active returns
  `ErrInvalidToken` with the status, and with the reply's `error` code when it
  carries one, also when another member of the reply has the wrong type
  ([#133]).
- `pkg/oauth`: a discovery document that lacks a required member returns
  `ErrOIDCInvalidDiscovery` with the status, also through `GetUserInfo` and
  `ValidateIDToken` ([#133]).

[#133]: https://github.com/jeremyhahn/go-auth/issues/133
