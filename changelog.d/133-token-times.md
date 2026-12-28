### Changed

- `pkg/oauth`: token introspection, alone or as the fallback of hybrid
  validation, now compares `exp` and `nbf` of an active reply with the clock,
  with `Validation.ClockSkew` as the tolerance. An expired reply returns
  `ErrExpiredToken` and one that is not yet valid `ErrInvalidToken`, both with
  the status (`oauth: token expired: status 200: exp is in the past`); neither
  matches `ErrIntrospectionFailed`. A supplied `exp` of 0 is expired, and a
  supplied `nbf` of 0 satisfies `RequiredClaims`. A reply without the two
  members is still accepted; add `exp` to `RequiredClaims` to refuse it
  ([#133]).
- `pkg/oauth`: with `OIDC.MaxAge` above 0, `ValidateIDToken` returns
  `ErrOIDCInvalidIDToken` for an ID token without `auth_time`, which OpenID
  Connect requires when `max_age` is requested; it used to skip the check. Set
  `MaxAge` to 0 for a provider that does not send `auth_time` ([#133]).

### Fixed

- `pkg/oauth`: `Validation.ClockSkew` now applies to `exp` and `nbf` of a JWT
  access token and of an ID token. A token that expired, or becomes valid,
  within that tolerance was refused. Its default of 60 seconds now holds for
  every flow; the authorization-code, client-credentials and password flows
  used a tolerance of 0 when it was omitted ([#133]).
- `pkg/oauth`: the error of `ValidateIDToken` for an expired ID token matches
  `ErrExpiredToken` beside `ErrOIDCInvalidIDToken`. Another refusal of the
  signature or the standard claims also matches its cause, such as
  `ErrInvalidToken` ([#133]).
- `pkg/oauth`: `ErrExpiredToken` is returned for a token whose `exp` is in the
  past, and no longer for another failure whose text has the word "expired"
  ([#133]).

[#133]: https://github.com/jeremyhahn/go-auth/issues/133
