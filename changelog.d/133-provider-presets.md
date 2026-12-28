### Added

- `pkg/oauth`: `MicrosoftTenant(tenantID)` returns a provider with the
  endpoints and the issuer of one Microsoft tenant. The argument is the
  tenant's ID, a GUID ([#133]).

### Changed

- `pkg/oauth`: `Microsoft().Issuer()` returns `""` instead of
  `https://login.microsoftonline.com/common/v2.0`, which no token carries. With
  OIDC discovery on and no `Validation.Issuer`, `Config.Validate` and
  `NewAuthenticator` now return `ErrInvalidConfiguration`. Use
  `MicrosoftTenant` or set `Validation.Issuer` to upgrade ([#133]).
- `pkg/oauth`: `Google().IntrospectionURL()` and
  `Auth0(domain).IntrospectionURL()` return `""` instead of
  `https://oauth2.googleapis.com/tokeninfo` and
  `https://<domain>/oauth/introspect`: neither provider publishes an RFC 7662
  introspection endpoint ([#133]).
- `pkg/oauth`: An empty `Validation.Issuer` now defaults to
  `Provider.Issuer()`; before, `iss` was compared only with an explicit
  `Validation.Issuer`. When the provider names an issuer, JWT validation and ID
  tokens now refuse another or a missing `iss`, and an introspection reply,
  also the one hybrid validation falls back to, is refused when it supplies
  another `iss`. An active reply without `iss` is still accepted; put `"iss"`
  in `Validation.RequiredClaims`, or use `ValidationJWT`, to require it. To
  accept tokens with
  another issuer, such as Microsoft's version 1.0 access tokens
  (`https://sts.windows.net/<tenant ID>/`), set `Validation.Issuer` to the
  issuer the tokens carry. An explicit `Validation.Issuer` is never changed
  ([#133]).

[#133]: https://github.com/jeremyhahn/go-auth/issues/133
