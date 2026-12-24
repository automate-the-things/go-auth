# OAuth: architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`pkg/oauth` is the client and resource-server side of OAuth 2.0 and OpenID
Connect (OIDC). It validates bearer tokens, obtains tokens from a provider and
reads a user's identity. Every client secret, token, password and PKCE verifier
it handles is held in a locked enclave.

## Shape

One `Authenticator` is built from one `Config`, for one provider and one flow:

| Flow | Role |
|---|---|
| Token validation | A resource server checks tokens it receives |
| Client credentials | A service gets a token for itself |
| Password | A trusted application exchanges a user's password |
| Authorization code | A web or native application logs a user in, with PKCE and optionally OIDC |

```text
Config ─▶ Authenticator ─┬─ token validator ─── JWKS, introspection endpoint
                         ├─ claims cache
                         ├─ flow handler ────── token endpoint
                         └─ OIDC ───────────── discovery, nonces, UserInfo endpoint
```

- A **provider** only supplies endpoint URLs. The built-in ones are fixed URL
  sets; anything else is a custom provider.
- **Validation** is local (JWT signature against the provider's JWKS), remote
  (token introspection), or hybrid: local first, then introspection if local
  validation fails for any reason and an introspection URL is set.
- **OIDC** is an optional layer over the flows. It adds ID token checks, nonces,
  discovery and UserInfo.

## Credential handling

- Token requests are assembled in locked memory. A token response is read into
  ordinary memory, its tokens are decoded into enclaves, and that buffer is then
  wiped.
- A `Token` owns its enclaves and lends them. It has no method that returns a
  token as a string.
- The PKCE verifier is a bearer secret until the code is redeemed. It is created
  in locked memory, cannot be read back out and works once. The exchange takes
  its value under a lock before sending anything, so of two concurrent callbacks
  for one login only one can reach the token endpoint.
- Both caches hold their entries sealed, keyed by the SHA-256 of the token and
  never by the token.

The general model is in [credential memory](../credential-memory/architecture.md).

## Trust boundaries

- **An inbound token is untrusted** until its signature or the introspection
  endpoint vouches for it. Only asymmetric algorithms are accepted (RS, ES and
  PS with 256, 384 or 512), so an unsigned token, or one signed with a public
  key used as an HMAC secret, is refused.
- **The provider is trusted.** Under introspection, including the hybrid
  fallback, its `active` answer decides. The caller compares issuer and audience.
- **The discovery URL is configuration.** Set it explicitly. Signing keys always
  come from the configured JWKS URL.
- **A cached validation is trusted until its TTL ends.** A token revoked in that
  time is still accepted.
- **Copies outside locked memory:** `net/http` and `crypto/tls` hold request and
  response bytes and `Authorization` headers, and the JWT parser accepts only
  strings. These are the R5 entries of the
  [credential residue register](../credential-memory/residues.md).

## Design choices

- Tokens and verifiers are never returned as strings, because a Go string cannot
  be wiped.
- A verifier's value cannot be read back out, so it cannot be copied into an
  external session store. A caller with its own sealed copy hands it in instead.
- Callers cannot override the challenge or other protocol parameters, so the
  verifier always matches the URL.
- JWTs must be signed with an asymmetric algorithm. HMAC-signed tokens are
  refused.
- Claims that cannot be sealed into locked memory fail the call. They are not
  cached in the clear.

## What it does not do

- It is not an authorization server and issues no tokens.
- It keeps no user sessions and stores no `state` value. Matching `state` on the
  callback is the application's job.
- It makes no authorization decisions from scopes or groups.
- It does not persist or share caches and nonces. They belong to one process.
- It does not refresh tokens automatically or revoke them at the provider.
