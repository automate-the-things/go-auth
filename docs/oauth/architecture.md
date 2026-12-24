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
- **A cached validation is trusted until its TTL ends or the token expires (plus
  `ClockSkew`), whichever is first.** A token revoked in that time is still
  accepted.
- **Copies outside locked memory:** `net/http` and `crypto/tls` hold request and
  response bytes and `Authorization` headers, and the JWT parser accepts only
  strings. These are the R5 entries of the
  [credential residue register](../credential-memory/residues.md).

## Alternatives not taken

| Alternative | Why not |
|---|---|
| Return tokens and verifiers as strings | A Go string cannot be wiped |
| Let the caller read a verifier back out, for an external session store | It would produce such a string and undo what the enclave is for. A caller with its own sealed copy hands it in instead |
| Escape the verifier with `url.QueryEscape` | It returns a string, which is a copy on the ordinary heap. Values are escaped from one locked buffer into another instead. The verifier is also checked against the RFC 7636 character set |
| Let `additionalParams` override protocol parameters | An overridden challenge no longer matches the verifier. The login then fails later, at the token endpoint, with nothing pointing at the cause |
| Accept unsigned or HMAC-signed tokens | A token could choose an algorithm that turns a public key into a shared secret |
| Skip an `at_hash` check that cannot be done | It would fail open. The ID token is refused |
| Cache claims in ordinary memory when locked memory is refused | Nothing falls back to ordinary memory. The call fails |
| An unbounded UserInfo cache | Anyone able to present distinct access tokens could grow locked memory without limit |
| Evict after allocating a new cache entry | The allocation is the step that a full memory budget refuses, so anything freed after it is freed too late |

## What it does not do

- It is not an authorization server and issues no tokens.
- It keeps no user sessions and stores no `state` value. Matching `state` on the
  callback is the application's job.
- It makes no authorization decisions from scopes or groups.
- It does not persist or share caches and nonces. They belong to one process.
- It does not refresh tokens automatically or revoke them at the provider.
