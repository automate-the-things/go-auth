# OpenID Connect integration tests

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The nine tests in `oidc_integration_test.go` check the OpenID Connect support of
`pkg/oauth` against a real ORY Hydra v2.2.0 server. For the settings under test,
see [OIDC configuration](../../../docs/oauth/engineering.md#oidc).

## Run the tests

### Run with Docker

From the repository root:

```bash
make oauth-integration-test
```

This runs every OAuth integration test, not only these nine. The
[setup page](../../../pkg/oauth/testdata/README.md) describes the image, the test
clients and how to run a single test in the container.

### Run without Docker

You need:

- Go 1.27.5 or later
- the `hydra` command and `jq`
- Hydra running with its public endpoint at `http://127.0.0.1:4444`, its admin
  endpoint at `http://127.0.0.1:4445`, and `http://127.0.0.1:4444/` as its
  issuer. `pkg/oauth/Dockerfile` shows the settings the image uses

From the repository root:

```bash
bash pkg/oauth/testdata/setup-hydra.sh
source /tmp/oauth-test-env.sh

# Only the OpenID Connect tests
go test -v -tags integration ./test/integration/oauth -run TestOIDC

# Every OAuth integration test
go test -v -tags integration ./test/integration/oauth
```

## Expect some skips

Hydra does not support the password grant, and an authorization code login needs
a browser. The tests therefore get tokens with the client credentials grant.
That grant has no end user, so Hydra returns no ID token and may refuse a
UserInfo request.

These tests skip when that happens, which is the expected result:

- `TestOIDC_IDTokenValidation`
- `TestOIDC_IDTokenParsing`
- `TestOIDC_ClaimsValidation`
- `TestOIDC_UserInfo`

The "Checks" below for these four apply when Hydra does return the data. The
unit tests (`make oauth-test`) cover ID tokens without a server.

## What each test checks

| Test | Checks |
|---|---|
| `TestOIDC_Discovery` | The issuer matches. The authorization, token, JWKS and UserInfo endpoints, response types, subject types and signing algorithms are present. `openid` is listed if the document lists scopes. The document validates, and can be fetched again and refreshed |
| `TestOIDC_IDTokenValidation` | `ValidateIDToken` accepts the token. `iss` matches, `aud` contains the client ID, `sub` is present, `exp` is in the future, and `iat` is not in the future, with 60 seconds of tolerance |
| `TestOIDC_IDTokenParsing` | The token has three parts. `alg` is present and is not `none`. `iss`, `sub`, `aud`, `exp` and `iat` are present |
| `TestOIDC_UserInfo` | A subject is returned, and is the same on a second call and after `ClearUserInfoCache` |
| `TestOIDC_UserInfoWithInvalidToken` | An invalid token and a nil token both return an error |
| `TestOIDC_ClaimsValidation` | One subtest per claim: `iss`, `sub`, `aud`, `exp`, `iat`, `nbf` and `azp`. `azp` must equal the client ID when there are several audiences |
| `TestOIDC_NonceValidation` | Generated nonces have at least 16 characters and differ. With `ValidateNonce` off, `GenerateNonce` returns no error |
| `TestOIDC_MultipleScopes` | An access token is issued for each scope set below |
| `TestOIDC_IntegrationWithExistingFlow` | An access token issued for OpenID Connect scopes passes hybrid validation (JWT, then introspection). An ID token, if there is one, passes too |

`TestOIDC_MultipleScopes` requests these scopes:

- `openid`
- `openid profile`
- `openid email`
- `openid profile email`
- `openid profile offline`

Some values are only logged, never checked: supported grant types and PKCE
methods, UserInfo profile claims, refresh tokens, and unusually long or old
token times.

## Not covered here

- An authorization code login, with or without PKCE
- Token refresh
- Checking the nonce of an ID token
- `at_hash`, `acr` and `max_age`

## Troubleshooting

| Symptom | What to do |
|---|---|
| Tests skip for a missing ID token or UserInfo | Nothing. See [Expect some skips](#expect-some-skips). |
| Discovery fails | Check that Hydra is ready: `curl http://127.0.0.1:4444/health/ready`. Its issuer must be `http://127.0.0.1:4444/`, including the final slash. |
| No test can get a token | Source `/tmp/oauth-test-env.sh`. Run the setup script again if Hydra restarted with in-memory storage. |
| Token validation fails | Check the system clock, and see the [OAuth troubleshooting table](../../../docs/oauth/user.md#troubleshooting). |

## Add a test

Follow the existing tests. Skip with a reason when Hydra cannot provide what the
test needs, and add the test to this page.

## References

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [ORY Hydra documentation](https://www.ory.sh/docs/hydra/)
- [RFC 6749: OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749)
