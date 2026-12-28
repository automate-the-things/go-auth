# OAuth integration test setup

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The OAuth integration tests run against a real ORY Hydra v2.2.0 server.
`setup-hydra.sh`, in this directory, registers the clients they use. The tests
are in `test/integration/oauth`; [COVERAGE.md](../../../test/integration/COVERAGE.md#oauth-and-oidc)
lists what they prove.

## Run the tests

This needs only Docker. From the repository root:

```bash
make oauth-integration-test
```

`make -C pkg/oauth integration-test` does the same. It builds an image from
`pkg/oauth/Dockerfile`. The container then starts Hydra, waits up to 30 seconds
for it, runs `setup-hydra.sh`, loads the client IDs and runs the tests. It is
removed when they finish.

### Run one test

Build the image, then replace its command:

```bash
make -C pkg/oauth docker-build-integration

docker run --rm go-auth-oauth-integration:latest bash -c '
  hydra serve all --dev &
  until curl -s http://127.0.0.1:4444/health/ready >/dev/null; do sleep 1; done
  /setup-hydra.sh && source /tmp/oauth-test-env.sh &&
  go test -v -tags integration ./test/integration/oauth \
    -run "TestOAuthIntegration_ClientCredentialsFlow$"'
```

To use a Hydra that is already running, run `setup-hydra.sh` against it, source
`/tmp/oauth-test-env.sh`, and run the same `go test` command from the
repository root. The tests expect Hydra at `127.0.0.1:4444` and `127.0.0.1:4445`.

## Test clients

`setup-hydra.sh` needs the `hydra` command and `jq`, and Hydra's admin endpoint
at `http://127.0.0.1:4445`. It registers three clients, all with the
`client_secret_post` authentication method. The secrets are public test values.

| Name | Secret | Grant types | Response types | Scopes |
|---|---|---|---|---|
| `test-client-credentials` | `test-client-secret` | `client_credentials` | `token` | `api:read`, `api:write` |
| `test-password-client` | `test-password-secret` | `refresh_token`, `client_credentials` | `token` | `openid`, `profile`, `email`, `offline` |
| `test-auth-code-client` | `test-auth-code-secret` | `authorization_code`, `refresh_token` | `code`, `id_token` | `openid`, `profile`, `email`, `offline` |

- The names are not the client IDs. Hydra generates a new ID each time.
- `test-password-client` serves the OpenID Connect tests that need no user, with
  the client credentials grant. That grant returns no ID token.
- `test-auth-code-client` serves the tests that log a user in. Its redirect URIs
  are `http://127.0.0.1:8080/callback` and `http://localhost:8080/callback`.
  Nothing listens there, or at Hydra's login and consent URLs: the tests stop at
  each redirect and accept the login and the consent at the admin endpoint.

The script writes the IDs and secrets to `/tmp/oauth-test-env.sh`. Source that
file before you run the tests:

| Client | Variables |
|---|---|
| `test-client-credentials` | `TEST_OAUTH_CLIENT_CREDENTIALS_ID`, `TEST_OAUTH_CLIENT_CREDENTIALS_SECRET` |
| `test-password-client` | `TEST_OAUTH_PASSWORD_CLIENT_ID`, `TEST_OAUTH_PASSWORD_CLIENT_SECRET` |
| `test-auth-code-client` | `TEST_OAUTH_AUTHCODE_CLIENT_ID`, `TEST_OAUTH_AUTHCODE_CLIENT_SECRET` |

## What is tested

These are the six tests in `oauth_integration_test.go`. Each name starts with
`TestOAuthIntegration_`.

| Test | Checks |
|---|---|
| `ClientCredentialsFlow` | A valid client gets a token |
| `ClientCredentialsFlow_InvalidCredentials` | A wrong client secret is refused |
| `TokenIntrospection` | A valid token is accepted; an invalid one and a nil one are refused |
| `WithAPIService` | `Service.Login` accepts a valid token, refuses an invalid one, and destroys the token it was given |
| `TokenCaching` | A token validates twice, and again after `ClearCache`. Timings are logged, not checked, so a cache hit is not proven |
| `MultipleScopes` | A token is issued for several scopes. The granted scopes are logged, not checked |

These are the eight tests in `oidc_integration_test.go`. Each name starts with
`TestOIDC_`.

| Test | Checks |
|---|---|
| `Discovery` | The discovery document has the expected issuer and the required fields, and can be refreshed |
| `IDTokenValidation` | A login with PKCE gives an ID token with the expected issuer, subject, audience, nonce, `iat` and `exp`. A wrong or used nonce, another audience, a changed signature and another access token are refused |
| `AuthorizationCodeReuse` | A code works once |
| `WrongCodeVerifier` | A code is refused with another PKCE verifier |
| `UserInfo` | UserInfo returns the user who logged in and the claims given at consent |
| `UserInfoWithInvalidToken` | An invalid token and a nil one are refused |
| `MultipleScopes` | A token is issued for each of several scope lists. The granted scopes are not checked |
| `IntegrationWithExistingFlow` | Hybrid validation accepts an access token |

Hydra has no password grant. That grant and token refresh are covered only by the
unit tests (`make oauth-test`).

## Hydra settings

`pkg/oauth/Dockerfile` sets these. They are for tests only, not for a real
deployment.

| Setting | Value |
|---|---|
| Mode | development (`hydra serve all --dev`) |
| Storage | in memory (`DSN=memory`), lost when Hydra stops |
| Issuer | `http://127.0.0.1:4444/` |
| ID token lifetime | one hour, Hydra's default |
| Public endpoint | `http://127.0.0.1:4444` |
| Admin endpoint | `http://127.0.0.1:4445`; introspection is at `/admin/oauth2/introspect` |
| CORS | enabled on both endpoints |
| Log level | `error` |

The ports are inside the container and are not published to the host.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `Hydra failed to start` | Hydra was not ready after 30 seconds. Its errors are in the output of the run. For more detail, add `-e LOG_LEVEL=debug` to `docker run`. |
| `Hydra setup failed` | `setup-hydra.sh` could not register a client. The `hydra` error is just above this line. |
| Every test fails to get a token | The client IDs are missing. Source `/tmp/oauth-test-env.sh` in the shell that runs `go test`. |

## References

- [ORY Hydra documentation](https://www.ory.sh/docs/hydra/)
- [RFC 6749: OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749)
- [RFC 7662: OAuth 2.0 token introspection](https://www.rfc-editor.org/rfc/rfc7662)
