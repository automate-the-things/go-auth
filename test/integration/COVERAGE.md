# Integration test coverage

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This document maps each capability to the integration test that proves it.
go-auth is a library. It has no CLI, server or SDK transport, so the map is by
backend and capability, not by transport.

## How to read the tables

- **Integration test** names a test function in the file given above the table.
- **none** means that no integration test proves the capability.
- A test that is always skipped, or that only logs a result, proves nothing and
  is not counted.
- **Unit test** names a related test in the package. It is not integration
  coverage. An empty cell means that none is listed here, not that none exists.

## Run the suites

Run one suite with `make <backend>-integration-test`, or all with
`make integration-test`. Each target except `otp` and `yubikey` builds an image
from `pkg/<backend>/Dockerfile` and runs the tests inside it, so it needs only
Docker. The `otp` and `yubikey` targets run `go test` on the host.

The table describes these images.

| Suite | Directory | What the container provides |
|---|---|---|
| LDAP | `ldap` | Nothing; the test starts its own server |
| OAuth | `oauth` | ORY Hydra v2.2.0, set up by `pkg/oauth/testdata/setup-hydra.sh`; see [its README](../../pkg/oauth/testdata/README.md) |
| PAM | `pam` | Linux-PAM with `pam_unix`, the service `go-auth-test`, the users `pamuser`, `otheruser`, `expireduser`, `lockeduser` and `changeuser` |
| PKCS#11 | `auth`, and `pkg/pkcs11` | SoftHSM; the tests create their own tokens; built with the tags `integration pkcs11` |
| RADIUS | `radius` | FreeRADIUS with RadSec and EAP-TLS; certificates are made when the image is built |
| TACACS+ | `tacacs` | Nothing; the test starts its own server |
| TPM 2.0 | `tpm2` | swtpm, with the persistent objects that the tests open; see [the TPM README](../../pkg/tpm2/README.md) |

The devcontainer's `integration` image is a second way to run one suite. `<suite>`
is a directory of `test/integration`:

```bash
build/docker/devcontainer/compose.sh build integration
build/docker/devcontainer/compose.sh run --rm integration <suite>
```

The image holds a copy of the source, so build it again after a change. The
container has no network except loopback and runs as a user other than root.
There, `auth` does not run the tests in `pkg/pkcs11`, and `tpm2` is refused with
exit status 3, because its tests open `/dev/tpmrm0`, which that user cannot
create. The `make` targets do not use this image.

## Summary

| Backend | Runs against | Main gaps |
|---|---|---|
| [Service API](#service-api) | PKCS#11 and OAuth backends | Logins through the other backends |
| [LDAP](#ldap) | LDAP server inside the test | Server certificate verification, a real directory |
| [OAuth and OIDC](#oauth-and-oidc) | Ory Hydra | Refresh, `GetIdentityClaims`, the built-in providers |
| [OTP](#otp) | Nothing external | FIPS refusals |
| [PAM](#pam) | Linux-PAM with `pam_unix` | Visible and binary prompts, cancellation during a login |
| [PKCS#11](#pkcs11) | SoftHSM | Cancellation, a hardware token |
| [RADIUS](#radius) | FreeRADIUS | EAP-TLS rejection |
| [TACACS+](#tacacs) | TACACS+ server inside the test | A separate TACACS+ daemon |
| [TPM 2.0](#tpm-20) | swtpm, with a provider inside the test | PCR values that change after sealing |
| [YubiKey](#yubikey) | No suite | Everything |
| [FIPS 140-3](#fips-140-3) | No suite | Everything |

## Service API

Files: `auth/softHSM_integration_test.go` (PKCS#11, YubiKey) and
`oauth/oauth_integration_test.go` (OAuth).

| Capability | Integration test | Unit test |
|---|---|---|
| Login through the PKCS#11 backend | `TestPKCS11SoftHSMIntegration` | `TestPKCS11Wrapper` |
| Login through the OAuth backend, valid and invalid token | `TestOAuthIntegration_WithAPIService` | |
| Fallback to the next backend after a failure | `TestPKCS11FallbackToYubiKey`, with a stub YubiKey validator | `TestLoginFallbackOnFailure` |
| `Login` destroys the submitted credential | `TestOAuthIntegration_WithAPIService` | `TestLoginDestroysRequestCredentialsOnEveryPath` |
| Selection of one backend among several | none | `TestLoginPreferredBackend` |
| Refusal of an unknown backend name | none | `TestLoginUnknownBackend` |
| Login through the PAM backend | none | `TestPAMWrapper` |
| Login through the LDAP backend | none | `TestLDAPWrapper` |
| Login through the RADIUS backend | none | |
| Login through the TACACS+ backend | none | |
| Login through the OTP backend | none | `TestOTPWrapper` |
| Login through the TPM 2.0 backend | none | `TestTPM2Wrapper` |
| Login through the YubiKey backend with a real validator | none | `TestYubiKeyWrapper` |

## LDAP

File: `ldap/ldap_integration_test.go`. The server is a stub that the test starts
in its own process.

| Capability | Integration test | Unit test |
|---|---|---|
| Service account bind, then user bind | `TestLDAPAuthenticateSuccess` | |
| User bind without a service account | `TestLDAPAuthenticateLDAPS` | |
| Wrong password refused | `TestLDAPAuthenticateWrongPassword` | |
| No user bind after the service account bind fails | `TestLDAPAuthenticateServiceBindFailure` | |
| Bind over LDAPS | `TestLDAPAuthenticateLDAPS` | |
| Bind over StartTLS | `TestLDAPAuthenticateStartTLS` | `TestAuthenticateStartTLS` |
| No bind in clear text when the server refuses StartTLS | `TestLDAPAuthenticateStartTLSRefused` | |
| Server certificate verification | none | |
| Cancellation and timeout | none | `TestContextCancellation`, `TestTimeoutDialer` |
| Login against a separate directory server | none | |

`TestLDAPSearch` drives the go-ldap client directly, and
`TestLDAPStubShutdownWithLiveClient` tests the stub. Neither proves a capability
of `pkg/ldap`, which has no search function.

## OAuth and OIDC

Files: `oauth/oauth_integration_test.go` (`TestOAuthIntegration_*`) and
`oauth/oidc_integration_test.go` (`TestOIDC_*`). `oauth/hydra_login_test.go` logs a
user in at Hydra over HTTP for them.

| Capability | Integration test | Unit test |
|---|---|---|
| Client credentials grant | `TestOAuthIntegration_ClientCredentialsFlow` | |
| Wrong client credentials refused | `TestOAuthIntegration_ClientCredentialsFlow_InvalidCredentials` | |
| Token request with several scopes | `TestOAuthIntegration_MultipleScopes`, `TestOIDC_MultipleScopes`; the granted scopes are not checked | |
| Token validation by introspection, valid and invalid | `TestOAuthIntegration_TokenIntrospection` | |
| Hybrid validation accepts an access token | `TestOIDC_IntegrationWithExistingFlow`; it does not show which method accepted it | `TestValidate_Hybrid` |
| Token validation by JWT alone | none | `TestValidateJWT_ValidToken` |
| Reuse of a cached validation result | none; `TestOAuthIntegration_TokenCaching` only shows that repeated validation succeeds | `TestLRUCache_SetGet` |
| OIDC discovery and refresh | `TestOIDC_Discovery` | `TestDiscoveryClient_RefreshDiscovery` |
| Nonce generation | `TestOIDC_IDTokenValidation` | `TestOIDCValidator_GenerateNonce` |
| Nonce check on an ID token: wrong and used nonces refused | `TestOIDC_IDTokenValidation` | `TestOIDCValidator_ValidateNonce` |
| UserInfo refuses an invalid or missing token | `TestOIDC_UserInfoWithInvalidToken` | |
| UserInfo returns the user and the claims given at consent | `TestOIDC_UserInfo` | `TestUserInfoClient_GetUserInfo` |
| ID token validation and claims | `TestOIDC_IDTokenValidation` | `TestParseIDTokenClaims` |
| ID token refused for another audience, a changed signature or another access token | `TestOIDC_IDTokenValidation` | |
| Combined identity claims (`GetIdentityClaims`) | none | `TestMergeIdentityClaims` |
| Password grant | none | `TestAuthenticatePassword_Success` |
| Authorization URL | `TestOIDC_IDTokenValidation` with PKCE, `TestOIDC_AuthorizationCodeReuse` without | `TestBuildAuthURL_Complete` |
| Authorization code exchange, and a used code refused | `TestOIDC_AuthorizationCodeReuse` | `TestExchangeAuthorizationCode_Success` |
| PKCE, and a wrong verifier refused | `TestOIDC_IDTokenValidation`, `TestOIDC_WrongCodeVerifier` | `TestExchangeAuthorizationCodePKCESendsTheVerifier` |
| Refresh token | none | `TestRefreshToken_Success` |
| Google, Microsoft, GitHub, Okta, Auth0 and Keycloak providers | none | `TestGoogleProvider` and its peers in `provider_test.go` |

Hydra has no password grant, so only the unit tests cover it.

## OTP

File: `otp/otp_integration_test.go`. The tests run in process and use no server.

| Capability | Integration test | Unit test |
|---|---|---|
| TOTP with 6, 7 and 8 digits, and SHA-1, SHA-256 and SHA-512 | `TestIntegration_TOTP_EndToEnd` | |
| TOTP clock skew | `TestIntegration_TOTP_TimeSkew` | |
| HOTP counter advance, wrong counter refused | `TestIntegration_HOTP_EndToEnd` | |
| Separate users with separate seeds | `TestIntegration_MultiUser` | |
| Concurrent use | `TestIntegration_ConcurrentAuthentication`, `TestIntegration_ConcurrentHOTP` | |
| `Close` destroys the seed | `TestIntegration_CloseWipesSeed` | |
| Provisioning URI | `TestIntegration_ProvisioningURI` | |
| Malformed codes and ended contexts refused | `TestIntegration_ErrorHandling` | |
| Seed generation | `TestIntegration_SeedGeneration` | |

go-auth does not store used codes. The application prevents replay.

## PAM

Files: `pam/pam_integration_test.go` and `pam/pam_accounts_integration_test.go`.

| Capability | Integration test | Unit test |
|---|---|---|
| Correct password accepted | `TestAuthenticateSuccess` | |
| Wrong password refused | `TestAuthenticateRejectsWrongPassword` | |
| Unknown user refused | `TestAuthenticateRejectsUnknownUser` | |
| Expired account refused | `TestAuthenticateRejectsExpiredAccount` | |
| Locked account refused | `TestAuthenticateRefusesAccountState` | `TestAuthenticateRefusesAccountState` |
| Account whose password must be changed refused | `TestAuthenticateRefusesAccountState` | `TestAuthenticateRefusesAccountState` |
| Concurrent logins, with right and wrong passwords | `TestAuthenticateConcurrentLogins` | `TestAuthenticateConcurrentLogins` |
| Context canceled before the call | `TestAuthenticateHonorsCanceledContextBeforeCall` | `TestAuthenticateHonorsCanceledContext` |
| Context canceled after the transaction opens | none | `TestAuthenticateHonorsContextCanceledAfterOpen` |
| The caller keeps ownership of the password | `TestAuthenticateBorrowsThePassword` | |
| Destroyed password refused | `TestAuthenticateRejectsDestroyedPassword` | |
| Visible and binary prompts refused | none | `TestConversationStyles` |
| Error when the transaction does not close | none | `TestAuthenticateClosesSessionOnCloseFailure` |
| Error when the build has no cgo | none | `TestNoCgoBuildReportsPAMUnavailable` |

## PKCS#11

Files: `auth/softHSM_integration_test.go` (`TestPKCS11*`) and
[`pkg/pkcs11/softhsm_integration_test.go`](../../pkg/pkcs11/softhsm_integration_test.go)
(`TestSoftHSM*`). `make pkcs11-integration-test` runs both.

| Capability | Integration test | Unit test |
|---|---|---|
| Correct PIN on a token selected by label | `TestPKCS11SoftHSMIntegration` | |
| Wrong PIN refused | `TestSoftHSMSelectsTokenBySlot`, `TestSoftHSMConcurrentLogins` | |
| Token selected by slot, also when the label names another token | `TestSoftHSMSelectsTokenBySlot` | |
| No token with the label, or no such slot | `TestSoftHSMNoMatchingToken` | |
| Concurrent logins, on one token and on two | `TestSoftHSMConcurrentLogins` | |
| A new login after the last one ends | `TestSoftHSMLogoutFreesSlot` | |
| Cancellation | none | `TestAuthenticateRespectsContextCancel` |
| Hardware token | none | |

## RADIUS

File: `radius/radius_integration_test.go`.

| Capability | Integration test | Unit test |
|---|---|---|
| PAP over UDP, correct password | `TestAuthenticateSuccess` | |
| PAP over UDP, wrong password refused | `TestAuthenticateRejectsWrongPassword` | |
| PAP over UDP, unknown user refused | `TestAuthenticateRejectsUnknownUser` | |
| PAP over RadSec, correct password | `TestAuthenticateSuccessTLS` | `TestTLSPacketExchangerSuccess` |
| PAP over RadSec, wrong password refused | `TestAuthenticateRejectsWrongPasswordTLS` | `TestTLSPacketExchangerReject` |
| PAP over RadSec, unknown user refused | `TestAuthenticateRejectsUnknownUserTLS` | |
| EAP-TLS over UDP, valid client certificate | `TestAuthenticateEAPTLSSuccess` | `TestAuthenticateEAPTLSFragmentsBothWays` |
| EAP-TLS refusal | none | `TestAuthenticateEAPTLSRequiresAccessAccept` |
| EAP-TLS over RadSec | none | |
| Another network (`WithNetwork`) | none | |
| Retry | none | `TestTLSPacketExchangerRetry` |

## TACACS+

File: `tacacs/tacacs_integration_test.go`. The test starts the server in its own
process.

| Capability | Integration test | Unit test |
|---|---|---|
| Correct password accepted | `TestAuthenticateSuccess` | |
| Wrong password refused | `TestAuthenticateRejectsWrongPassword` | |
| Unknown user refused | `TestAuthenticateRejectsUnknownUser` | |
| Wrong shared secret | none | |
| Statuses FOLLOW, RESTART and ERROR do not log in | none | `TestWireFinalStatus` |
| Deadline and cancellation | none | `TestAuthenticateContextDeadline`, `TestWireContextErrors` |
| Login against a separate TACACS+ daemon | none | |

## TPM 2.0

File: `tpm2/tpm2_integration_test.go`. `pkg/tpm2` takes its TPM access from a
`TPMProvider`. The provider these tests use is part of the test file.

| Capability | Integration test | Unit test |
|---|---|---|
| Correct password accepted | `TestAuthenticateSuccess` | |
| Wrong password refused | `TestAuthenticateFailureWrongPassword`, `TestAuthenticateDifferentPasswords` | |
| PCR policy | `TestAuthenticatePCRPolicy` | |
| A PCR selection that does not match is refused | `TestAuthenticateMultiplePCRs` | |
| SHA-256 PCR bank | `TestAuthenticatePCRPolicy` | |
| SHA-1, SHA-384 and SHA-512 PCR banks | none | |
| SHA-384 sealed object opened with its password | `TestAuthenticateHashAlgorithms` | |
| Refusal after a PCR value changes | none | |
| Invalid handle refused | `TestAuthenticateInvalidHandle` | |
| TPM not available | `TestAuthenticateTPMUnavailable` | |
| Cancellation and timeout | `TestAuthenticateContextCancellation`, `TestAuthenticateContextTimeout` | |
| Concurrent calls | `TestConcurrentAuthentication`; the test provider runs them one at a time | |
| Hardware TPM | none | |

## YubiKey

There is no YubiKey suite. `make yubikey-integration-test` runs only the unit
tests of `pkg/yubikey`.

| Capability | Integration test | Unit test |
|---|---|---|
| Validation through YubiCloud | none | `TestValidateRoundTrip` |
| Signature of the YubiCloud protocol | none | `TestComputeSignatureMatchesTheProtocol` |
| Checks of the YubiCloud reply | none | `TestValidateReplyChecks` |
| Validator supplied by the caller | none; `TestPKCS11FallbackToYubiKey` uses a stub | `TestAuthenticateSuccess` |
| `Close` destroys the API key | none | `TestCloseDestroysAPIKeyAndRefusesFurtherUse` |

## FIPS 140-3

No integration suite runs with FIPS activated.

| Capability | Integration test | Unit test |
|---|---|---|
| RADIUS refused | none | `TestFIPSActivationRefusesRADIUS` |
| TACACS+ refused | none | `TestFIPSActivationRefusesTACACS` |
| YubiCloud validator refused | none | `TestFIPSActivationRefusesYubiCloud` |
| Other YubiKey validators still work | none | `TestInjectedValidatorStillWorksUnderFIPS` |
| OTP with SHA-1 or no algorithm refused | none | `TestSHA1RefusedUnderFIPS`, `TestOmittedAlgorithmRefusedUnderFIPS` |
| OTP with a short seed refused | none | `TestShortSeedRefusedUnderFIPS` |
| OTP with SHA-256 and SHA-512 works | none | `TestApprovedDigestsWorkUnderFIPS` |

## Keep this document current

Change this document in the same pull request as the test or capability it
describes:

- A new capability gets a row, even when the answer is "none".
- A new, renamed or removed integration test changes its row.
- Read the test before you name it. Name it only for what it asserts.
