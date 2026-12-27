# YubiKey architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A YubiKey types a one-time password (OTP) when touched. Only a service that
holds the key's secret and last-seen counter can judge the OTP. go-auth needs to
ask such a service, and to trust only an answer that belongs to its question.

## Shape

```
Authenticator ──> OTPValidator.Validate
                        │
                        └─ HTTPValidator ──HTTPS──> validation service
```

- `Authenticator` owns the API key, checks its inputs and calls the validator.
- `OTPValidator` is the boundary to the service. Callers can implement it.
- `HTTPValidator` is a client for the Yubico Validation Protocol 2.0. It is the
  default in every build and targets YubiCloud unless given another endpoint.

## Data flow

`HTTPValidator` sends the client ID, the OTP and a fresh random nonce in a GET
request, signed with the API key. It also asks for the service's timestamp data,
which it does not use. It accepts the answer only if all of these
hold:

1. the status is `OK`;
2. the nonce is the one it sent;
3. the OTP is the one it sent;
4. the signature verifies with the API key.

## Trust boundaries

- **The validation service decides.** It decrypts the OTP and detects replays.
  go-auth keeps no counters and no record of used OTPs.
- **The response is untrusted** until the checks above pass. They tie it to the
  request and to the holder of the API key.
- **The transport must be HTTPS.** The OTP travels in the query string, and
  signing does not hide it. The caller chooses the endpoint and must give an
  `https` one.
- **The OTP leaves locked memory in the HTTP client.** go-auth wipes its own
  copy when the exchange ends, but not the copies of `net/url` and `net/http`.
  See R5 in the [credential residue register](../security/credential-residues.md).
  The API key does not travel in the request.

## FIPS

The protocol mandates HMAC-SHA-1. When the process runs in FIPS 140-only mode
(`GODEBUG=fips140=only`), the package refuses to use `HTTPValidator` instead of failing in the middle of a
login. Other validators keep working. See [FIPS](../fips/engineering.md#yubicloud).

## Rejected alternatives

- **A build tag that removes the HTTP validator from FIPS builds.** One binary
  serves both modes, and a validator that the caller injects must keep working.
- **Signing with another digest under FIPS.** The validation protocol fixes
  HMAC-SHA-1, and the service accepts no other digest.

## What it does not do

- It does not know which user a YubiKey belongs to. The application must bind
  the key's public ID to the account.
- It does not retry, fail over between servers or limit attempts.
- It does not implement FIDO2, PIV or OATH. For PIV PINs, see
  [PKCS#11](../pkcs11/user.md).
