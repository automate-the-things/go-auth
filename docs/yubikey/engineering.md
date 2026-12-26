# YubiKey engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Package `github.com/jeremyhahn/go-auth/pkg/yubikey`.

## Exported surface

```go
type Config struct {
	ClientID string
	APIKey   enclave.ByteAccess
}

type OTPValidator interface {
	Validate(ctx context.Context, clientID string, apiKey, otp enclave.ByteAccess) error
}

func NewAuthenticator(cfg Config, validator OTPValidator) (*Authenticator, error)
func (a *Authenticator) Authenticate(ctx context.Context, otp enclave.ByteAccess) error
func (a *Authenticator) Close() error
func SetSystemValidator(v OTPValidator)

func NewHTTPValidator(client *http.Client, endpoint string) *HTTPValidator
func (v *HTTPValidator) Validate(ctx context.Context, clientID string, apiKey, otp enclave.ByteAccess) error
```

A nil `validator` selects the system validator, which is an `HTTPValidator` for
YubiCloud unless `SetSystemValidator` replaced it. That function is not
synchronized; call it during start-up.

## Configuration

| Setting | Rule or default |
|---|---|
| `Config.ClientID` | Required |
| `Config.APIKey` | Required; a live enclave |
| `NewHTTPValidator` `client` | nil selects `http.DefaultClient`, which has no timeout |
| `NewHTTPValidator` `endpoint` | empty selects `https://api.yubico.com/wsapi/2.0/verify` |

The API key is expected in base64, as Yubico issues it. `HTTPValidator` uses a
key that does not decode as raw bytes, without an error.

## Invariants

- `NewAuthenticator` owns `Config.APIKey` on every path. It destroys the key
  when it returns an error; otherwise `Close` does.
- `Close` waits for logins in progress, can be called more than once, and is
  safe on a nil receiver.
- `Authenticate` borrows the OTP. A validator borrows both the API key and the
  OTP: it must not keep or destroy either.
- An `Authenticator` is safe for concurrent use if its validator is.
- `HTTPValidator` never turns the API key into a string.
- The package does not check the OTP's length or alphabet.

See [Credentials](../credential-memory/architecture.md) for the ownership rules.

## Errors

| Error | Returned when |
|---|---|
| `ErrFIPSUnsupported` | FIPS 140-only mode is active and the validator is an `HTTPValidator`. `NewAuthenticator` checks this first; `HTTPValidator.Validate` checks it before sending anything |
| `ErrMissingClientID` | `NewAuthenticator`: no client ID |
| `ErrMissingAPIKey` | `NewAuthenticator`: the key is nil or destroyed |
| `ErrNilAuthenticator` | `Authenticate` on a nil receiver |
| `ErrClosed` | `Authenticate` after `Close` |
| `ErrMissingOTP` | The OTP is nil or destroyed |
| `ErrInvalidOTP` | `HTTPValidator`: the response status is anything but `OK` |
| `ErrResponseNonceMismatch` | `HTTPValidator`: the response carries another nonce |
| `ErrResponseOTPMismatch` | `HTTPValidator`: the response carries another OTP |
| `ErrResponseSignatureInvalid` | `HTTPValidator`: the response signature does not verify |

A destroyed enclave also matches `enclave.ErrEnclaveDestroyed`. After
`SetSystemValidator(nil)`, a nil `validator` gives an untyped `yubikey: system
validator unavailable; configure a validator implementation`.

`HTTPValidator` has three properties to know about:

- `ErrInvalidOTP` covers every refusal: a bad or replayed OTP, an unknown client
  ID, a rejected request signature, or a service fault. The service's status
  text is not reported.
- It does not look at the HTTP status code. An error page without a `status=OK`
  line gives `ErrInvalidOTP`.
- Transport errors pass through unchanged. Do not log or display them as is.

## Observability

The package emits no logs or metrics. The returned error is the only signal.

Record the user, the outcome and the error that it matches. Log a fixed message
for a transport error, not the error itself; see [Errors](#errors).
`ErrInvalidOTP` covers every refusal by the service, including a wrong client
ID, so a sudden rise can mean a configuration fault. Alert on
`ErrResponseNonceMismatch`, `ErrResponseOTPMismatch` and
`ErrResponseSignatureInvalid`: the answer did not match the request or was not
signed with your key.

## Tests

- `make yubikey-test` runs the unit tests: construction, ownership, `Close`
  against logins in progress, request and response signing, and the FIPS
  refusal.
- `TestValidateRoundTrip` runs the whole `HTTPValidator` exchange against a
  local test server that checks and produces signatures. No test covers the
  refusal of a bad response.
- `TestFIPSActivationRefusesYubiCloud` runs the test binary again with
  `GODEBUG=fips140=only`.
- `make yubikey-integration-test` runs the same package tests with the
  `integration` tag, which adds none.
- No test contacts YubiCloud. Compatibility with the live service is not
  covered.
