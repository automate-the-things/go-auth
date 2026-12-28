# YubiKey engineering

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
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
| `NewHTTPValidator` `endpoint` | empty selects `https://api.yubico.com/wsapi/2.0/verify`. Its own query parameters are kept and signed; one named like a protocol parameter is replaced. An endpoint that does not parse, or whose query repeats any other key, makes `Validate` return `ErrInvalidEndpoint` before the OTP is used or a request is sent |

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
  `HTTPValidator` is, with an `http.Client` that is.
- `Authenticate` accepts a nil context and uses `context.Background()`.
- `HTTPValidator` never turns the API key into a string. It decodes the key into
  a locked scratch enclave, which it destroys after each signature.
- FIPS 140-only mode is detected by computing one HMAC-SHA-1, once, at package
  initialization. A caller inside `fips140.WithoutEnforcement` is refused as well.
  `GODEBUG=fips140=only` triggers the refusal; `fips140=on` does not.
- The package does not check the OTP's length or alphabet.

See [Credentials](../credential-memory/engineering.md#ownership-rules) for the ownership rules.

## Errors

| Error | Returned when |
|---|---|
| `ErrFIPSUnsupported` | FIPS 140-only mode is active and the validator is an `HTTPValidator`. `NewAuthenticator` checks this first; `HTTPValidator.Validate` checks it before sending anything |
| `ErrMissingClientID` | `NewAuthenticator`: no client ID. `Authenticate` on a zero-value `Authenticator` |
| `ErrMissingAPIKey` | `NewAuthenticator`: the key is nil or destroyed |
| `ErrNilAuthenticator` | `Authenticate` on a nil receiver |
| `ErrClosed` | `Authenticate` after `Close` |
| `ErrMissingOTP` | The OTP is nil or destroyed |
| `ErrInvalidEndpoint` | `HTTPValidator.Validate`: the endpoint does not parse, or its query repeats a key that the client does not set itself. For a repeated key, the message names it |
| `ErrInvalidOTP` | `HTTPValidator`: the response status is anything but `OK` |
| `ErrResponseNonceMismatch` | `HTTPValidator`: the response carries another nonce |
| `ErrResponseOTPMismatch` | `HTTPValidator`: the response carries another OTP |
| `ErrResponseSignatureInvalid` | `HTTPValidator`: the response signature is missing or does not verify |
| `ErrResponseSignatureMissing` | `HTTPValidator`: the response has no signature. Also matches `ErrResponseSignatureInvalid` |

`Authenticate` returns `ctx.Err()` when the context has already ended, without
calling the validator. Otherwise it returns the validator's error unchanged.

A destroyed enclave also matches `enclave.ErrEnclaveDestroyed`. After
`SetSystemValidator(nil)`, a nil `validator` gives an untyped `yubikey: system
validator unavailable; configure a validator implementation`.

`HTTPValidator` has four properties to know about:

- YubiCloud refuses its requests, so every login gives `ErrInvalidOTP`. The
  nonce is sent in base64, but the service accepts only letters and digits. See
  [#109](https://github.com/jeremyhahn/go-auth/issues/109).
- `ErrInvalidOTP` covers every refusal: a bad or replayed OTP, an unknown client
  ID, a rejected request signature or nonce, or a service fault. The service's
  status text is not reported.
- It does not look at the HTTP status code. An error page without a `status=OK`
  line gives `ErrInvalidOTP`.
- Transport errors are not wrapped in an error of this package. A timeout
  matches `context.DeadlineExceeded`.

## Observability

The package emits no logs or metrics. The returned error is the only signal.

Record the user, the outcome and the name of the error that it matches; see
[Errors](#errors). For any other error, log a fixed message.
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
  local test server that checks and produces signatures. It also covers a server
  that refuses the request.
- `TestValidateReplyChecks` fails each check of the response in turn, and
  `TestValidateEndpointWithQuery` covers an endpoint with a query string.
- `TestValidateRejectsMalformedEndpoint` and
  `TestValidateRejectsRepeatedEndpointKey` cover `ErrInvalidEndpoint`.
- `TestFIPSActivationRefusesYubiCloud` runs the test binary again with
  `GODEBUG=fips140=only`.
- `make yubikey-integration-test` runs the same package tests with the
  `integration` tag, which adds none. Outside the package,
  `TestPKCS11FallbackToYubiKey` in `test/integration/auth` runs a YubiKey login
  through the login service with a fake validator.
- No test contacts YubiCloud, and the test servers do not check the format of the
  nonce. Compatibility with the live service is not covered.
