# YubiKey user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Validate the one-time password a YubiKey types when touched.

## Prerequisites

- A YubiKey with Yubico OTP enabled, such as a YubiKey 5, 4 or NEO. The
  FIDO-only Security Key series does not support it.
- A client ID and API key. For YubiCloud, request them at
  <https://upgrade.yubico.com/getapikey/>. A self-hosted server issues its own.
- Outbound HTTPS to the validation service. For YubiCloud, that is
  `api.yubico.com`.
- Permission to lock memory; see
  [credentials](../credential-memory/user.md#operational-requirements).
- If you run with `GODEBUG=fips140=only`, your own validator. See
  [FIPS](../fips/user.md#use-a-yubikey-without-yubicloud).

**The built-in validator does not work with YubiCloud yet.** YubiCloud refuses
the nonce it sends, so every login fails with `yubikey: invalid OTP`, even with a
good key. See [#109](https://github.com/jeremyhahn/go-auth/issues/109). Until
that is fixed, [write your own validator](#use-a-self-hosted-server). go-auth's
tests use a local server, so confirm a login with your own credentials and key
before you depend on any service.

## First login

```go
package main

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"os"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/yubikey"
)

func main() {
	raw, err := os.ReadFile("/run/secrets/yubico-api-key")
	if err != nil {
		log.Fatal(err)
	}
	apiKey, err := enclave.NewMemory(bytes.TrimSpace(raw)) // wipes the bytes it is given
	if err != nil {
		log.Fatal(err)
	}

	// An empty endpoint selects YubiCloud.
	validator := yubikey.NewHTTPValidator(&http.Client{Timeout: 10 * time.Second}, "")
	auth, err := yubikey.NewAuthenticator(yubikey.Config{
		ClientID: "12345",
		APIKey:   apiKey, // auth owns it now
	}, validator)
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close() // destroys the API key

	// Replace the literal with the bytes your login form received.
	otp, err := enclave.NewMemory([]byte("ccccccbcgujhingjrdejhgfnuetrgigvejhhgbkugded"))
	if err != nil {
		log.Print(err)
		return
	}
	defer otp.Destroy()

	if err := auth.Authenticate(context.Background(), otp); err != nil {
		log.Print("login failed")
		return
	}
	log.Print("login succeeded")
}
```

Show and log a fixed message, not the error text. To tell a refused OTP from
another failure, use `errors.Is(err, yubikey.ErrInvalidOTP)`; the
[engineering page](engineering.md#errors) lists the other errors.
[Credentials](../credential-memory/user.md) explains how to hold the API key and the OTP.

Create the authenticator once and share it between requests. The HTTP client's
timeout limits each exchange with the service. To limit or cancel one login,
pass `Authenticate` a context with a deadline or a cancel function.

## Tie a YubiKey to a user

A valid OTP proves only that someone touched some YubiKey. Check that the key
belongs to the user who is logging in.

A standard OTP has 44 characters. The first 12 are the key's public ID and are
not secret; the other 32 are encrypted and change on every touch.

```go
func publicID(otp enclave.ByteAccess) (string, error) {
	var id string
	err := otp.WithBytes(func(b []byte) error {
		if len(b) != 44 {
			return errors.New("not a 44-character YubiKey OTP")
		}
		id = string(b[:12])
		return nil
	})
	return id, err
}
```

`otp` must not be nil here. At enrollment, authenticate the OTP first, then
store the public ID with the account. At login, compare the ID with the
account's enrolled IDs and authenticate the OTP. Allow more than one key per
user, so that a lost key does not lock them out.

## Use a self-hosted server

If the server speaks the Yubico Validation Protocol 2.0, pass its verify URL. The
server must accept a nonce in base64. Yubico's own validation server does not, so
it fails like YubiCloud; see [#109](https://github.com/jeremyhahn/go-auth/issues/109).

```go
validator := yubikey.NewHTTPValidator(
	&http.Client{Timeout: 10 * time.Second},
	"https://validator.example.com/wsapi/2.0/verify",
)
```

The URL may have a query string, but no key in it may appear twice. The
exceptions are `id`, `otp`, `nonce`, `timestamp` and `h`, which the validator
replaces.

Always use HTTPS. For any other protocol, write your own validator. It may read
both credentials but must not keep or destroy them:

```go
type myValidator struct{}

func (myValidator) Validate(ctx context.Context, clientID string, apiKey, otp enclave.ByteAccess) error {
	// Ask your service. Return yubikey.ErrInvalidOTP when it refuses the OTP.
	return errors.New("not implemented")
}
```

To make a validator the default for every `NewAuthenticator(cfg, nil)`, call
`yubikey.SetSystemValidator` at start-up. A validator that returns a fixed
result is also the simplest way to test your own login code.

## Use it with the login service

```go
service, err := api.NewService(api.Config{
	Backends: []api.Backend{
		{Name: api.BackendYubiKey, Handler: api.YubiKey(auth)},
	},
})
if err != nil {
	// Login was not reached, so the credentials are still yours to destroy.
	return errors.Join(err, password.Destroy(), otp.Destroy())
}

err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendYubiKey,
	Username: "alice",  // required, but not checked against the key
	Password: password, // required, but not checked by this backend
	OTP:      otp,
})
```

See the [documentation overview](../README.md) for the login service.

`Login` takes ownership of both credentials and destroys them. Read the public
ID and compare it with the account's keys before you call `Login`; afterwards the
OTP is gone. If the ID does not match, do not call `Login`; destroy both
credentials yourself.

**Listing a password backend next to this one does not give two factors.** The
service tries only the backend the request names, or, if it names none, accepts
the first one that succeeds. To require both, make one login
per backend and accept the user only if both succeed. Build new credentials for
each request.

## Protect the setup

- Keep the API key out of source control, and limit who can read it.
- Replace the API key from time to time: create an authenticator with the new
  key, then close the old one.
- Limit login attempts in your application, and record each one.
- Plan another way in for when the service is unreachable or a key is lost.

## Troubleshooting

| Message | What to do |
|---|---|
| `yubikey: invalid OTP` | Touch the key again; an OTP works once. Check that all 44 characters arrived and use only `cbdefghijklnrtuv`. If every OTP fails, check the client ID, the API key and the service: their failures give the same message. With YubiCloud or Yubico's own server, every OTP fails for now; see [#109](https://github.com/jeremyhahn/go-auth/issues/109). |
| `yubikey: invalid endpoint` | Correct the URL you gave `NewHTTPValidator`: it does not parse, or its query repeats a key. No request was sent. |
| `yubikey: response signature invalid` | The service answered `OK`, but the answer is not signed with your API key. With `: no signature` at the end, it had no signature at all. Check the endpoint, and that no proxy alters responses. A wrong API key normally gives `yubikey: invalid OTP` instead. |
| `yubikey: response nonce mismatch`, `yubikey: response otp mismatch` | The answer belongs to another request. Check for a caching proxy or a wrong endpoint. |
| `context deadline exceeded` | Check that outbound HTTPS to the service is allowed, then raise the timeout if needed. |
| `yubikey: YubiCloud validator unavailable under FIPS 140-only mode` | The process refuses HMAC-SHA-1, which the built-in validator needs. Supply your own validator; see [FIPS](../fips/user.md#use-a-yubikey-without-yubicloud). |
| `enclave.ErrLockedMemoryUnavailable` | The process may not lock enough memory; see [credentials](../credential-memory/user.md#operational-requirements). |
| `yubikey: authenticator is closed` | Do not call `Close` until the last login is done. |

If the key types nothing, OTP may be disabled or assigned to the other slot.
Slot 1 answers a short touch and slot 2 a long one. `ykman otp info` shows which
slots are programmed. A new YubiKey has Yubico OTP in slot 1. If you program a
slot again, the validation service must know the new secret.

## References

- [Yubico OTP](https://developers.yubico.com/OTP/)
- [YubiCloud](https://www.yubico.com/products/services-software/yubicloud/)
- [Validation Protocol 2.0](https://developers.yubico.com/OTP/Specifications/OTP_validation_protocol.html)
- [Validation server](https://github.com/Yubico/yubikey-val), archived by Yubico
- [YubiKey Manager](https://developers.yubico.com/yubikey-manager/)
