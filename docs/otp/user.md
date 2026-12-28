# OTP: user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

Add authenticator-app codes (TOTP) or counter-based codes (HOTP) to your
application.

## Before you start

- `go get github.com/jeremyhahn/go-auth/pkg/otp`
- The process must be able to lock memory. See
  [credential memory](../credential-memory/user.md#operational-requirements).
- A place to store each user's seed, encrypted at rest.

## Enroll a user

```go
import "github.com/jeremyhahn/go-auth/pkg/otp"

seed, err := otp.GenerateProtectedSecret()
if err != nil {
    return err
}

// The text form is for storage only. Encrypt it, store it, never log it.
// Do this before NewAuthenticator, which takes over the seed.
stored, err := otp.EncodeSecret(seed)
if err != nil {
    _ = seed.Destroy()
    return err
}

auth, err := otp.NewAuthenticator(otp.Config{
    Type:        otp.TypeTOTP,
    Seed:        seed,
    Issuer:      "MyApp",
    AccountName: "user@example.com",
    Algorithm:   otp.AlgorithmSHA1, // store this with the seed
})
if err != nil {
    return err
}
defer auth.Close()

uri, err := auth.ProvisioningURI()
if err != nil {
    return err
}
```

`uri` contains the seed. Render it, drop it, and never log it.

`Issuer` and `AccountName` are what the authenticator app shows. Neither may
contain a colon: `ProvisioningURI` returns `ErrInvalidConfig` if one does. Set
both: an empty one is not refused, and leaves that part of the label blank.

Render `uri` as a QR code for the user to scan, over TLS only. go-auth has no QR
code support. With the third-party `github.com/skip2/go-qrcode`:

```go
png, err := qrcode.Encode(uri, qrcode.Medium, 256)
```

Ask for one code before you turn OTP on for the account, so that a failed scan
does not lock the user out. Offer another way in, such as recovery codes, for
lost devices. Let users enroll again with a new seed if a seed may have leaked.

For HOTP, set `Type: otp.TypeHOTP`. `Config.Counter` is the first counter, 0 by
default, and the URI carries it to the device. Store it with the seed.

## Check a TOTP code

```go
import (
    "errors"

    "github.com/jeremyhahn/go-auth/pkg/otp"
    "github.com/jeremyhahn/go-enclave"
)

code, err := enclave.NewMemory([]byte(r.FormValue("code")))
if err != nil {
    return err
}
defer code.Destroy()

seed, err := otp.DecodeSeed(stored)
if err != nil {
    return err
}
auth, err := otp.NewAuthenticator(otp.Config{
    Type:      otp.TypeTOTP,
    Seed:      seed,
    Algorithm: algorithm, // the stored value
})
if err != nil {
    return err
}
defer auth.Close()

if err := auth.Authenticate(ctx, code); err != nil {
    return errors.New("login refused") // do not tell the user why
}

// Record the code as used for this account, in one atomic step. go-auth keeps
// no record of accepted codes. UseCode is yours to write: it reports false when
// the code was used before.
first, err := store.UseCode(ctx, user, code)
if err != nil {
    return err
}
if !first {
    return errors.New("login refused")
}
// Grant access only from here on.
```

Use the same algorithm, digits and period as at enrollment. If your seeds are
stored as raw bytes rather than base32, use `enclave.NewMemory(raw)`, which wipes
`raw`.

Your application must also:

- accept codes over TLS only;
- limit attempts per account;
- keep each used code on record until it leaves the window. That takes up to
  `(2 × Skew + 1) × Period` seconds: 90 with the defaults. `Authenticate`
  accepts the same code until then. Store a keyed hash of the code, not the
  code.

## Check an HOTP code

Keep a counter per user, and use `ValidateCounter`, not `Authenticate`:

```go
next, err := auth.ValidateCounter(ctx, code, counter)
if err != nil {
    return err // keep the old counter; next is 0 here
}
// Replace the stored counter only if it still has the value you read.
won, err := store.AdvanceCounter(ctx, user, counter, next)
if err != nil {
    return err
}
if !won {
    return errors.New("login refused") // another request used this code
}
```

`store.AdvanceCounter` stands for your own storage code. It must compare and
write in one step, such as
`UPDATE otp SET counter = $next WHERE user_id = $user AND counter = $stored`,
and report whether a row changed. A plain write is not enough: two requests with
the same code could both read the old counter and both be let in.

If the user generated codes without submitting them, their device is ahead of
your counter. Try a small number of later counters, count that as one attempt,
and store the value returned by the match, still on the condition that the
stored counter has not changed.

## Change the settings

```go
cfg := otp.Config{
    Type:      otp.TypeTOTP,
    Seed:      seed,
    Digits:    8,
    Period:    60,
    Algorithm: otp.AlgorithmSHA256,
    Skew:      2,
}
```

Many authenticator apps support only SHA-1, 6 digits and 30 seconds. Check your
users' apps first. A larger `Skew` tolerates more clock drift and gives an
attacker more valid codes to guess; prefer synchronized clocks. The limit is 10.
Zero means the default, 1.

To run with FIPS enforced (`GODEBUG=fips140=only`), enroll with
`AlgorithmSHA256` or `AlgorithmSHA512`. Users enrolled with SHA-1, or with a seed
under 14 bytes, must enroll again before you switch to `fips140=only`. With
`fips140=on` their codes still work. Store the algorithm with the seed and always
set it.

The rules for all packages are in [FIPS 140-3](../fips/user.md#check-your-backends).

## Use it with the login service

See the [service API guide](../service-api/user.md) for the service itself.

```go
service, err := api.NewService(api.Config{
    Backends: []api.Backend{{Name: api.BackendOTP, Handler: api.OTP(auth)}},
})
if err != nil {
    return err
}
```

The code goes in the `OTP` field of the login request, or in `Password` if `OTP`
is nil or destroyed. `Service.Login` always requires a username and a live
`Password`, so set `Password` even when the code is in `OTP`. `Service.Login`
destroys both fields before it returns. One authenticator holds one
user's seed, and the username is not checked against it. For HOTP, only the
configured counter is tried, so call `ValidateCounter` yourself instead.

`api.OTP` does not check whether a TOTP code was used before, and `Login`
destroys the code, so you cannot record it afterwards. Before you grant access
this way, replace `api.OTP(auth)` with a handler that records the code. The
service API guide [shows one](../service-api/user.md#require-two-factors), which
reads the code from `Password`, and shows how to require a password as well.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Every code is refused | Server or device clock is wrong, or the settings differ from enrollment |
| HOTP worked, then stopped | The counter was not stored, or the device is ahead |
| `ErrFIPSUnsupported` | FIPS is enforced and the enrollment uses SHA-1, names no algorithm, or has a seed under 14 bytes |
| `ErrLockedMemoryUnavailable` | The locked-memory limit is too low; see [credential memory](../credential-memory/user.md#operational-requirements) |
| `ErrClosed` | The authenticator was used after `Close`. It says nothing about the code |
| `ErrEnclaveDestroyed` | A seed or code was used after it was destroyed. If `ErrMissingCode` is also present, it is the code |
| `ErrInvalidConfig` from `ProvisioningURI` | The issuer or the account name contains a colon |
| `ErrInvalidConfig` from `DecodeSeed` | The stored seed is empty, has an impossible length or is not clean base32; remove spaces inside it |

Runnable programs: [totp_example.go](../../examples/otp/totp_example.go) and
[hotp_example.go](../../examples/otp/hotp_example.go).
