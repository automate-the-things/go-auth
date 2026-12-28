# Using credential memory

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

go-auth takes passwords, PINs, one-time passwords, shared secrets and tokens in
a locked memory enclave, not in a `string`. The few values that cross the API as
text are listed in [architecture.md](architecture.md). This guide shows
how to build an enclave, pass it to go-auth, and give the process enough locked
memory. For what an enclave is, see
[architecture.md](architecture.md#what-a-memory-enclave-is).

## Before you start

- Import `github.com/jeremyhahn/go-enclave`. Its package name is `enclave`.
- Check the locked-memory limit of the process
  ([Operational requirements](#operational-requirements)).
- Read secrets from a file or a secret store into a `[]byte` where you can. An
  environment variable is a Go string, and a string cannot be wiped.

## Building one

| Constructor | Use it when | Plaintext left on the heap |
|---|---|---|
| `enclave.NewMemorySized(n)`, filled in `WithBytes`, then frozen | the value is generated or decoded here | none |
| `enclave.NewMemory(b)` | the value was read into a `[]byte` you own | none; `b` is wiped for you |
| `enclave.NewMemory([]byte(s))` | the value exists only as a Go string (environment variable, YAML, flag) | `s` itself, which cannot be wiped; see R7 in the [register](../security/credential-residues.md) |

Most programs need only `NewMemory`:

```go
raw, err := os.ReadFile("/run/secrets/radius") // []byte, not string
if err != nil {
    return err
}
secret, err := enclave.NewMemory(bytes.TrimSpace(raw)) // wipes the secret in raw
if err != nil {
    return err // enclave.ErrLockedMemoryUnavailable: fail closed
}
auth, err := radius.NewAuthenticator("radius.example.com:1812", secret)
if err != nil {
    return err // secret has already been destroyed
}
defer auth.Close() // destroys secret
```

### Generate a value in place

`NewMemorySized(n)` returns a writable enclave. Fill it inside one `WithBytes`
borrow, then freeze it before anything reads it. `Freeze` is a capability, so
reach it through `enclave.As`:

```go
seed, err := enclave.NewMemorySized(20)
if err != nil {
    return err
}
if err := seed.WithBytes(func(b []byte) error {
    _, err := rand.Read(b) // crypto/rand; b is the locked pages
    return err
}); err != nil {
    return errors.Join(err, seed.Destroy())
}
var f enclave.Freezer
if !enclave.As(seed, &f) {
    // Cannot be frozen: do not hand it out writable.
    return errors.Join(errors.New("enclave cannot be frozen"), seed.Destroy())
}
if err := f.Freeze(); err != nil { // read-only from here on
    return errors.Join(err, seed.Destroy())
}
```

For an OTP seed, `otp.GenerateProtectedSecret` does this for you.

## Read a value

Read the material only through `WithBytes`. The slice it lends aliases the
locked pages and is valid for the callback alone. If a library forces you to
make a copy, make it inside the callback and wipe it there.

```go
err := secret.WithBytes(func(b []byte) error {
    // b is valid only inside this call: use it, never keep, copy or log it.
    return hmacVerify(b, msg, mac) // your function
})
```

Do not call another method on the same enclave inside the callback.

## Know who destroys it

- **You gave it to a constructor or a configuration struct:** go-auth owns it.
  Call `Close` on the authenticator.
- **You passed it to `Authenticate`:** you still own it. Call `Destroy` when you
  are done.
- **You put it in an `api.LoginRequest`:** `Login` destroys it, whatever the
  result. Build a new request for each login.
- **You received an `oauth.Token`:** you own it. Call its `Destroy` method when
  you are done. The enclaves that `AccessToken`, `RefreshToken` and `IDToken`
  return belong to the token, and end with it.
- **You received a PKCE verifier from `BuildAuthURLPKCE`:**
  `ExchangeAuthorizationCodePKCE` destroys it, whatever the result. Call its
  `Destroy` method if the login never reaches the exchange.

The full contract is in
[engineering.md](engineering.md#ownership-rules).

## Operational requirements

Locked memory is bounded by `RLIMIT_MEMLOCK`. Each enclave locks at least one
page for its lifetime. Its guard pages are not locked and do not count against
the limit. Allow for:

- one enclave for each secret an authenticator owns (RADIUS, TACACS+, YubiKey,
  OTP, an LDAP service account, an OAuth client secret);
- the credentials of the logins in flight, which `Service.Login` holds for one
  attempt;
- short-lived working enclaves, such as those for YubiCloud requests and OAuth
  token requests;
- the OAuth tokens and PKCE verifiers your program holds;
- the OAuth caches, which use one enclave per entry. The token-claims cache is
  off unless you set `Cache.Enabled` in `oauth.Config`. The UserInfo cache is
  used when `OIDC.Enabled` and `OIDC.UserInfo.Enabled` are set. They are
  separate, and each holds up to 1000 entries by default. Change that with
  `Cache.MaxSize` and `OIDC.UserInfo.CacheMaxSize`. With 4 KiB pages a full
  cache locks about 4 MiB when each entry fits in one page. A larger entry takes
  more pages.

go-auth does not allocate through go-enclave's process allocator. A budget your
program sets with `enclave.SetAllocator` does not count or limit the enclaves
go-auth creates, so leave room for them under `RLIMIT_MEMLOCK`.

These settings allow 64 MiB:

```yaml
# docker-compose
ulimits:
  memlock:
    soft: 67108864
    hard: 67108864
```

```ini
# systemd unit
[Service]
LimitMEMLOCK=64M
```

Exhaustion fails the allocating call with `enclave.ErrLockedMemoryUnavailable`
and leaves the enclaves already in use intact. An OAuth cache that holds
entries first evicts the least recently used one and tries once more. If that
fails too, `ValidateToken` or `GetUserInfo` returns the error, even when the
provider accepted the token. `GetIdentityClaims` is the exception: when its
UserInfo step fails, for this or any other reason, it returns the claims it has
and no error.

Wiping every enclave at shutdown is your program's decision, through
go-enclave's `WipeAll`. go-auth never calls it.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `enclave.ErrLockedMemoryUnavailable` | `RLIMIT_MEMLOCK` is too low for the enclaves held. Raise it, and check that every enclave is destroyed. |
| `enclave.ErrEmptyEnclave` | The value was empty, for example an empty secret file. |
| `enclave.ErrEnclaveDestroyed` | The enclave was used after its owner destroyed it. Common causes are one enclave shared by two authenticators, or a reused `LoginRequest`. |
| A panic on a credential method | The enclave is nil. Check for nil first. |
| `ErrMissingPassword`, `ErrMissingPIN`, `ErrMissingOTP` and similar | The credential is nil or already destroyed. |
