# go-auth

My client authentication libraries for Golang.


## Libraries

- LDAP
- OAuth/OIDC 2.0
- Linux PAM
- PKCS #11
- RADIUS
- TACACS+
- TPM 2.0
- Yubikey


## Facade

The [api package](pkg/api/) contains a factory pattern for working with all of the clients through a uniform constructor.


## Credentials

Every credential — passwords, PINs, one-time passwords, shared secrets, API keys, OTP seeds, OAuth secrets and tokens — is a [go-enclave](https://github.com/jeremyhahn/go-enclave) `enclave.ByteAccess`: locked, guard-paged, non-swappable, undumpable memory, read only inside the call that uses it. There is no plaintext-string credential path. See [Credentials](docs/credentials.md) for the ownership rules, and the [credential residue register](docs/security/credential-residues.md) for the finite, CI-gated places where a dependency still forces plaintext out of locked memory.


## v0.5.3-alpha: breaking

go-auth moves to go-enclave v0.12.0-alpha (Go 1.27.4), which replaces the concrete memory-enclave pointer with the `enclave.ByteAccess` interface. Every exported credential parameter, field and result changes type only, to `enclave.ByteAccess`: no renames, and no methods or parameters added or removed. Build credentials with `enclave.NewMemory`, `NewMemoryCopy` or `NewMemorySized` (fill it inside `WithBytes`, then freeze it). A nil `enclave.ByteAccess` panics on any method call. The changed pkg/oauth signatures are:

- `(*Authenticator).ValidateToken(ctx, token enclave.ByteAccess)`
- `(*Authenticator).AuthenticatePassword(ctx, username string, password enclave.ByteAccess)`
- `(*Authenticator).RefreshToken(ctx, refreshToken enclave.ByteAccess)`
- `(*Authenticator).Authenticate(ctx, _ string, token enclave.ByteAccess)`
- `(*Authenticator).ValidateIDToken(ctx, idToken enclave.ByteAccess, nonce string, accessToken enclave.ByteAccess)`
- `(*Authenticator).GetUserInfo(ctx, accessToken enclave.ByteAccess)`
- `Config.ClientSecret enclave.ByteAccess`
- `(*Token).AccessToken()`, `(*Token).RefreshToken()`, `(*Token).IDToken()` return `enclave.ByteAccess`
- `NewVerifier(codeVerifier enclave.ByteAccess)`

See [CHANGELOG.md](CHANGELOG.md).


## Support

Please consider supporting this project for ongoing success and sustainability. I'm a passionate open source contributor making a professional living creating free, secure, scalable, robust, enterprise grade, distributed systems and cloud native solutions.

I'm also available for international consulting opportunities. Please let me know how I can assist you or your organization in achieving your desired security posture and technology goals.

https://github.com/sponsors/jeremyhahn

https://www.linkedin.com/in/jeremyhahn
