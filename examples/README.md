# go-auth Examples

This directory contains example programs for each authentication module in the go-auth library.

## Overview

Each example demonstrates real-world usage patterns for different authentication backends. Examples are organized by module and include:

- Configuration setup
- Authentication flows
- Error handling
- Context usage
- Best practices

## Available Examples

| Module | Example | Description | Prerequisites |
|--------|---------|-------------|---------------|
| **API** | `api/multi_backend_example.go` | Multi-backend integration with fallback | None |
| **OAuth** | `oauth/token_validation_example.go` | JWT token validation with JWKS | OAuth provider credentials |
| | `oauth/client_credentials_example.go` | Machine-to-machine authentication | OAuth client ID/secret |
| | `oauth/pkce_example.go` | Authorization code flow with PKCE | OAuth client configuration |
| **OTP** | `otp/totp_example.go` | Time-based one-time passwords | None |
| | `otp/hotp_example.go` | Counter-based one-time passwords | None |
| **PAM** | `pam/basic_example.go` | System authentication via PAM | PAM libraries, cgo enabled, a system user |
| **LDAP** | `ldap/basic_example.go` | LDAP bind authentication | LDAP server |
| **RADIUS** | `radius/pap_example.go` | PAP authentication | RADIUS server |
| | `radius/eap_tls_example.go` | EAP-TLS with certificates | RADIUS server, client certs |
| **TACACS+** | `tacacs/basic_example.go` | TACACS+ authentication | TACACS+ server |
| **PKCS#11** | `pkcs11/basic_example.go` | Smart card/HSM authentication | PKCS#11 library, token, cgo and the `pkcs11` build tag |
| **YubiKey** | `yubikey/basic_example.go` | YubiKey OTP validation | YubiKey, YubiCloud API credentials; see [YubiKey](#yubikey) |
| **TPM 2.0** | `tpm2/basic_example.go` | TPM unsealing with PCR validation | A TPM provider that you supply; see [TPM 2.0](#tpm-20) |

## Running Examples

### Basic Usage

Each example is a standalone Go program that can be run directly:

```bash
cd examples/<module>
go run <example>.go
```

For example:

```bash
cd examples/otp
go run totp_example.go
```

### Module-Specific Prerequisites

#### PAM
- **Requirements**: PAM development libraries, CGO enabled
- **Install**: `apt-get install libpam0g-dev` (Debian/Ubuntu)
- **Run**: `CGO_ENABLED=1 go run basic_example.go` in `examples/pam`

#### LDAP
- **Requirements**: LDAP server accessible
- **Configuration**: Update server URL and DN template in example
- **Testing**: Use OpenLDAP or Active Directory

#### RADIUS
- **Requirements**: RADIUS server (FreeRADIUS recommended)
- **Configuration**: Update server address and shared secret
- **EAP-TLS**: Requires client certificates

#### TACACS+
- **Requirements**: TACACS+ server
- **Configuration**: Update server address and shared secret
- **Port**: Default is 49

#### PKCS#11
- **Requirements**: PKCS#11 library (SoftHSM, OpenSC, or hardware token)
- **Setup**:
  ```bash
  # Install SoftHSM for testing
  apt-get install softhsm2
  softhsm2-util --init-token --slot 0 --label MyToken
  ```
- **Configuration**: Update the module path, token label or slot, and PIN in the example
- **Run**: `CGO_ENABLED=1 go run -tags pkcs11 basic_example.go` in `examples/pkcs11`

#### YubiKey
- **Requirements**: YubiKey hardware, YubiCloud API credentials
- **Setup**:
  1. Get API key: https://upgrade.yubico.com/getapikey/
  2. Update ClientID and APIKey in example
  3. Generate OTP by pressing YubiKey button
- **Note**: compatibility with the live YubiCloud service is not covered by
  go-auth's tests. Confirm a login with your own credentials and key first

#### TPM 2.0
- **Requirements**: TPM 2.0 device or emulator, and a `tpm2.TPMProvider`. The
  library ships no provider, so the example as written stops with
  `tpm2: system provider unavailable; configure a TPM provider`. Pass your
  provider to `tpm2.NewAuthenticator` in place of `nil`. The integration test in
  [test/integration/tpm2](../test/integration/tpm2/tpm2_integration_test.go) has
  one built on go-tpm
- **Install tools**: `apt-get install tpm2-tools`
- **Software TPM**: `apt-get install swtpm swtpm-tools`
- **Setup**: Seal an object with `tpm2_create` and make it persistent with `tpm2_evictcontrol` before running

#### OAuth
- **Token Validation**: Requires OAuth provider configuration (Google, Auth0, etc.)
- **Client Credentials**: Requires service account credentials
- **PKCE**: Requires OAuth client with redirect URI configured

## Example Structure

Most examples follow this pattern. Constructor arguments differ by module; PKCS#11,
TPM 2.0, YubiKey and OTP take no username; PAM, PKCS#11 and TPM 2.0 have no `Close`:

```go
package main

import (
    "context"
    "fmt"
    "log"
    "time"

    enclave "github.com/jeremyhahn/go-enclave"

    "github.com/jeremyhahn/go-auth/pkg/<module>"
)

func main() {
    // 1. Create authenticator with configuration. A shared secret or API key
    //    in the configuration is an enclave.ByteAccess that the
    //    authenticator takes ownership of; Close destroys it.
    auth, err := <module>.NewAuthenticator(config)
    if err != nil {
        log.Fatal(err)
    }
    defer auth.Close() // not for PAM, PKCS#11 or TPM 2.0

    // 2. Create context with timeout
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    // 3. Bring the credential into locked memory. The caller owns it and
    //    destroys it; Authenticate only borrows it.
    password, err := enclave.NewMemory([]byte("..."))
    if err != nil {
        log.Fatal(err)
    }
    defer password.Destroy()

    // 4. Perform authentication
    err = auth.Authenticate(ctx, username, password)
    if err != nil {
        log.Printf("Authentication failed: %v", err)
        return
    }

    fmt.Println("✓ Authentication successful!")
}
```

## Configuration Best Practices

### Security
- **Never hardcode credentials** in production code
- Every credential is a go-enclave `enclave.ByteAccess` (see
  [docs/credentials.md](../docs/credentials.md)); read secrets into a
  `[]byte` and use `enclave.NewMemory`, which wipes it. The examples
  use `NewMemory([]byte("..."))` on literals only for brevity
- Enable TLS for LDAP and RADIUS
- Validate certificates in production (leave `InsecureSkipVerify` false)

### Timeouts
- Always use `context.WithTimeout()` for authentication operations
- Set appropriate timeouts based on network conditions
- Consider retry logic for network-based authentication

### Error Handling
- Check for specific errors with `errors.Is` (e.g., `pkcs11.ErrInvalidPIN`, `radius.ErrRejected`)
- Log authentication failures for security monitoring
- Provide helpful error messages for debugging

## Testing

### Unit Testing
Most modules support dependency injection for testing:

```go
// Example: PAM with mock session opener
auth, err := pam.NewAuthenticator("login", mockOpener)

// Example: TPM with mock provider
auth, err := tpm2.NewAuthenticator(cfg, mockProvider)
```

### Integration Testing
See `test/integration/`. YubiKey has no integration test there.

## API Integration

The `api/multi_backend_example.go` demonstrates how to combine multiple authentication backends:

```go
service, err := api.NewService(api.Config{
    Backends: []api.Backend{
        {Name: api.BackendOAuth, Handler: api.OAuth(oauthAuth)},
        {Name: api.BackendOTP, Handler: api.OTP(otpAuth)},
        {Name: api.BackendLDAP, Handler: api.LDAP(ldapAuth)},
    },
})
```

This allows:
- **Multiple authentication methods** in one application
- **Fallback authentication** (tries backends in order)
- **Targeted backend selection** via request parameters

## Common Issues

### PAM: "system session opener unavailable"
- **Cause**: Binary not built with CGO
- **Solution**: Build with `CGO_ENABLED=1`, or pass your own `SessionOpener`

### LDAP: "user DN template must be configured"
- **Cause**: Missing DN template; reported by `Authenticate`, not the constructor
- **Solution**: Use `WithUserDNTemplate("uid=%s,ou=users,dc=example,dc=com")`

### RADIUS: Connection timeout
- **Cause**: Firewall or incorrect server address
- **Solution**: Verify server reachability and port (typically 1812)

### PKCS#11: "module path must not be empty"
- **Cause**: Missing PKCS#11 library path
- **Solution**: Find library path with `find /usr -name "*.so" | grep -i pkcs11`

### PKCS#11: "system provider unavailable"
- **Cause**: Built without cgo or without the `pkcs11` tag
- **Solution**: Build with `CGO_ENABLED=1` and `-tags pkcs11`

### TPM: "system provider unavailable"
- **Cause**: No TPM provider was passed or registered
- **Solution**: See [TPM 2.0](#tpm-20)

### TPM: "device unavailable"
- **Cause**: No TPM device or insufficient permissions
- **Solution**: Check `/dev/tpm*` exists and you have access rights

## Further Reading

- **Documentation**: See the [documentation index](../docs/README.md)
- **Integration Tests**: See `test/integration/` for working test examples
- **API Reference**: Run `go doc github.com/jeremyhahn/go-auth/pkg/<module>`

## Contributing

When adding new examples:

1. Follow the established pattern (aim for 50-150 lines)
2. Include clear comments explaining each step
3. Show error handling best practices
4. Add prerequisites and setup instructions
5. Update this README with the new example

## License

Examples are provided under the same license as the go-auth library.
