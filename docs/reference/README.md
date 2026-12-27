# Standards reference

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Where a standard exists, go-auth implements it and designs nothing in its
place. This index lists each standard, the package that uses it, and whether
the code is in this repository or in a dependency.

## Implemented in this repository

Each file is the unmodified text published by the
[RFC Editor](https://www.rfc-editor.org/). Do not edit or reformat it.

| File | Title and revision | Package | What the package implements |
|---|---|---|---|
| [rfc2869.txt](rfc2869.txt) | RFC 2869, RADIUS Extensions | `pkg/radius` | The EAP-Message and Message-Authenticator attributes |
| [rfc3579.txt](rfc3579.txt) | RFC 3579, RADIUS (Remote Authentication Dial In User Service) Support For Extensible Authentication Protocol (EAP) | `pkg/radius` | Carrying EAP in RADIUS packets, client side |
| [rfc3748.txt](rfc3748.txt) | RFC 3748, Extensible Authentication Protocol (EAP) | `pkg/radius` | The packet format, for the peer role in EAP-TLS |
| [rfc4226.txt](rfc4226.txt) | RFC 4226, HOTP: An HMAC-Based One-Time Password Algorithm | `pkg/otp` | Code generation and validation |
| [rfc5216.txt](rfc5216.txt) | RFC 5216, The EAP-TLS Authentication Protocol | `pkg/radius` | The peer role: framing, fragments and acknowledgements. Go's `crypto/tls` runs the TLS handshake |
| [rfc6238.txt](rfc6238.txt) | RFC 6238, TOTP: Time-Based One-Time Password Algorithm | `pkg/otp` | Code generation and validation |
| [rfc6614.txt](rfc6614.txt) | RFC 6614, Transport Layer Security (TLS) Encryption for RADIUS | `pkg/radius` | The client transport (RadSec). Go's `crypto/tls` provides TLS |
| [rfc6749.txt](rfc6749.txt) | RFC 6749, The OAuth 2.0 Authorization Framework | `pkg/oauth` | The client role: authorization code, client credentials, password and refresh token grants |
| [rfc6750.txt](rfc6750.txt) | RFC 6750, The OAuth 2.0 Authorization Framework: Bearer Token Usage | `pkg/oauth` | The `Authorization` header on UserInfo requests |
| [rfc7636.txt](rfc7636.txt) | RFC 7636, Proof Key for Code Exchange by OAuth Public Clients | `pkg/oauth` | The client role, with the `S256` challenge method |
| [rfc7662.txt](rfc7662.txt) | RFC 7662, OAuth 2.0 Token Introspection | `pkg/oauth` | Introspection requests and responses, as the protected resource |

These standards are also implemented here. Their text is not copied; read it at
the publisher's page.

| Official text | Revision | Package | What the package implements |
|---|---|---|---|
| [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) | 1.0, errata set 2 | `pkg/oauth` | ID token claims, nonce, `at_hash` and UserInfo, as the relying party. The JWT library checks signatures |
| [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) | 1.0, errata set 2 | `pkg/oauth` | Fetching and reading the provider's configuration document |
| [Yubico validation protocol](https://developers.yubico.com/OTP/Specifications/OTP_validation_protocol.html) | 2.0 | `pkg/yubikey` | The client role: signed requests and responses |

## Implemented by a dependency

go-auth calls the dependency and does not implement the standard itself. The
text is not copied.

| Official text | Package | Implemented by |
|---|---|---|
| [RFC 2865, Remote Authentication Dial In User Service (RADIUS)](https://www.rfc-editor.org/rfc/rfc2865.txt) | `pkg/radius` | `layeh.com/radius` |
| [RFC 4511, Lightweight Directory Access Protocol (LDAP): The Protocol](https://www.rfc-editor.org/rfc/rfc4511.txt) | `pkg/ldap` | `github.com/go-ldap/ldap/v3` |
| [RFC 4648, The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648.txt) | `pkg/otp`, `pkg/oauth`, `pkg/yubikey` | Go's `encoding/base32` and `encoding/base64` |
| [RFC 7519, JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519.txt) | `pkg/oauth` | `github.com/golang-jwt/jwt/v5`, with keys from `github.com/MicahParks/keyfunc/v3` |
| [RFC 8907, The Terminal Access Controller Access-Control System Plus (TACACS+) Protocol](https://www.rfc-editor.org/rfc/rfc8907.txt) | `pkg/tacacs` | `github.com/nwaples/tacplus` |
| [PKCS #11 Cryptographic Token Interface Base Specification, version 2.40](https://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/os/pkcs11-base-v2.40-os.html) | `pkg/pkcs11` | `github.com/miekg/pkcs11` and the token's own library |

## Supplied by the caller or the platform

The text is not copied.

| Official text | Package | How it applies |
|---|---|---|
| [TPM 2.0 Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/) | `pkg/tpm2` | The caller's `TPMProvider` runs the TPM commands |
| [FIPS 140-3, Security Requirements for Cryptographic Modules](https://csrc.nist.gov/pubs/fips/140-3/final) | `pkg/otp`, `pkg/radius`, `pkg/tacacs`, `pkg/yubikey` | Go's cryptographic module supplies the mode; these packages refuse what it blocks. See [FIPS 140-3](../fips/engineering.md#refusals-by-component) |

## Add or change a standard

1. Decide from the code, not from a comment, whether the implementation is in
   this repository or in a dependency.
2. If it is an RFC implemented here, download
   `https://www.rfc-editor.org/rfc/rfcNNNN.txt`, check the number and title in
   its header, and commit it unchanged.
3. Add the table entry in the same change as the code.
4. For a draft, pin one revision and name it in the entry.
