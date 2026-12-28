### Security

- `pkg/tpm2`: under `GODEBUG=fips140=only`, `NewAuthenticator` refuses
  `HashAlgorithm: "SHA1"` with the new `ErrFIPSUnsupported`. Seal the object to a
  SHA-256, SHA-384 or SHA-512 PCR bank instead; other modes do not change
  ([#134]).
- `pkg/radius`, `pkg/tacacs`, `pkg/yubikey`, `pkg/otp`, `pkg/tpm2`: each package
  now checks FIPS 140-only mode once at package initialization, so a caller
  inside `crypto/fips140.WithoutEnforcement` is refused like any other, and
  can no longer switch the refusal off for the rest of the process ([#134]).

[#134]: https://github.com/jeremyhahn/go-auth/issues/134
