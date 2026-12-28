### Security

- `pkg/tpm2`: under `GODEBUG=fips140=only`, `NewAuthenticator` refuses
  `HashAlgorithm: "SHA1"` with the new `ErrFIPSUnsupported`. Seal the object to a
  SHA-256, SHA-384 or SHA-512 PCR bank instead; other modes do not change
  ([#134]).

[#134]: https://github.com/jeremyhahn/go-auth/issues/134
