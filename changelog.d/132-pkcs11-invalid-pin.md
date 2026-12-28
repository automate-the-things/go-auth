### Changed

- `pkg/pkcs11`: the built-in provider reports a wrong PIN as `ErrInvalidPIN`.
  It wraps the token's `CKR_PIN_INCORRECT`, `CKR_PIN_INVALID` and
  `CKR_PIN_LEN_RANGE` with it, and the error text starts with
  `pkcs11: invalid PIN: `. Through `pkg/api`, such a login matches
  `api.ErrRejected`. `CKR_PIN_LOCKED`, `CKR_PIN_EXPIRED` and other codes are
  unchanged. Comparing the provider's error with `==` no longer works for these
  three codes; `errors.Is` matches both `ErrInvalidPIN` and the token's code
  ([#132]).

[#132]: https://github.com/jeremyhahn/go-auth/issues/132
