### Security

- The credential residue register now lists the OAuth authorization code, which
  `ExchangeAuthorizationCode` and `ExchangeAuthorizationCodePKCE` take as a
  string. CI checks the register row by row, finds plaintext call sites in more
  forms, and fails when an exported function takes or returns a string that has
  not been reviewed ([#134]). No exported behaviour changes.

[#134]: https://github.com/jeremyhahn/go-auth/issues/134
