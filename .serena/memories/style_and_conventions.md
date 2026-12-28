# Style and Conventions

- `gofmt -s` (`make fmt`), `go vet` and golangci-lint with `.golangci.yml`. Comments use American spelling (`misspell`, locale US).
- Each backend is a package under `pkg/` with its own Makefile. `pkg/api` adapts it to the `Handler` interface with one function (`PAM()`, `RADIUS()`, ...).
- Pass passwords, PINs, secrets, seeds and tokens as `enclave.ByteAccess`, not as strings. A few exported functions still use strings, such as `otp.DecodeSeed`, `otp.EncodeSecret` and the OAuth authorization code; do not add more. Say in the doc comment who owns it and who destroys it. Rules: `docs/credential-memory/engineering.md`.
- If a dependency forces a credential into ordinary memory, register the place in `docs/security/credential-residues.md` and `test/ci/testdata/credential-residues.allow`. `test/ci/credential_residue_test.go` compares the sites its scanner finds with the `.allow` file. If a change to an exported signature under `pkg/` adds, changes or removes a string credential, update its entry in the `stringCredentials` list of `test/ci/string_credentials_test.go`, which names its row in the register; `test/ci/testdata/string-signatures.allow` is only for strings that are not credentials.
- Errors that callers match are package-level `Err...` variables. Wrap with `%w`; match with `errors.Is`.
- A backend whose protocol needs an algorithm FIPS does not approve returns `ErrFIPSUnsupported`: `docs/fips/engineering.md`.
- The Makefile exports `CGO_ENABLED=0`, so code must compile without cgo. Of the root targets that build on the host, only `make test-race` turns cgo on.
- Integration tests carry the `integration` build tag.
- Add a changelog entry as `changelog.d/<issue>-<slug>.md`. Do not edit `CHANGELOG.md`: the release step assembles it.
