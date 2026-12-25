# CLAUDE.md

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-24
> Conflicts with this document are defects. Fix them here first.

Rules for coding agents that work in this repository. [AGENTS.md](AGENTS.md)
holds the same rules for other agents. Change both files together.
[test/integration/CLAUDE.md](test/integration/CLAUDE.md) covers the integration
tests.

## What go-auth is

go-auth is a Go library, `github.com/jeremyhahn/go-auth`. It verifies
credentials against nine backends behind one login call.

- It does not manage users, sessions or permissions.
- It has no CLI and no server.
- It does not store used one-time codes. The application prevents replay.

## Packages

| Package | Purpose | Docs |
|---|---|---|
| `pkg/api` | `Service.Login` and one adapter for each backend | [service-api](docs/service-api/user.md) |
| `pkg/ldap` | LDAP bind, LDAPS, StartTLS | [ldap](docs/ldap/user.md) |
| `pkg/oauth` | OAuth 2.0 and OpenID Connect | [oauth](docs/oauth/user.md) |
| `pkg/otp` | TOTP and HOTP | [otp](docs/otp/user.md) |
| `pkg/pam` | Linux PAM | [pam](docs/pam/user.md) |
| `pkg/pkcs11` | PKCS#11 tokens | [pkcs11](docs/pkcs11/user.md) |
| `pkg/radius` | RADIUS, RadSec, EAP-TLS | [radius](docs/radius/user.md) |
| `pkg/tacacs` | TACACS+ | [tacacs](docs/tacacs/user.md) |
| `pkg/tpm2` | TPM 2.0 sealed objects | [tpm2](docs/tpm2/user.md) |
| `pkg/yubikey` | YubiKey one-time passwords | [yubikey](docs/yubikey/user.md) |
| `pkg/internal/credential` | Credential helpers shared by the backends | [credential-memory](docs/credential-memory/engineering.md) |

`test/ci` holds tests of the repository itself. `examples` holds sample
programs.

## Build tags and cgo

The Makefile sets `CGO_ENABLED=0` and `GOWORK=off`.

| Tag or setting | Effect |
|---|---|
| cgo enabled | Builds the system PAM provider in `pkg/pam`. Needs the libpam headers |
| `pkcs11`, with cgo enabled | Builds the system PKCS#11 provider in `pkg/pkcs11` |
| `integration` | Builds the tests under `test/integration` |

Without these, the caller supplies a `SessionOpener` to `pkg/pam` and a
`SessionProvider` to `pkg/pkcs11`. `pkg/api` imports every backend, so a cgo
build of `pkg/api` needs the libpam headers too.

## Make targets

| Target | What it does |
|---|---|
| `make build` | Builds the packages |
| `make fmt`, `make fmt-check` | Formats the code, or checks the format |
| `make lint` | Runs `fmt-check`, `actionlint`, `go vet` and golangci-lint |
| `make test` | Runs `lint`, then the unit tests of the nine backends |
| `make test-race` | Runs all unit tests with the race detector. Needs cgo and the libpam headers |
| `make security` | Runs `gosec`, `govulncheck`, `mod-verify` and `trivy-fs` |
| `make ci` | Runs `lint`, `build`, `test` and `security` |
| `make integration-test` | Runs every integration target. Needs Docker |
| `make <backend>-test` | Runs the unit tests of one backend |
| `make <backend>-integration-test` | Runs the integration target of one backend |
| `make deps-latest` | Updates the direct `github.com/jeremyhahn` modules |
| `make clean` | Clears the Go build and test caches |
| `make release-alpha VERSION=vX.Y.Z-alpha` | Commits, tags and pushes a release from `main` |

`<backend>` is `ldap`, `oauth`, `otp`, `pam`, `pkcs11`, `radius`, `tacacs`,
`tpm2` or `yubikey`.

- `make test` and `make ci` do not run the tests of `pkg/api`,
  `pkg/internal/credential` or `test/ci`. Run them as shown below.
- `actionlint` needs the actionlint and shellcheck programs, and `trivy-fs`
  needs trivy. They fail when the program is missing.
- golangci-lint, gosec and govulncheck are skipped with a message when they are
  not installed. Read the output before you report a clean run.

## Test one package

```sh
make ldap-test                                 # unit tests of one backend
make -C pkg/ldap coverage                      # writes coverage.out and coverage.html
CGO_ENABLED=0 go test ./pkg/ldap/...           # the same tests without make
CGO_ENABLED=0 go test ./pkg/api/... ./pkg/internal/credential/... ./test/ci/...
CGO_ENABLED=0 go test -run TestName ./pkg/ldap # one test
```

The tests need locked memory. When the system refuses it, they fail with
`enclave.ErrLockedMemoryUnavailable`. See
[credential memory](docs/credential-memory/user.md).

## Credentials

- Passwords, PINs, codes, tokens, seeds and shared secrets are
  `enclave.ByteAccess` values from `github.com/jeremyhahn/go-enclave`.
- `Service.Login` owns the submitted credential and destroys it on every path.
- A backend's `Authenticate` borrows the credential. It does not destroy it.
- An authenticator owns the long-lived secret it was built with. `Close`
  destroys it. A constructor that fails destroys it too.
- Read plaintext only inside `WithBytes`. Do not keep, format or log the slice.
- Do not fall back to ordinary memory when locked memory is unavailable.
- Each place in `pkg/` that reads plaintext is listed in
  `test/ci/testdata/credential-residues.allow`. When you add one, add its line,
  and describe any copy that leaves the borrow in
  [residues](docs/credential-memory/residues.md). `go test ./test/ci/` checks
  the list.

The full contract is in
[credential-memory/engineering.md](docs/credential-memory/engineering.md).

## FIPS 140-3

go-auth needs no build tag for FIPS and is not itself certified.

- With `GODEBUG=fips140=only`, RADIUS, TACACS+ and the YubiCloud validator
  return `ErrFIPSUnsupported`. OTP refuses SHA-1, an unset algorithm and seeds
  under 14 bytes.
- With `fips140=on`, go-auth refuses nothing.
- Never replace a refused algorithm with another one silently.

See [fips/user.md](docs/fips/user.md) and
[fips/engineering.md](docs/fips/engineering.md).

## Changelog

Each pull request adds one fragment, `changelog.d/<issue>-<slug>.md`. Do not
edit `CHANGELOG.md`. The release step folds the fragments into it.

```markdown
### Fixed

- What changed for the user ([#123]).

[#123]: https://github.com/jeremyhahn/go-auth/issues/123
```

## Documentation

[docs/README.md](docs/README.md) is the index. Each feature folder has three
files:

- `user.md`: how to use it
- `architecture.md`: how it works
- `engineering.md`: how to change and test it

Change the documents in the same pull request as the code. When you add or
change an integration test, also update
[test/integration/COVERAGE.md](test/integration/COVERAGE.md).
