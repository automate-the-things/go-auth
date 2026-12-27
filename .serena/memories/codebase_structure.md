# Codebase Structure

```
go-auth/
├── pkg/
│   ├── api/                  # Service, Handler, one adapter per backend (all in api.go)
│   ├── internal/credential/  # Shared helpers to check, borrow and destroy credentials
│   ├── ldap/ oauth/ otp/ pam/ pkcs11/ radius/ tacacs/ tpm2/ yubikey/
│   │                         # One package and one Makefile per backend; unit tests beside the code
├── test/integration/         # Integration suites, build tag `integration` (see its COVERAGE.md)
├── test/ci/                  # Tests of the Makefile, workflows, examples, release and residue register
├── examples/                 # Runnable programs (see examples/README.md)
├── docs/                     # SPEC.md, and user, architecture and engineering pages per feature
├── changelog.d/              # One changelog fragment per change
├── scripts/  mk/             # CI tool checks, changelog assembly, release recipe
├── build/docker/devcontainer/ # Container that runs the integration suites
├── .github/workflows/        # CI
└── Makefile
```

The repository is one Go module.

## Where to look
- `pkg/api` types, adapters, errors and invariants: `docs/service-api/engineering.md`
- A backend's exported API, errors and tests: `docs/<feature>/engineering.md`; OAuth is in `docs/oauth.md`
- Index of all pages: `docs/README.md`

## Files with build constraints
- `pkg/pam/pam_default_cgo.go`: `cgo`
- `pkg/pkcs11/system_provider_pkcs11.go`: `pkcs11 && cgo`; `system_provider_stub.go` is used otherwise
- Some examples: `ignore`, so `go build ./...` skips them
