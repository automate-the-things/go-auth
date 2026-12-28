# Suggested Commands

`<module>` is one of: pam, radius, tacacs, ldap, pkcs11, yubikey, oauth, otp, tpm2.

## Build and format
- `make build` - Compile every package
- `make fmt` - Format the code

## Test
- `make <module>-test` - Unit tests of one backend
- `make test` - `make lint`, then the unit tests of every backend. It does not run `pkg/api`, `pkg/internal` or `test/ci`
- `CGO_ENABLED=0 go test ./pkg/api/ ./pkg/internal/... ./test/ci/` - The tests `make test` leaves out
- `make test-race` - All unit tests with the race detector, as CI runs them. Needs cgo and the libpam headers
- `make <module>-integration-test` - Integration tests of one backend. All but otp and yubikey need Docker
- `make integration-test` - Integration tests of every backend
- `make -C pkg/<module> coverage` - Coverage report of one backend

## Lint and security
- `make lint` - Format check, actionlint, `go vet` (without examples) and golangci-lint. Fails if actionlint or shellcheck is missing; skips golangci-lint if it is missing
- `make security` - gosec, govulncheck, `go mod verify` and trivy. Skips gosec or govulncheck if missing; fails if trivy is missing
- `make ci` - lint, build, test and security

## Clean
- `make clean` - Clear the Go build and test caches of the user, not only of this project
