# shellcheck shell=sh disable=SC2034  # sourced: every assignment is read by its includer
# tool-pins.sh — the one pin file (handbook devcontainer.md §2).
#
# Every tool version the Makefile and .github/workflows/ci.yml use, with the
# SHA-256 of each download. build/docker/devcontainer/Dockerfile sources it;
# the Makefile reads the same values (a later slice of #91). Plain
# assignments only, so `.` in sh and a `$(shell ...)` in make both read it.
#
# Each release-artifact pin is NAME_VERSION, NAME_URL_<ARCH> and
# NAME_SHA256_<ARCH> for ARCH in AMD64 and ARM64. A SHA-256 here was checked
# against the downloaded bytes and, where upstream publishes one, against its
# checksums file, in the change that set it. A version and its hashes move
# together, in one reviewed commit; test/ci/devcontainer_test.go refuses a
# download without a SHA-256.
#
# Go-module tools (gosec, govulncheck) are built from a release tag with the
# pinned Go; their bytes are verified by go.sum and the Go checksum database,
# so they carry no artifact SHA-256.
#
# Where the version comes from:
#   GO_VERSION              go.mod's go directive and ci.yml GO_VERSION
#   GOLANGCI_LINT_VERSION   Makefile GOLANGCI_LINT_VERSION
#   SHELLCHECK_VERSION      scripts/install-shellcheck.sh PINNED_VERSION
#   ACTIONLINT_VERSION      ci.yml installs @latest: the latest release, 2026-12-27
#   GOSEC_VERSION           ci.yml installs @latest: the latest release, 2026-12-27
#   GOVULNCHECK_VERSION     ci.yml installs @latest: the latest release, 2026-12-27
#   TRIVY_VERSION           ci.yml runs trivy's install.sh from main: the latest release, 2026-12-27
#   HYDRA_VERSION           pkg/oauth/Dockerfile (the OAuth integration suite)

GO_VERSION=1.27.5

GOLANGCI_LINT_VERSION=2.14.0
GOLANGCI_LINT_URL_AMD64="https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}/golangci-lint-${GOLANGCI_LINT_VERSION}-linux-amd64.tar.gz"
GOLANGCI_LINT_SHA256_AMD64=ab90aeb7b066f92a33415b638a50fe5344bbb75a0d32ad30cc248d88f81032ab
GOLANGCI_LINT_URL_ARM64="https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}/golangci-lint-${GOLANGCI_LINT_VERSION}-linux-arm64.tar.gz"
GOLANGCI_LINT_SHA256_ARM64=ee7ec5f3453d15ddf106fae5a4d6c71737712348a979d1fe9cd52ec7ea299bae

ACTIONLINT_VERSION=1.7.12
ACTIONLINT_URL_AMD64="https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz"
ACTIONLINT_SHA256_AMD64=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
ACTIONLINT_URL_ARM64="https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_arm64.tar.gz"
ACTIONLINT_SHA256_ARM64=325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6

SHELLCHECK_VERSION=0.10.0
SHELLCHECK_URL_AMD64="https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz"
SHELLCHECK_SHA256_AMD64=6c881ab0698e4e6ea235245f22832860544f17ba386442fe7e9d629f8cbedf87
SHELLCHECK_URL_ARM64="https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.aarch64.tar.xz"
SHELLCHECK_SHA256_ARM64=324a7e89de8fa2aed0d0c28f3dab59cf84c6d74264022c00c22af665ed1a09bb

TRIVY_VERSION=0.77.0
TRIVY_URL_AMD64="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
TRIVY_URL_ARM64="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz"
TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595

HYDRA_VERSION=2.2.0
# The sqlite builds: run-suite.sh starts hydra with DSN=memory, an in-memory
# SQLite database, and the other builds exit with "SQLite support was not
# built into the binary".
HYDRA_URL_AMD64="https://github.com/ory/hydra/releases/download/v${HYDRA_VERSION}/hydra_${HYDRA_VERSION}-linux_sqlite_64bit.tar.gz"
HYDRA_SHA256_AMD64=0fe0539fa452496ac5d98b558f93eb2dbb4cf43733da0b09f8f2bdb4445fc31e
HYDRA_URL_ARM64="https://github.com/ory/hydra/releases/download/v${HYDRA_VERSION}/hydra_${HYDRA_VERSION}-linux_sqlite_arm64.tar.gz"
HYDRA_SHA256_ARM64=c499ffdaae0f2ab85eff0567214734515b741a393bef89115c16018f4dc0560d

GOSEC_VERSION=v2.31.0
GOVULNCHECK_VERSION=v1.11.0
