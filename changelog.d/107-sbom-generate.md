### Added

- `make sbom VERSION=<v>` writes a CycloneDX JSON SBOM of the module to
  `build/release/go-auth-<v>.cdx.json`. It lists every module of the build
  list with its version and detected license, and fails when a license is not
  found. It needs `cyclonedx-gomod`, which `scripts/install-sbom-tool.sh`
  installs from a pinned, checksum-verified release archive ([#107]).

[#107]: https://github.com/jeremyhahn/go-auth/issues/107
