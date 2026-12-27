### Added

- One toolchain image, `build/docker/devcontainer/Dockerfile`, with the
  stages `base` (Go 1.27.5 pinned by digest), `toolchain` and `integration`,
  and a hardened compose service for the integration image; every tool
  version and download SHA-256 lives in `scripts/tool-pins.sh` ([#91]).
  The Makefile and CI do not use the image yet.

[#91]: https://github.com/jeremyhahn/go-auth/issues/91
