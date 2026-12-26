### Changed

- The integration suites also build with the tags in `GO_BUILD_TAGS` and in
  `GOFLAGS`, including those saved with `go env -w`. The docker images receive
  them when they run and add them to their own ([#79]).

[#79]: https://github.com/jeremyhahn/go-auth/issues/79
