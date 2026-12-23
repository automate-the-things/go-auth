### Added

- `GO_BUILD_TAGS` (space or comma separated) adds build tags to every Makefile
  target that builds, tests, vets, lints or scans Go, from the root or inside a
  `pkg/` module, and works together with `GOFLAGS`, including quoted
  `-tags` entries there; the docker integration images keep their own tags ([#79]).

### Changed

- The review, automerge, CodeQL, failure-issue and pr-closed workflows are the
  handbook's current templates, and CI and CI Gate report on `merge_group`, so
  a merge queue can wait for them. The CodeQL workflow's analysis runs once the
  repository variable `CODEQL_ADVANCED` is `true`; until then it is skipped and
  GitHub's CodeQL default setup does the scanning ([#97]).
- CI runs are titled with their pull request, so closing one cancels its runs,
  and CI also runs the v5.13.0 code-review tests ([#97]).
- `scripts/install-shellcheck.sh` installs shellcheck 0.11.0 (was 0.10.0) ([#97]).

[#79]: https://github.com/jeremyhahn/go-auth/issues/79
[#97]: https://github.com/jeremyhahn/go-auth/issues/97
