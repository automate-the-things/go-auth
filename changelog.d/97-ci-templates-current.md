### Added

- `GO_BUILD_TAGS` (space or comma separated) adds build tags to every Makefile
  target that builds, tests, vets, lints or scans Go; the docker integration
  images keep their own tags ([#79]).

### Changed

- The review, automerge, CodeQL, failure-issue and pr-closed workflows are the
  handbook's current templates, and CI and CI Gate report on `merge_group`, so
  a merge queue can wait for them ([#97]).

[#79]: https://github.com/jeremyhahn/go-auth/issues/79
[#97]: https://github.com/jeremyhahn/go-auth/issues/97
