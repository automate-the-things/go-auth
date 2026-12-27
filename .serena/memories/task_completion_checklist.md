# Task Completion Checklist

1. `make fmt`, then `make build`.
2. `make <module>-test` for each backend you changed.
3. If you changed `pkg/api`, `pkg/internal`, the Makefile, a workflow, a script, an example or how a credential is handled, run the tests that `make test` leaves out (see `suggested_commands`).
4. `make test`: lint, then the unit tests of every backend.
5. `make <module>-integration-test` if you changed what a backend does. Most need Docker.
6. Update the feature's pages in `docs/`, and add `changelog.d/<issue>-<slug>.md` for a change users see.
