# mk/go-tags.mk: GO_BUILD_TAGS for the root Makefile and every pkg/*/Makefile.
#
# GO_BUILD_TAGS adds build tags, separated by spaces or commas, to every target
# that builds, tests, vets, lints or scans Go: `make test GO_BUILD_TAGS='a b'`,
# from the root or inside a module directory. Unset, every command is what it
# was without this variable. The docker integration images are the exception:
# their go test command is baked into each pkg/*/Dockerfile and does not see it.
#
# Each Makefile puts the tags on its own commands and leaves GOFLAGS alone, so
# a GOFLAGS from the environment or the make command line still reaches go. An
# explicit -tags replaces the one in GOFLAGS, so any tags there are merged in.
#
# This file defines variables only; it must never define a target, because it
# is included above the first target of each Makefile.
GO_BUILD_TAGS ?=

go_tags_empty :=
go_tags_space := $(go_tags_empty) $(go_tags_empty)
go_tags_comma := ,
# $(call go_tags_join,a b,c) is a,b,c whatever mix of spaces and commas it gets.
go_tags_join = $(subst $(go_tags_space),$(go_tags_comma),$(strip $(subst $(go_tags_comma),$(go_tags_space),$(1))))
go_tags_goflags := $(patsubst -tags=%,%,$(lastword $(filter -tags=%,$(patsubst --tags=%,-tags=%,$(GOFLAGS)))))

GO_TAG_LIST := $(if $(call go_tags_join,$(GO_BUILD_TAGS)),$(call go_tags_join,$(go_tags_goflags) $(GO_BUILD_TAGS)))
# Each flag carries its own leading space, so an empty list adds nothing.
GO_TAGS_FLAG := $(if $(GO_TAG_LIST), -tags=$(GO_TAG_LIST))
LINT_TAGS_FLAG := $(if $(GO_TAG_LIST), --build-tags=$(GO_TAG_LIST))
# For the targets that already build with the integration tag.
INTEGRATION_TAGS := $(call go_tags_join,integration $(GO_TAG_LIST))
