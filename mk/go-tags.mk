# mk/go-tags.mk: GO_BUILD_TAGS for the root Makefile and every pkg/*/Makefile.
#
# GO_BUILD_TAGS adds build tags, separated by spaces or commas, to every target
# that builds, tests, vets, lints or scans Go: `make test GO_BUILD_TAGS='a b'`,
# from the root or inside a module directory. Unset, every command is what it
# was without this variable. The docker integration images get the tags when they
# run, as the environment variable GO_BUILD_TAGS, and the go test command in each
# pkg/*/Dockerfile adds them to its own.
#
# The integration targets also take the tags in GOFLAGS when GO_BUILD_TAGS is
# unset: go would drop them for the explicit -tags there, and an image never
# sees the caller's GOFLAGS.
#
# Each Makefile puts the tags on its own commands and leaves GOFLAGS alone, so
# a GOFLAGS from the environment or the make command line still reaches go. An
# explicit -tags replaces the one in GOFLAGS, so any tags there are merged in,
# also from a quoted entry: GOFLAGS="'-tags=base extra' -mod=readonly". So are
# tags saved with `go env -w GOFLAGS=...`, which go uses when GOFLAGS is empty.
#
# This file defines variables only; it must never define a target, because it
# is included above the first target of each Makefile.
GO_BUILD_TAGS ?=

go_tags_empty :=
go_tags_space := $(go_tags_empty) $(go_tags_empty)
go_tags_comma := ,
# $(call go_tags_join,a b,c) is a,b,c whatever mix of spaces and commas it gets.
go_tags_join = $(subst $(go_tags_space),$(go_tags_comma),$(strip $(subst $(go_tags_comma),$(go_tags_space),$(1))))
go_tags_tab := $(go_tags_empty)	$(go_tags_empty)
define go_tags_newline


endef

# $(call go_tags_split,GOFLAGS) is its entries as go reads them: a ' or " that
# starts an entry runs to the next one like it, nothing is escaped, and a quote
# inside an entry is an ordinary character. Spaces inside a quoted entry become
# commas, which separate tags just as well and keep each entry one make word.
#
# The text is cut into the marks s (space), q (') and d ("), and pieces of text
# that all start with =. go_tags_scan takes one at a time: $(1) is what is left,
# $(2) is empty between entries, u in an unquoted entry, or the quote mark that
# has to close this one, and $(3) is the result so far.
go_tags_char_q := '
go_tags_char_d := "
go_tags_blank = $(subst $(go_tags_newline),$(go_tags_space),$(subst $(go_tags_tab),$(go_tags_space),$(1)))
go_tags_marks = $(subst ",$(go_tags_space)d$(go_tags_space)=,$(subst ',$(go_tags_space)q$(go_tags_space)=,$(subst $(go_tags_space),$(go_tags_space)s$(go_tags_space)=,=$(go_tags_blank))))
go_tags_split = $(call go_tags_scan,$(go_tags_marks),,)
go_tags_scan = $(if $(1),$(call go_tags_scan,$(wordlist 2,$(words $(1)),$(1)),$(call go_tags_state,$(firstword $(1)),$(2)),$(3)$(call go_tags_text,$(firstword $(1)),$(2))),$(if $(filter q d,$(2)),$(error GOFLAGS has an unterminated $(go_tags_char_$(2)) quote),$(3)))
go_tags_state = $(if $(filter =%,$(1)),$(if $(filter-out =,$(1)),$(or $(2),u),$(2)),$(if $(filter s,$(1)),$(filter q d,$(2)),$(if $(2),$(filter-out $(1),$(2)),$(1))))
go_tags_text = $(if $(filter =%,$(1)),$(patsubst =%,%,$(1)),$(if $(filter s,$(1)),$(if $(filter q d,$(2)),$(go_tags_comma),$(go_tags_space)),$(if $(filter-out $(1),$(2)),$(go_tags_char_$(1)),$(go_tags_space))))
# GOFLAGS as go sees it: an empty one counts as unset, and go then reads its env
# file. Expanded only when GO_BUILD_TAGS is set or an integration target runs, so
# no other run starts go here.
go_tags_goflags_text = $(or $(GOFLAGS),$(shell GOFLAGS= $(GO) env GOFLAGS))
# The last -tags entry wins, as in go.
go_tags_goflags = $(patsubst -tags=%,%,$(lastword $(filter -tags=%,$(patsubst --tags=%,-tags=%,$(call go_tags_split,$(go_tags_goflags_text))))))

# $(call go_tags_quote,list) is the list as one shell word. A list of ordinary
# tags stays as it is; anything else is put in single quotes.
go_tags_plain := a b c d e f g h i j k l m n o p q r s t u v w x y z A B C D E F G H I J K L M N O P Q R S T U V W X Y Z 0 1 2 3 4 5 6 7 8 9 _ . $(go_tags_comma)
go_tags_odd = $(if $(1),$(call go_tags_odd,$(wordlist 2,$(words $(1)),$(1)),$(subst $(firstword $(1)),,$(2))),$(2))
go_tags_quote = $(if $(call go_tags_odd,$(go_tags_plain),$(1)),'$(subst ','\'',$(1))',$(1))

go_tags_merged = $(call go_tags_quote,$(call go_tags_join,$(go_tags_goflags) $(GO_BUILD_TAGS)))
GO_TAG_LIST := $(if $(call go_tags_join,$(GO_BUILD_TAGS)),$(go_tags_merged))
# Each flag carries its own leading space, so an empty list adds nothing.
GO_TAGS_FLAG := $(if $(GO_TAG_LIST), -tags=$(GO_TAG_LIST))
LINT_TAGS_FLAG := $(if $(GO_TAG_LIST), --build-tags=$(GO_TAG_LIST))
# The integration targets need the merged list in every case. These three stay
# recursive (=), so make asks go for it only when it runs one of those recipes.
go_tags_integration = $(or $(GO_TAG_LIST),$(go_tags_merged))
# For the targets that already build with the integration tag.
INTEGRATION_TAGS = $(call go_tags_join,integration $(go_tags_integration))
# For docker run: hands the list, comma separated, to an integration image. The
# list is one word; foreach names it, so it is worked out once.
INTEGRATION_ENV_FLAG = $(foreach list,$(go_tags_integration), -e GO_BUILD_TAGS=$(list))
