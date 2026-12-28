#!/bin/sh
# sbom.sh: write the CycloneDX JSON SBOM of this module.
#
#   usage: scripts/sbom.sh <version> <out-dir>
#
# Writes <out-dir>/go-auth-<version>.cdx.json for the checked-out commit, with
# every module of the build list (`go list -m all`), its licence and its scope:
# "required" if a shipped build uses the module, "excluded" if none does. It
# installs nothing: scripts/install-sbom-tool.sh installs the generator. The
# file appears only when it is complete. Module downloads go to the module
# cache, as in any build.
#
# The checks up to the tool lookup use shell builtins only, so they behave the
# same with a PATH that holds nothing else (the tests rely on it).

set -eu

fail() {
	printf 'sbom: %s\n' "$*" >&2
	exit 1
}

# valid_version <version>: vX.Y.Z or vX.Y.Z-alpha, no leading zeroes.
valid_version() {
	case "$1" in
	v*) ;;
	*) return 1 ;;
	esac
	rest=${1#v}
	rest=${rest%-alpha}.
	count=0
	while [ -n "$rest" ]; do
		number=${rest%%.*}
		rest=${rest#*.}
		case "$number" in
		'' | *[!0-9]* | 0?*) return 1 ;;
		esac
		count=$((count + 1))
	done
	[ "$count" -eq 3 ]
}

version=${1:-}
out_dir=${2:-}
valid_version "$version" ||
	fail "version '$version' is not of the form vX.Y.Z or vX.Y.Z-alpha"
[ -n "$out_dir" ] || fail "usage: scripts/sbom.sh <version> <out-dir>"
command -v cyclonedx-gomod >/dev/null 2>&1 ||
	fail "cyclonedx-gomod is not on PATH: install it with scripts/install-sbom-tool.sh \"\$(go env GOPATH)/bin\""
for tool in go jq base64 od; do
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is not on PATH"
done

tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
trap 'exit 1' INT TERM

# generate <module-dir> <out-file> [flag...]. The generator records an MD5 and
# a SHA-1 of its own binary, which panics under the GODEBUG=fips140=only of the
# CI FIPS job. That setting is for this module's code, so the generator runs
# without it.
generate() {
	dir=$1
	file=$2
	shift 2
	env -u GODEBUG cyclonedx-gomod mod "$@" -licenses -type library -short-purls \
		-json -output "$file" "$dir" 2>"${tmp:?}/generator.log" || {
		cat "$tmp/generator.log" >&2
		fail "cyclonedx-gomod failed for $dir"
	}
}

# list_shipped <cgo-enabled> <tags>: append the modules that provide a package
# to a non-test build of ./pkg/... with that setting. The caller's CGO_ENABLED
# and tags do not count. go list reads the import graph only: it needs no C
# compiler and no C header.
list_shipped() {
	CGO_ENABLED=$1 go list -deps -tags "$2" \
		-f '{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}' \
		./pkg/... >>"${tmp:?}/shipped" </dev/null ||
		fail "cannot list the packages of ./pkg/... (CGO_ENABLED=$1, tags '$2')"
}

# The default build ships with cgo on or off; the tags select code only with
# cgo on.
: >"${tmp:?}/shipped"
list_shipped 0 ''
list_shipped 1 ''
list_shipped 1 cgo
list_shipped 1 cgo,pkcs11

generate . "$tmp/base.json" -test

# The generator leaves out the modules it finds no import path to from this
# module. They are in the build list, so they are added here.
go list -m -json all >"${tmp:?}/list.json"
jq -r --slurpfile bom "$tmp/base.json" '
	select(.Main | not)
	| select([.Path, .Version] as $m
		| any($bom[0].components[]?; [.name, .version] == $m) | not)
	| if .Replace then error("\(.Path) is replaced: a release builds no replaced module") else . end
	| "\(.Path) \(.Version)"' "$tmp/list.json" >"${tmp:?}/missing"

: >"${tmp:?}/added.json"
while read -r path selected; do
	go mod download -json "$path@$selected" >"${tmp:?}/module.json" </dev/null ||
		fail "cannot download $path@$selected"
	src=$(jq -r .Dir "$tmp/module.json")
	sum=$(jq -r '.Sum | ltrimstr("h1:")' "$tmp/module.json" | base64 -d | od -An -v -tx1 | tr -d ' \n')
	[ "${#sum}" -eq 64 ] || fail "no SHA-256 for $path@$selected"

	# The generator reads a licence from the files at a module's root. A stub
	# module with those files and no import gives it without resolving the
	# dependencies of a module that is not built.
	stub="${tmp:?}/stub"
	rm -rf "${tmp:?}/stub"
	mkdir "${tmp:?}/stub"
	for file in "$src"/*; do
		case "$file" in
		*.go | */go.mod | */go.sum | */go.work | */go.work.sum) continue ;;
		esac
		[ ! -f "$file" ] || cp "$file" "$stub/"
	done
	printf 'module %s\n' "$path" >"${tmp:?}/stub/go.mod"
	printf 'package stub\n' >"${tmp:?}/stub/stub.go"
	generate "$stub" "$tmp/stub.json" </dev/null

	jq --arg version "$selected" --arg sum "$sum" '
		.metadata.component
		| .version = $version
		| .purl = "pkg:golang/\(.name)@\($version)"
		| ."bom-ref" = "\(.purl)?type=module"
		| .hashes = [{alg: "SHA-256", content: $sum}]' "$tmp/stub.json" >>"${tmp:?}/added.json"
done <"$tmp/missing"

# The generator reads the main module's version from git; the caller's version
# replaces it wherever the main component is named. The scope of every component
# comes from the shipped builds, not from the generator: "required" for a module
# they use, and "excluded", CycloneDX's word for a component that is not
# reachable at run time, for any other.
jq --arg version "$version" --slurpfile added "$tmp/added.json" \
	--rawfile shipped "$tmp/shipped" '
	.metadata.component."bom-ref" as $old
	| "pkg:golang/\(.metadata.component.name)@\($version)" as $purl
	| "\($purl)?type=module" as $ref
	| .metadata.component.version = $version
	| .metadata.component.purl = $purl
	| .metadata.component."bom-ref" = $ref
	| ($shipped | split("\n")) as $names
	| .components = ((.components // []) + $added | sort_by(.name)
		| map(.scope = if IN(.name; $names[]) then "required" else "excluded" end))
	| (.dependencies[]?.ref | select(. == $old)) = $ref
	| (.dependencies[]?.dependsOn[]? | select(. == $old)) = $ref' \
	"$tmp/base.json" >"${tmp:?}/sbom.json"

unlicensed=$(jq -r '
	.metadata.component, .components[]
	| select((.licenses // []) + (.evidence.licenses // []) == [])
	| .name' "$tmp/sbom.json")
[ -z "$unlicensed" ] || fail "no licence found for: $unlicensed"

name="go-auth-$version.cdx.json"
mkdir -p "$out_dir"
mv -f "$tmp/sbom.json" "${out_dir:?}/${name:?}"
printf 'wrote %s\n' "$out_dir/$name"
