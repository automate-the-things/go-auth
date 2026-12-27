#!/usr/bin/env bash
# Call docker compose on the devcontainer service with the two build secrets:
#
#   DEVCONTAINER_GOPROXY_FILE=<file> MODULE_ENV_FILE=<file> \
#     build/docker/devcontainer/compose.sh build integration
#   build/docker/devcontainer/compose.sh run --rm integration <suite>
#
# compose.yaml takes the secrets only from the environment variables
# DEVCONTAINER_GOPROXY and DEVCONTAINER_GOMODAUTH, never from a file, because
# its build context is the checkout and `COPY . /src` would bake a secret file
# kept there into a layer. Compose cannot check a path, so this wrapper does:
# it refuses a secret file inside the checkout, with both paths resolved
# physically so that no symlink can hide the nesting (the rule of
# scripts/docker-build-integration.sh), then reads each file into its variable
# and runs compose. Either file may be left unset: its secret is then empty.
#
# Exit status: compose's, or 1 when a secret file is refused, 2 on usage.
set -euo pipefail

here=$(cd -P "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
context_dir=$(cd -P "$here/../../.." && pwd -P)
DOCKER=${DOCKER:-docker}

refuse() {
	printf 'devcontainer compose: %s\n' "$*" >&2
	exit 1
}

# physical <path>: the path with every symlink, of the file and of its
# directories, resolved.
physical() {
	local p=$1 t n=0
	while [ -L "$p" ]; do
		n=$((n + 1))
		[ "$n" -le 40 ] || refuse "$1: too many levels of symbolic links"
		t=$(readlink -- "$p")
		case $t in
		/*) p=$t ;;
		*) p=$(dirname -- "$p")/$t ;;
		esac
	done
	local d
	d=$(cd -P "$(dirname -- "$p")" 2>/dev/null && pwd -P) ||
		refuse "$1: its directory does not exist"
	printf '%s/%s\n' "${d%/}" "$(basename -- "$p")"
}

# secret <variable naming the file>: print the file's content, after refusing
# a file inside the checkout.
secret() {
	local var=$1 f real
	f=${!var:-}
	[ -n "$f" ] || return 0
	real=$(physical "$f")
	case "$real/" in
	"$context_dir"/*)
		refuse "$var ($f, $real) is inside the build context ($context_dir); COPY would put it into the image. Keep it outside the checkout."
		;;
	esac
	[ -f "$real" ] && [ -r "$real" ] || refuse "$var ($f) is not a readable file"
	cat -- "$real"
}

[ "$#" -gt 0 ] || {
	printf 'usage: %s <docker compose arguments...>\n' "$0" >&2
	exit 2
}

goproxy=$(secret DEVCONTAINER_GOPROXY_FILE)
gomodauth=$(secret MODULE_ENV_FILE)
DEVCONTAINER_GOPROXY=$goproxy DEVCONTAINER_GOMODAUTH=$gomodauth \
	exec "$DOCKER" compose -f "$here/compose.yaml" "$@"
