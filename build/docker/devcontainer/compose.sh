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
# scripts/docker-build-integration.sh). It also refuses a secret file with more
# than one hard link, because another name for the same file may sit inside
# the checkout, where COPY would take it, and no path check can see that name.
# The link count and the content come from one open descriptor on the resolved
# path. Then it reads each file into its variable and runs compose. Either file
# may be left unset: its secret is then empty.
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
# a file inside the checkout or a file with a second name (a hard link).
secret() {
	local var=$1 f real links
	f=${!var:-}
	[ -n "$f" ] || return 0
	real=$(physical "$f")
	case "$real/" in
	"$context_dir"/*)
		refuse "$var ($f, $real) is inside the build context ($context_dir); COPY would put it into the image. Keep it outside the checkout."
		;;
	esac
	[ -f "$real" ] && [ -r "$real" ] || refuse "$var ($f) is not a readable file"
	exec 3<"$real"
	links=$(stat -L -c %h /dev/fd/3 2>/dev/null || stat -L -f %l /dev/fd/3) ||
		refuse "$var ($f): cannot read its link count"
	[ "$links" = 1 ] ||
		refuse "$var ($f, $real) has $links hard links; another name for it may be inside the build context ($context_dir), where COPY would put it into the image. Keep a copy of its own outside the checkout (cp, not ln)."
	cat <&3
	exec 3<&-
}

[ "$#" -gt 0 ] || {
	printf 'usage: %s <docker compose arguments...>\n' "$0" >&2
	exit 2
}

goproxy=$(secret DEVCONTAINER_GOPROXY_FILE)
gomodauth=$(secret MODULE_ENV_FILE)
DEVCONTAINER_GOPROXY=$goproxy DEVCONTAINER_GOMODAUTH=$gomodauth \
	exec "$DOCKER" compose -f "$here/compose.yaml" "$@"
