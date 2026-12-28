#!/bin/sh
# Install the pinned, checksum-verified cyclonedx-gomod, the generator
# scripts/sbom.sh runs.
#
#   usage: scripts/install-sbom-tool.sh <install-dir>
#
# The pattern is scripts/install-shellcheck.sh: a developer and CI run this one
# installer, the expected SHA-256 values are in this file and not fetched from
# where the bytes come from, and nothing downloaded runs before it is checked.
#
# To bump the tool, change PINNED_VERSION and all four hashes in one commit.
# Check the archive hashes against the release's checksums file.

set -eu

PINNED_VERSION=1.12.0

INSTALL_DIR=${1:-}
if [ -z "${INSTALL_DIR}" ]; then
	echo "usage: $0 <install-dir>" >&2
	exit 2
fi

for tool in curl tar gzip sha256sum install; do
	command -v "${tool}" > /dev/null 2>&1 || {
		echo "error: ${tool} is required and was not found" >&2
		exit 1
	}
done

# ARCHIVE_SHA256 is checked before the archive is opened. BIN_SHA256 is the
# binary inside it: it decides whether an installed copy is the pinned one,
# which the copy's own version output cannot prove.
OS=$(uname -s)
ARCH=$(uname -m)
case "${OS}:${ARCH}" in
	Linux:x86_64)
		ARCHIVE="cyclonedx-gomod_${PINNED_VERSION}_linux_amd64.tar.gz"
		ARCHIVE_SHA256=004b9f5cc595b797fb5423e2ae4c97bcf0f18c712ed2faee1640b09e5efd6d15
		BIN_SHA256=2238adac4b5e36926d388461e72ef1ae8caaf4ac11c221ac5fab4e76d7a29861
		;;
	Linux:aarch64 | Linux:arm64)
		ARCHIVE="cyclonedx-gomod_${PINNED_VERSION}_linux_arm64.tar.gz"
		ARCHIVE_SHA256=b6dd6424755e61c0f7fcd36074fbb78798a33c52f1bd35dd177ba62eccadf404
		BIN_SHA256=896bd0edde78aa87e80a228aa5612950bae1ebfb1889b54e89f234c11bd2675b
		;;
	*)
		echo "error: unsupported platform ${OS}/${ARCH}: add its archive name and hashes here" >&2
		exit 1
		;;
esac

# matches <sha256> <file>: whether the file has that hash.
matches() {
	printf '%s  %s\n' "$1" "$2" | sha256sum -c - > /dev/null 2>&1
}

TARGET="${INSTALL_DIR}/cyclonedx-gomod"
if [ -x "${TARGET}" ] && matches "${BIN_SHA256}" "${TARGET}"; then
	echo "cyclonedx-gomod ${PINNED_VERSION} is already installed at ${TARGET}"
	exit 0
fi

TMP=$(mktemp -d)
trap 'rm -rf "${TMP:?}"' EXIT
trap 'exit 1' INT TERM

curl -sSfL --retry 3 --proto '=https' --tlsv1.2 -o "${TMP:?}/${ARCHIVE}" \
	"https://github.com/CycloneDX/cyclonedx-gomod/releases/download/v${PINNED_VERSION}/${ARCHIVE}"
if ! matches "${ARCHIVE_SHA256}" "${TMP}/${ARCHIVE}"; then
	echo "error: ${ARCHIVE} does not match its pinned SHA-256: refusing to install" >&2
	exit 1
fi

tar -xzf "${TMP}/${ARCHIVE}" -C "${TMP:?}" cyclonedx-gomod
if ! matches "${BIN_SHA256}" "${TMP}/cyclonedx-gomod"; then
	echo "error: the extracted cyclonedx-gomod does not match its pinned SHA-256: refusing to install" >&2
	exit 1
fi

mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP}/cyclonedx-gomod" "${TARGET}"
echo "installed cyclonedx-gomod ${PINNED_VERSION} at ${TARGET}"
