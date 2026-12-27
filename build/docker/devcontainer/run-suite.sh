#!/usr/bin/env bash
# Run one test/integration suite inside the hardened integration service:
#
#   build/docker/devcontainer/compose.sh run --rm integration <suite>
#
# The service has a read-only root, no network but loopback, no capability and
# no-new-privileges, and runs as the non-root user dev. Every daemon a suite
# needs starts here, on loopback, with its state under /tmp (a tmpfs), and every
# secret it needs at run time is made here. A suite that cannot run under these
# controls is refused with the reason: no control is relaxed to make it pass.
#
# Exit status: 0 passed, 1 failed, 2 usage, 3 refused.
set -euo pipefail

SUITES="auth ldap oauth otp pam radius tacacs tpm2"
# RUN_SUITE_* exist only so test/ci can run this script with a fake go and
# fake daemons; the image sets none of them. None can make a suite pass: a
# test that cannot reach its module or device skips, and a skip fails the run.
SRC=${RUN_SUITE_SRC:-/src}
T=${RUN_SUITE_TMP:-/tmp}
# The image links /run/freeradius and /var/log/freeradius into this directory.
W=$T/go-auth-suite
SOFTHSM_MODULE=${RUN_SUITE_SOFTHSM_MODULE:-/usr/lib/softhsm/libsofthsm2.so}
TPM_DEVICE=${RUN_SUITE_TPM_DEVICE:-/dev/tpmrm0}
SUITE=""
declare -A PID_OF=()

usage() {
	printf 'usage: run-suite.sh <suite>\nsuites: %s\n' "$SUITES" >&2
	exit 2
}
refuse() {
	printf 'run-suite: REFUSED %s: %s\n' "$SUITE" "$*" >&2
	exit 3
}
die() {
	printf 'run-suite: FAILED %s: %s\n' "$SUITE" "$*" >&2
	exit 1
}

cleanup() {
	local p
	for p in "${PID_OF[@]}"; do
		kill "$p" 2>/dev/null || :
	done
	wait 2>/dev/null || :
}
trap cleanup EXIT

# start <name> <command...>: run a daemon in the background, its output in
# $W/<name>.log.
start() {
	local name=$1
	shift
	"$@" >"${W:?}/${name:?}.log" 2>&1 &
	PID_OF[$name]=$!
}

# wait_until <seconds> <name> <command...>: poll until the command succeeds;
# fail with the daemon's log when it exits or the time runs out.
wait_until() {
	local secs=$1 name=$2 i
	shift 2
	for ((i = 0; i < secs * 5; i++)); do
		if "$@" >/dev/null 2>&1; then
			return 0
		fi
		if ! kill -0 "${PID_OF[$name]}" 2>/dev/null; then
			tail -n 40 "${W:?}/${name:?}.log" >&2 || :
			die "$name exited before it was ready"
		fi
		sleep 0.2
	done
	tail -n 40 "${W:?}/${name:?}.log" >&2 || :
	die "$name was not ready within ${secs}s"
}

# run_go_test <cgo> <tags> [go test flags...]: run the suite. The run fails
# when go test fails, when no test ran, when no top-level test passed (every
# one skipped), and, for auth and tpm2, whose tests skip when their module or
# device is missing, when any test or subtest skipped.
run_go_test() {
	local cgo=$1 tags=$2 status=0
	shift 2
	cd "$SRC"
	CGO_ENABLED=$cgo go test -count=1 -v -tags "$tags" "$@" "./test/integration/$SUITE" 2>&1 |
		tee "${W:?}/go-test.log" || status=$?
	if [ "$status" -ne 0 ]; then
		die "go test exited $status"
	fi
	if grep -Eq '\[no test files\]|\[no tests to run\]' "${W:?}/go-test.log"; then
		die "no test ran"
	fi
	if ! grep -Eq '^--- PASS: ' "${W:?}/go-test.log"; then
		die "no top-level test ran and passed (every test was skipped): the run does not count"
	fi
	case $SUITE in
	auth | tpm2)
		if grep -Eq '^[[:space:]]*--- SKIP: ' "${W:?}/go-test.log"; then
			die "a test was skipped, so the $SUITE module or device was not reached: the run does not count"
		fi
		;;
	esac
	printf 'run-suite: PASSED %s\n' "$SUITE"
}

# need_softhsm: the auth and tpm2 suites skip their tests when the SoftHSM
# module is missing, so both fail here first, before any daemon starts.
need_softhsm() {
	[ -f "$SOFTHSM_MODULE" ] ||
		die "the SoftHSM module $SOFTHSM_MODULE is missing, so the $SUITE tests would skip"
}

suite_auth() {
	need_softhsm
	run_go_test 1 "integration pkcs11"
}
suite_ldap() { run_go_test 0 integration; }
suite_otp() { run_go_test 0 integration; }
suite_tacacs() { run_go_test 0 integration; }

# pam_unix, run as a user other than root, verifies a password in-process when
# it can read /etc/shadow, and otherwise through the setgid-shadow unix_chkpwd
# helper, which no-new-privileges keeps from gaining its group and which only
# checks the caller's own password. The image gives dev the shadow group, so
# the accounts the suite uses (made at build time) are readable.
suite_pam() {
	[ -f /etc/pam.d/go-auth-test ] || refuse "no PAM service go-auth-test: the image was not built from build/docker/devcontainer/Dockerfile"
	getent passwd pamuser expireduser otheruser lockeduser changeuser >/dev/null ||
		refuse "the accounts pamuser, expireduser, otheruser, lockeduser and changeuser are not all in the image"
	[ -r /etc/shadow ] ||
		refuse "/etc/shadow is not readable by $(id -un) (groups: $(id -Gn)); pam_unix cannot check another account's password without it, and unix_chkpwd gains no group under no-new-privileges"
	run_go_test 1 integration
}

# FreeRADIUS reads the configuration and the certificates the image made at
# build time and writes its run and log directories into the tmpfs.
suite_radius() {
	local f
	for f in ca.pem client.pem client.key; do
		[ -r "$SRC/pkg/radius/testdata/certs/$f" ] ||
			refuse "$SRC/pkg/radius/testdata/certs/$f is missing: the image issues the test certificates at build time"
	done
	mkdir -p "$W/freeradius/run" "$W/freeradius/log"
	start freeradius freeradius -f -l stdout -x
	wait_until 30 freeradius grep -q 'Ready to process requests' "${W:?}/freeradius.log"
	run_go_test 0 integration
}

# ORY Hydra in memory, with a system secret made for this run; the clients are
# the ones pkg/oauth/testdata/setup-hydra.sh creates.
suite_oauth() {
	SECRETS_SYSTEM="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
	export SECRETS_SYSTEM \
		DSN=memory \
		URLS_SELF_ISSUER=http://127.0.0.1:4444/ \
		URLS_CONSENT=http://127.0.0.1:3000/consent \
		URLS_LOGIN=http://127.0.0.1:3000/login \
		SERVE_PUBLIC_PORT=4444 \
		SERVE_ADMIN_PORT=4445 \
		LOG_LEVEL=error
	start hydra hydra serve all --dev
	unset SECRETS_SYSTEM
	wait_until 30 hydra curl -fsS http://127.0.0.1:4444/health/ready
	bash "$SRC/pkg/oauth/testdata/setup-hydra.sh" </dev/null
	# shellcheck source=/dev/null
	. /tmp/oauth-test-env.sh
	run_go_test 0 integration
}

# swtpm with its state in the tmpfs, provisioned with the objects the suite
# unseals (the steps of pkg/tpm2/Dockerfile), and exposed through a socat relay.
suite_tpm2() {
	need_softhsm
	# test/integration/tpm2 resets the lockout counter through this socket path.
	local sock=$T/swtpm-sock
	mkdir -p "$W/tpm-state"
	start swtpm swtpm socket --tpmstate dir="$W/tpm-state" --tpm2 \
		--server type=unixio,path="$sock" --ctrl type=unixio,path="$sock.ctrl" \
		--flags not-need-init,startup-clear --log level=0
	wait_until 10 swtpm test -S "$sock"
	export TPM2TOOLS_TCTI="swtpm:path=$sock"

	tpm2_createprimary -C o -g sha256 -G rsa -c "$W/primary.ctx" >/dev/null
	tpm2_evictcontrol -C o -c "$W/primary.ctx" 0x81000000 >/dev/null
	tpm2_flushcontext -t
	seal() { # <handle> <data> <password> <hash> [policy]
		local h=$1 data=$2 pw=$3 alg=$4 policy=${5:-}
		printf '%s\n' "$data" | tpm2_create -C 0x81000000 -g "$alg" -i- -p "$pw" \
			${policy:+-L "$policy"} -u "$W/seal.pub" -r "$W/seal.priv" >/dev/null
		tpm2_load -C 0x81000000 -u "$W/seal.pub" -r "$W/seal.priv" -c "$W/seal.ctx" >/dev/null
		tpm2_evictcontrol -C o -c "$W/seal.ctx" "$h" >/dev/null
		tpm2_flushcontext -t
	}
	seal 0x81000001 secret-data-123 test-password-123 sha256
	seal 0x81000002 secret-data-456 different-password sha256
	tpm2_pcrread sha256:7 -o "$W/pcr7.dat" >/dev/null
	tpm2_createpolicy --policy-pcr -l sha256:7 -f "$W/pcr7.dat" -L "$W/pcr.policy" >/dev/null
	seal 0x81000003 pcr-sealed-data test-password-123 sha256 "$W/pcr.policy"
	seal 0x81000004 sha384-data test-password-123 sha384
	tpm2_dictionarylockout -c -p "" 2>/dev/null || tpm2_dictionarylockout -c
	tpm2_getcap handles-persistent

	start socat socat "UNIX-LISTEN:$W/tpm-device.sock,fork" "UNIX-CONNECT:$sock"
	wait_until 10 socat test -S "$W/tpm-device.sock"
	if ! ln -s "$W/tpm-device.sock" "$TPM_DEVICE" 2>/dev/null; then
		refuse "the simulator started and was provisioned, but test/integration/tpm2 opens the fixed path $TPM_DEVICE, and its directory (mode $(stat -c %a "$(dirname -- "$TPM_DEVICE")" 2>/dev/null || echo unknown)) is not writable by $(id -un) (uid $(id -u)); in the service /dev is a root-owned tmpfs. The suite runs here once the test reads its device path from the environment."
	fi
	run_go_test 1 integration -timeout 120s
}

case "${1:-}" in
-h | --help | list)
	printf 'suites: %s\n' "$SUITES"
	exit 0
	;;
esac
[ "$#" -eq 1 ] || usage
case " $SUITES " in
*" $1 "*) SUITE=$1 ;;
*) usage ;;
esac
mkdir -p "$W"
"suite_$SUITE"
