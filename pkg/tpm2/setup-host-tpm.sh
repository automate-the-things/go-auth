#!/bin/bash
# Creates the persistent objects that the TPM integration tests use, in the host TPM.
# Run it as a user who can open /dev/tpmrm0: root or, on many distributions, a member of the 'tss' group.
# It passes no owner password, so it fails if the TPM has one.

set -e

echo "==> Host TPM Test Setup Script"
echo "This script will create a primary key in your TPM at persistent handle 0x81000000 and sealed test objects at persistent handles 0x81000001-0x81000004"
echo ""

# Check if TPM device exists
if [ ! -e "/dev/tpmrm0" ]; then
    echo "ERROR: TPM device /dev/tpmrm0 not found"
    exit 1
fi

# Check if we have tpm2-tools installed
if ! command -v tpm2_createprimary &> /dev/null; then
    echo "ERROR: tpm2-tools not installed. Please install: apt-get install tpm2-tools"
    exit 1
fi

# Warning prompt
echo "WARNING: This script will create persistent objects in your TPM."
echo "Any objects already at handles 0x81000000-0x81000004 will be removed, whatever created them."
read -p "Continue? (yes/no): " -r
echo
if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
    echo "Aborted."
    exit 0
fi

echo "==> Removing existing objects at handles 0x81000000-0x81000004 (if any)..."
for handle in 0x81000000 0x81000001 0x81000002 0x81000003 0x81000004; do
    if tpm2_getcap handles-persistent | grep -q "$handle"; then
        echo "  Removing existing handle $handle"
        tpm2_evictcontrol -C o -c "$handle" 2>/dev/null || true
    fi
done

echo "==> Creating primary key and persisting it..."
tpm2_createprimary -C o -g sha256 -G rsa -c /tmp/primary.ctx
tpm2_evictcontrol -C o -c /tmp/primary.ctx 0x81000000
tpm2_flushcontext -t
echo "  Primary key persisted to handle 0x81000000"

echo "==> Creating sealed objects for testing..."

# Handle 0x81000001: Sealed with the password that the tests treat as correct
echo "secret-data-123" | tpm2_create -C 0x81000000 \
    -g sha256 \
    -i- \
    -p "test-password-123" \
    -u /tmp/seal1.pub \
    -r /tmp/seal1.priv

tpm2_load -C 0x81000000 \
    -u /tmp/seal1.pub \
    -r /tmp/seal1.priv \
    -c /tmp/seal1.ctx

tpm2_evictcontrol -C o -c /tmp/seal1.ctx 0x81000001
tpm2_flushcontext -t
echo "  Created handle 0x81000001 with password 'test-password-123'"

# Handle 0x81000002: Sealed with different password
echo "secret-data-456" | tpm2_create -C 0x81000000 \
    -g sha256 \
    -i- \
    -p "different-password" \
    -u /tmp/seal2.pub \
    -r /tmp/seal2.priv

tpm2_load -C 0x81000000 \
    -u /tmp/seal2.pub \
    -r /tmp/seal2.priv \
    -c /tmp/seal2.ctx

tpm2_evictcontrol -C o -c /tmp/seal2.ctx 0x81000002
tpm2_flushcontext -t
echo "  Created handle 0x81000002 with password 'different-password'"

# Handle 0x81000003: Sealed with a password and a policy for the current value of PCR 7
tpm2_pcrread sha256:7 -o /tmp/pcr7.dat
tpm2_createpolicy --policy-pcr -l sha256:7 -f /tmp/pcr7.dat -L /tmp/pcr.policy

echo "pcr-sealed-data" | tpm2_create -C 0x81000000 \
    -g sha256 \
    -i- \
    -p "test-password-123" \
    -L /tmp/pcr.policy \
    -u /tmp/seal3.pub \
    -r /tmp/seal3.priv

tpm2_load -C 0x81000000 \
    -u /tmp/seal3.pub \
    -r /tmp/seal3.priv \
    -c /tmp/seal3.ctx

tpm2_evictcontrol -C o -c /tmp/seal3.ctx 0x81000003
tpm2_flushcontext -t
echo "  Created handle 0x81000003 with password 'test-password-123' and a PCR 7 policy"

# Handle 0x81000004: Sealed with a password; SHA-384 is the object's name algorithm
echo "sha384-data" | tpm2_create -C 0x81000000 \
    -g sha384 \
    -i- \
    -p "test-password-123" \
    -u /tmp/seal4.pub \
    -r /tmp/seal4.priv

tpm2_load -C 0x81000000 \
    -u /tmp/seal4.pub \
    -r /tmp/seal4.priv \
    -c /tmp/seal4.ctx

tpm2_evictcontrol -C o -c /tmp/seal4.ctx 0x81000004
tpm2_flushcontext -t
echo "  Created handle 0x81000004 with password 'test-password-123' and the SHA-384 name algorithm"

echo "==> Listing the persistent handles now in the TPM..."
tpm2_getcap handles-persistent

echo "==> Cleaning up temporary files..."
rm -f /tmp/primary.ctx /tmp/seal*.pub /tmp/seal*.priv /tmp/seal*.ctx /tmp/pcr7.dat /tmp/pcr.policy

echo ""
echo "==> Host TPM setup complete!"
echo "You can now run the integration tests from the repository root: go test -v -tags integration ./test/integration/tpm2"
