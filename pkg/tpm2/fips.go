// FIPS activation gate.
//
// There is one build: FIPS is switched on at deployment with
// GODEBUG=fips140=only, and a configuration that needs a non-approved algorithm
// is then refused with a typed error.
//
// Only the SHA-1 PCR bank is refused. TPM 2.0 has SHA-2 banks as well, so the
// backend itself stays available. This package computes no digest over the bank:
// the TPM does, and the provider asks it to. The Go runtime therefore cannot
// refuse the bank by itself, and without this gate a login in a FIPS-activated
// process could rest on SHA-1 with nothing to say so.

package tpm2

import (
	"crypto/sha1" // #nosec G505 -- probes the digest of the SHA-1 PCR bank; never used to protect anything
	"errors"
	"fmt"
)

// ErrFIPSUnsupported reports that the process is running under Go's FIPS
// 140-only mode and Config.HashAlgorithm is "SHA1".
//
// SHA-1 is not an approved digest in that mode. Seal the object to a SHA-256,
// SHA-384 or SHA-512 PCR bank and name that bank instead; see docs/fips.md.
//
// NewAuthenticator returns it wrapped, so match it with errors.Is.
var ErrFIPSUnsupported = errors.New("tpm2: unavailable under FIPS 140-only mode")

// fips140Only is this process's FIPS 140-only setting: whether the runtime
// refuses SHA-1. It is taken once, at package initialization, before any
// caller can enter crypto/fips140.WithoutEnforcement. The gate reads this value
// and does not follow a goroutine's enforcement state, so a caller inside
// WithoutEnforcement is refused as well.
//
// A probe on first use would cache what that caller's goroutine saw, and a
// first call inside WithoutEnforcement would switch the refusal off for the
// whole process. Probing in a new goroutine would not help, because goroutines
// started inside WithoutEnforcement inherit it.
var fips140Only = sha1Unavailable()

// fips140OnlyActive reports fips140Only.
//
// It is a variable so that the tests can drive both branches without a second
// process; production code never assigns it.
var fips140OnlyActive = func() bool { return fips140Only }

// sha1Unavailable computes one SHA-1 over a fixed non-secret input and reports
// whether the runtime refused.
//
// It executes the primitive rather than asking crypto/fips140, for the reasons
// pkg/radius/fips.go measures and records: Enabled() is true of every binary
// built with GOFIPS140 whether or not FIPS was activated. The probe is a bare
// digest, not an HMAC, because that is what a PCR bank uses.
func sha1Unavailable() (unavailable bool) {
	defer func() {
		if recover() != nil {
			unavailable = true
		}
	}()

	h := sha1.New() // #nosec G401 -- probe only; see above
	h.Write([]byte("go-auth fips probe"))
	h.Sum(nil)
	return false
}

// checkFIPSSHA1Bank refuses the SHA-1 PCR bank under FIPS 140-only mode. It is
// a no-op otherwise. It never picks another bank: the object is sealed to the
// one its owner chose.
func checkFIPSSHA1Bank() error {
	if !fips140OnlyActive() {
		return nil
	}
	return fmt.Errorf("%w: SHA-1 is not an approved digest for a PCR bank; "+
		"seal the object to a SHA256, SHA384 or SHA512 bank and configure that", ErrFIPSUnsupported)
}
