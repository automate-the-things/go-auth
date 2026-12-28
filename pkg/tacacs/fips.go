// FIPS activation gate.
//
// There is one build: FIPS is switched on at deployment with
// GODEBUG=fips140=only, and a backend with no approved algorithm then refuses
// to start with a typed error.
//
// This file is that gate, and it has the same shape as pkg/radius/fips.go
// because the reason is the same: there is no approved TACACS+. RFC 8907 §4.5
// obfuscates every packet body with an MD5 keystream, and it is the only body
// encoding the protocol defines for production use (its unencrypted flag is a
// test-only option RFC 8907 says must not be used in production). Without the gate a
// FIPS-activated deployment configured for TACACS+ starts happily and panics
// inside crypto/md5 on the first authentication — a runtime crash on a login
// path instead of a refusal at startup.

package tacacs

import (
	"crypto/md5" // #nosec G501 -- probes the primitive RFC 8907 §4.5 mandates; never used to protect anything
	"errors"
)

// ErrFIPSUnsupported reports that the process is running under Go's FIPS
// 140-only mode, in which the TACACS+ backend cannot operate at all.
//
// Every TACACS+ packet body is obfuscated with an MD5 keystream (RFC 8907
// §4.5), so there is no configuration or option that avoids the primitive. A
// caller that must authenticate under FIPS 140-3 uses a different backend; see
// docs/fips.md.
var ErrFIPSUnsupported = errors.New("tacacs: unavailable under FIPS 140-only mode: " +
	"RFC 8907 §4.5 obfuscates every packet body with an MD5 keystream, " +
	"which is not an approved primitive")

// fips140Only is this process's FIPS 140-only setting: whether the runtime
// refuses MD5. It is taken once, at package initialization, before any
// caller can enter crypto/fips140.WithoutEnforcement. The gate reads this value
// and does not follow a goroutine's enforcement state, so a caller inside
// WithoutEnforcement is refused as well.
//
// A probe on first use would cache what that caller's goroutine saw, and a
// first call inside WithoutEnforcement would switch the refusal off for the
// whole process. Probing in a new goroutine would not help, because goroutines
// started inside WithoutEnforcement inherit it.
var fips140Only = md5Unavailable()

// fips140OnlyActive reports fips140Only.
//
// It is a variable so that the tests can drive both branches without a second
// process; production code never assigns it.
var fips140OnlyActive = func() bool { return fips140Only }

// md5Unavailable computes one MD5 over a fixed non-secret input and reports
// whether the runtime refused.
//
// It executes the primitive rather than asking crypto/fips140, for the reasons
// pkg/radius/fips.go measures and records: Enabled() is true of every binary
// built with GOFIPS140 whether or not FIPS was activated, and the primitive is
// the condition this backend actually depends on, whatever set it. The probe
// mirrors the keystream's own use — a bare digest, not an HMAC — so it fails
// exactly when tacplus would.
func md5Unavailable() (unavailable bool) {
	defer func() {
		if recover() != nil {
			unavailable = true
		}
	}()

	h := md5.New() // #nosec G401 -- probe only; see above
	h.Write([]byte("go-auth fips probe"))
	h.Sum(nil)
	return false
}
