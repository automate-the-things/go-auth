// FIPS activation gate.
//
// There is one build: FIPS is switched on at deployment with
// GODEBUG=fips140=only, and a backend with no approved algorithm then refuses
// to start with a typed error.
//
// This file is that gate. It exists because there is no approved RADIUS: RFC
// 2865 authenticates every reply (§3) and hides the PAP password (§5.2) with
// MD5, RFC 2869 §5.14 signs EAP packets with HMAC-MD5, and RadSec (RFC 6614)
// only wraps the same packet in TLS. Without the gate a FIPS-activated
// deployment configured for RADIUS starts happily and panics inside crypto/md5
// or crypto/hmac on the first Access-Request — a runtime crash on a login path
// instead of a refusal at startup.
//
// It is the only FIPS mechanism in this package. There is no FIPS-only build:
// the one build contains RADIUS and refuses to run it when FIPS is activated.

package radius

import (
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- probes the primitive RFC 2869 §5.14 mandates; never used to protect anything
	"errors"
)

// ErrFIPSUnsupported reports that the process is running under Go's FIPS
// 140-only mode, in which the RADIUS backend cannot operate at all.
//
// RADIUS authenticates every reply with MD5 (RFC 2865 §3), hides the PAP
// password with MD5 (RFC 2865 §5.2) and signs EAP packets with HMAC-MD5 (RFC
// 2869 §5.14), so there is no configuration, transport or option that avoids
// the primitive — RadSec included. A caller that must authenticate under FIPS 140-3 uses a different
// backend; see docs/fips.md.
var ErrFIPSUnsupported = errors.New("radius: unavailable under FIPS 140-only mode: " +
	"RFC 2865 §3 authenticates every packet with MD5 and RFC 2869 §5.14 signs it with HMAC-MD5, " +
	"neither of which is an approved primitive")

// fips140Only is this process's FIPS 140-only setting: whether the runtime
// refuses HMAC-MD5. It is taken once, at package initialization, before any
// caller can enter crypto/fips140.WithoutEnforcement. The gate reads this value
// and does not follow a goroutine's enforcement state, so a caller inside
// WithoutEnforcement is refused as well.
//
// A probe on first use would cache what that caller's goroutine saw, and a
// first call inside WithoutEnforcement would switch the refusal off for the
// whole process. Probing in a new goroutine would not help, because goroutines
// started inside WithoutEnforcement inherit it.
var fips140Only = hmacMD5Unavailable()

// fips140OnlyActive reports fips140Only.
//
// It is a variable so that the tests can drive both branches without a second
// process; production code never assigns it.
var fips140OnlyActive = func() bool { return fips140Only }

// hmacMD5Unavailable computes one HMAC-MD5 over a fixed non-secret input and
// reports whether the runtime refused.
//
// The alternative — crypto/fips140.Enabled() — answers a different question and
// gives the wrong answer to this one. Measured on go1.26.6:
//
//	build              GODEBUG           Enabled()   HMAC-MD5
//	plain              (none)            false       ok
//	plain              fips140=on        true        ok
//	plain              fips140=only      true        panics
//	GOFIPS140=latest   (none)            true        ok
//	GOFIPS140=latest   fips140=on        true        ok
//	GOFIPS140=latest   fips140=only      true        panics
//
// Enabled() reports that the FIPS module is in use, which is true of
// every binary built with GOFIPS140 whether or not FIPS was activated.
// Gating on it would disable RADIUS in every deployment, including the ones
// entitled to it. Reading GODEBUG from the environment would miss a //go:debug
// directive compiled into the main package. Go 1.26's Enforced() does
// distinguish `only` from `on`, but it reports whether enforcement is on for
// the calling goroutine (WithoutEnforcement switches it off inside a callback)
// and says nothing about which primitives the runtime refuses. Executing the
// primitive is the signal that measures the condition the backend actually
// depends on, whatever set it.
//
// The key is 32 bytes deliberately: under fips140=only a shorter one panics
// first for its length, which would make the probe report the right answer for
// the wrong reason and hide a future change in what the runtime rejects.
func hmacMD5Unavailable() (unavailable bool) {
	defer func() {
		if recover() != nil {
			unavailable = true
		}
	}()

	mac := hmac.New(md5.New, make([]byte, 32))
	mac.Write([]byte("go-auth fips probe"))
	mac.Sum(nil)
	return false
}
