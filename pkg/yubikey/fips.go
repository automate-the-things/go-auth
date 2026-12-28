// FIPS activation gate for the YubiCloud validator.
//
// There is one build: FIPS is switched on at deployment with
// GODEBUG=fips140=only, and a backend with no approved algorithm then refuses
// to start with a typed error.
//
// pkg/yubikey is the restrict case. Yubico Validation Protocol 2.0 signs every
// request and response with HMAC-SHA-1, which fips140=only refuses, so the
// YubiCloud validator (HTTPValidator) is disabled with ErrFIPSUnsupported. The
// rest of the package is untouched: an injected OTPValidator that speaks to an
// approved validation service keeps working. Without the gate a FIPS-activated
// deployment using the package default would construct cleanly and panic
// inside crypto/hmac on the first OTP. This mirrors pkg/radius/fips.go.

package yubikey

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- probes the primitive Yubico Validation Protocol 2.0 mandates; never used to protect anything
	"errors"
)

// ErrFIPSUnsupported reports that the process is running under Go's FIPS
// 140-only mode, in which the YubiCloud validator cannot operate.
//
// Yubico Validation Protocol 2.0 signs every request and response with
// HMAC-SHA-1 and the service accepts no other digest. NewAuthenticator returns
// it when the YubiCloud validator — explicitly or as the package default —
// would be used, and HTTPValidator.Validate returns it. A caller that must
// validate OTPs under FIPS 140-3 injects an OTPValidator for an approved
// service; see docs/fips.md.
var ErrFIPSUnsupported = errors.New("yubikey: YubiCloud validator unavailable under FIPS 140-only mode: " +
	"Yubico Validation Protocol 2.0 signs with HMAC-SHA-1, which is not an approved primitive")

// fips140Only is this process's FIPS 140-only setting: whether the runtime
// refuses HMAC-SHA-1. It is taken once, at package initialization, before any
// caller can enter crypto/fips140.WithoutEnforcement. The gate reads this value
// and does not follow a goroutine's enforcement state, so a caller inside
// WithoutEnforcement is refused as well.
//
// A probe on first use would cache what that caller's goroutine saw, and a
// first call inside WithoutEnforcement would switch the refusal off for the
// whole process. Probing in a new goroutine would not help, because goroutines
// started inside WithoutEnforcement inherit it.
var fips140Only = hmacSHA1Unavailable()

// fips140OnlyActive reports fips140Only.
//
// It is a variable so that the tests can drive both branches without a second
// process; production code never assigns it.
var fips140OnlyActive = func() bool { return fips140Only }

// hmacSHA1Unavailable computes one HMAC-SHA-1 over a fixed non-secret input and
// reports whether the runtime refused.
//
// It executes the primitive rather than asking crypto/fips140, for the reasons
// pkg/radius/fips.go measures and records. The key is 32 bytes so that a
// refusal is for the digest and not for a short key.
func hmacSHA1Unavailable() (unavailable bool) {
	defer func() {
		if recover() != nil {
			unavailable = true
		}
	}()

	mac := hmac.New(sha1.New, make([]byte, 32))
	mac.Write([]byte("go-auth fips probe"))
	mac.Sum(nil)
	return false
}

// refusedUnderFIPS reports whether validator is the YubiCloud validator and
// FIPS activation forbids it.
func refusedUnderFIPS(validator OTPValidator) bool {
	_, yubiCloud := validator.(*HTTPValidator)
	return yubiCloud && fips140OnlyActive()
}
