package yubikey

import (
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// withoutEnforcementChildKey marks the re-executed child of
// TestFIPSGateIgnoresWithoutEnforcement. Its value says what the child must
// find: "refuses" or "accepts".
const withoutEnforcementChildKey = "GO_AUTH_YUBIKEY_FIPS_WITHOUT_ENFORCEMENT_CHILD"

// TestFIPSGateIgnoresWithoutEnforcement is the regression test for a gate that
// probed on first use. The child makes the package's first gate call inside
// crypto/fips140.WithoutEnforcement, then calls again after leaving it. Under
// fips140=only both calls must be refused with ErrFIPSUnsupported: the gate
// holds the process's setting, taken at package initialization, whatever the
// calling goroutine's enforcement state. Under fips140=on neither is refused.
func TestFIPSGateIgnoresWithoutEnforcement(t *testing.T) {
	switch want := os.Getenv(withoutEnforcementChildKey); want {
	case "":
	case "refuses", "accepts":
		withoutEnforcementChild(t, want == "refuses")
		return
	default:
		t.Fatalf("%s = %q, want \"refuses\" or \"accepts\"", withoutEnforcementChildKey, want)
	}

	for _, tc := range []struct{ godebug, want string }{
		{"fips140=only", "refuses"},
		{"fips140=on", "accepts"},
	} {
		t.Run(tc.godebug, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSGateIgnoresWithoutEnforcement$", "-test.v", "-test.count=1")
			cmd.Env = append(envWithout(os.Environ(), "GODEBUG", withoutEnforcementChildKey),
				"GODEBUG="+tc.godebug,
				withoutEnforcementChildKey+"="+tc.want,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child under GODEBUG=%s failed: %v\n%s", tc.godebug, err, out)
			}
			if !strings.Contains(string(out), "PASS") {
				t.Fatalf("child did not pass:\n%s", out)
			}
		})
	}
}

// withoutEnforcementChild runs inside the re-executed process. Nothing in it
// calls the gate before the call inside WithoutEnforcement.
func withoutEnforcementChild(t *testing.T, refuses bool) {
	var inside error
	fips140.WithoutEnforcement(func() { inside = callFIPSGate(t) })
	after := callFIPSGate(t)

	for _, c := range []struct {
		when string
		err  error
	}{
		{"inside WithoutEnforcement", inside},
		{"after leaving it", after},
	} {
		switch {
		case refuses && !errors.Is(c.err, ErrFIPSUnsupported):
			t.Errorf("%s: NewAuthenticator with the default YubiCloud validator: err = %v, want ErrFIPSUnsupported", c.when, c.err)
		case !refuses && c.err != nil:
			t.Errorf("%s: NewAuthenticator with the default YubiCloud validator: err = %v, want nil", c.when, c.err)
		}
	}
}

// callFIPSGate makes one call that reaches this package's FIPS gate.
func callFIPSGate(t *testing.T) error {
	t.Helper()
	// A nil validator selects the package default, the YubiCloud validator.
	auth, err := NewAuthenticator(Config{ClientID: "id", APIKey: sealed(t, "a2V5")}, nil)
	closeIfBuilt(t, auth)
	return err
}

// closeIfBuilt closes an authenticator the gate let through.
func closeIfBuilt(t *testing.T, auth *Authenticator) {
	t.Helper()
	if auth == nil {
		return
	}
	if err := auth.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}
