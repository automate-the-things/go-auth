package tpm2

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// subprocessEnvKey marks the re-executed child of TestFIPSActivation. Its value
// says what the child must find: childRefuses or childAccepts.
const (
	subprocessEnvKey = "GO_AUTH_TPM2_FIPS_CHILD"
	childRefuses     = "refuses"
	childAccepts     = "accepts"
)

// TestFIPSActivation re-executes this test binary under each GODEBUG=fips140
// mode, so the real probe and the real runtime are exercised in every test run,
// whatever mode the run itself is in. Only `only` activates the refusal: under
// `on` the runtime still permits SHA-1.
func TestFIPSActivation(t *testing.T) {
	switch want := os.Getenv(subprocessEnvKey); want {
	case "":
	case childRefuses, childAccepts:
		active := want == childRefuses
		if got := sha1Unavailable(); got != active {
			t.Fatalf("sha1Unavailable() = %v under GODEBUG=%s, want %v", got, os.Getenv("GODEBUG"), active)
		}
		assertHashAlgorithms(t, active)
		return
	default:
		t.Fatalf("%s = %q, want %q or %q", subprocessEnvKey, want, childRefuses, childAccepts)
	}

	for _, tc := range []struct{ godebug, want string }{
		{"fips140=only", childRefuses},
		{"fips140=on", childAccepts},
		{"fips140=off", childAccepts},
	} {
		t.Run(tc.godebug, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSActivation$", "-test.v", "-test.count=1")
			cmd.Env = append(envWithout(os.Environ(), "GODEBUG", subprocessEnvKey),
				"GODEBUG="+tc.godebug,
				subprocessEnvKey+"="+tc.want,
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

// TestHashAlgorithmsByFIPSMode drives both branches in this process by
// substituting the probe; TestFIPSActivation covers the real runtime.
func TestHashAlgorithmsByFIPSMode(t *testing.T) {
	t.Run("activated", func(t *testing.T) {
		setFIPSActive(t, true)
		assertHashAlgorithms(t, true)
	})
	t.Run("not activated", func(t *testing.T) {
		setFIPSActive(t, false)
		assertHashAlgorithms(t, false)
	})
}

// assertHashAlgorithms proves that SHA1 is refused only when FIPS is activated,
// and that every other accepted value, the empty one included, is accepted and
// kept as it is in both modes.
func assertHashAlgorithms(t *testing.T, active bool) {
	t.Helper()
	for _, algorithm := range []string{"", "SHA1", "SHA256", "SHA384", "SHA512"} {
		provider := &mockTPMProvider{}
		auth, err := NewAuthenticator(fipsTestConfig(algorithm), provider)

		if active && algorithm == "SHA1" {
			if !errors.Is(err, ErrFIPSUnsupported) {
				t.Errorf("HashAlgorithm %q: err = %v, want ErrFIPSUnsupported", algorithm, err)
			}
			if auth != nil {
				t.Errorf("HashAlgorithm %q: an authenticator was returned alongside the refusal", algorithm)
			}
		} else if err != nil {
			t.Errorf("HashAlgorithm %q: err = %v, want nil", algorithm, err)
		} else if auth.cfg.HashAlgorithm != algorithm {
			t.Errorf("HashAlgorithm %q: the authenticator holds %q", algorithm, auth.cfg.HashAlgorithm)
		}

		if provider.openCalled.Load() {
			t.Errorf("HashAlgorithm %q: NewAuthenticator called the provider", algorithm)
		}
	}
}

// TestFIPSRefusalPrecedence fixes where the refusal comes: after the other
// configuration checks and before the provider is looked at.
func TestFIPSRefusalPrecedence(t *testing.T) {
	setFIPSActive(t, true)

	restore := systemTPMProvider
	SetSystemTPMProvider(nil)
	t.Cleanup(func() { SetSystemTPMProvider(restore) })

	if _, err := NewAuthenticator(fipsTestConfig("SHA1"), nil); !errors.Is(err, ErrFIPSUnsupported) {
		t.Errorf("without a provider: err = %v, want ErrFIPSUnsupported", err)
	}

	cfg := fipsTestConfig("SHA1")
	cfg.DevicePath = ""
	if _, err := NewAuthenticator(cfg, nil); err == nil || errors.Is(err, ErrFIPSUnsupported) {
		t.Errorf("without a device path: err = %v, want the device path error", err)
	}
}

func fipsTestConfig(algorithm string) Config {
	return Config{
		DevicePath:    "/dev/tpmrm0",
		SealedHandle:  0x81000001,
		PCRSelection:  []int{7},
		HashAlgorithm: algorithm,
	}
}

// setFIPSActive substitutes the probe's answer for the duration of the test.
func setFIPSActive(t *testing.T, active bool) {
	t.Helper()
	restore := fips140OnlyActive
	fips140OnlyActive = func() bool { return active }
	t.Cleanup(func() { fips140OnlyActive = restore })
}

// envWithout returns env with every assignment of the named keys removed, so
// the child inherits the parent's environment except for what the test sets
// itself. A duplicate GODEBUG would leave which value wins up to the runtime.
func envWithout(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		drop := false
		for _, key := range keys {
			if strings.HasPrefix(kv, key+"=") {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}
