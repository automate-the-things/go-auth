//go:build integration

package tpm2_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	enclave "github.com/jeremyhahn/go-enclave"

	tpm2auth "github.com/jeremyhahn/go-auth/pkg/tpm2"
)

const (
	// devicePathEnv names the environment variable that sets the TPM device
	// path. The path is a character device or a Unix socket.
	devicePathEnv = "TPM2_DEVICE_PATH"

	// defaultDevicePath is used when devicePathEnv is unset or empty.
	defaultDevicePath = "/dev/tpmrm0"

	// tctiEnv names the environment variable that sets the transport of
	// tpm2-tools.
	tctiEnv = "TPM2TOOLS_TCTI"

	// resetScriptEnv names the environment variable that sets a script to run
	// in place of tpm2-tools to reset the lockout counter.
	resetScriptEnv = "TPM_LOCKOUT_RESET_SCRIPT"

	// Test handles for sealed objects created during Docker image build
	validHandle     = tpm2auth.Handle(0x81000001) // Sealed with correct password
	invalidHandle   = tpm2auth.Handle(0x81000002) // Sealed with different password
	pcrPolicyHandle = tpm2auth.Handle(0x81000003) // Sealed with PCR policy
	sha384Handle    = tpm2auth.Handle(0x81000004) // Sealed with SHA384 hash

	// Test passwords
	correctPassword = "test-password-123"
	wrongPassword   = "wrong-password"

	// PCR configuration
	testPCR = 7 // PCR 7 is typically used for secure boot
)

// tpmDevicePath is the TPM device path every test uses.
var tpmDevicePath, tpmDevicePathSet = devicePathFromEnv()

// devicePathFromEnv returns the TPM device path, and whether the environment
// set it.
func devicePathFromEnv() (path string, set bool) {
	if p := os.Getenv(devicePathEnv); p != "" {
		return p, true
	}
	return defaultDevicePath, false
}

// Global mutex to serialize all TPM access across all tests.
// TPM is a single physical resource that cannot handle concurrent operations.
var globalTPMMutex sync.Mutex

// Shared provider instance used by all tests to ensure proper serialization
var sharedProvider = &realTPMProvider{}

// tpmWithCloser wraps a transport.TPM and an io.Closer to implement transport.TPMCloser
type tpmWithCloser struct {
	transport.TPM
	closer io.Closer
}

func (t *tpmWithCloser) Close() error {
	if t.closer != nil {
		return t.closer.Close()
	}
	return nil
}

// realTPMProvider implements TPMProvider using the go-tpm library.
type realTPMProvider struct{}

func (p *realTPMProvider) Open(ctx context.Context, cfg tpm2auth.Config) (tpm2auth.TPMSession, error) {
	// Lock globally to prevent concurrent TPM access across all authenticators and tests
	globalTPMMutex.Lock()

	// Check if the device path is a Unix socket
	fileInfo, err := os.Stat(cfg.DevicePath)
	if err != nil {
		globalTPMMutex.Unlock()
		if os.IsNotExist(err) {
			return nil, tpm2auth.ErrTPMUnavailable
		}
		return nil, fmt.Errorf("failed to stat TPM device: %w", err)
	}

	var tpm transport.TPMCloser

	// If it's a Unix socket (used in Docker with socat), connect directly
	if fileInfo.Mode()&os.ModeSocket != 0 {
		conn, err := net.Dial("unix", cfg.DevicePath)
		if err != nil {
			globalTPMMutex.Unlock()
			return nil, fmt.Errorf("failed to connect to TPM socket: %w", err)
		}
		tpm = &tpmWithCloser{
			TPM:    transport.FromReadWriter(conn),
			closer: conn,
		}
	} else {
		// Otherwise, use OpenTPM for character devices
		tpm, err = transport.OpenTPM(cfg.DevicePath)
		if err != nil {
			globalTPMMutex.Unlock()
			if os.IsNotExist(err) {
				return nil, tpm2auth.ErrTPMUnavailable
			}
			return nil, fmt.Errorf("failed to open TPM device: %w", err)
		}
	}

	return &realTPMSession{
		tpm:           tpm,
		cfg:           cfg,
		hashAlgorithm: parseHashAlgorithm(cfg.HashAlgorithm),
	}, nil
}

// realTPMSession implements TPMSession using go-tpm.
type realTPMSession struct {
	tpm           transport.TPMCloser
	cfg           tpm2auth.Config
	hashAlgorithm tpm2.TPMAlgID
}

// Unseal borrows the authorization value and returns the unsealed data in an
// enclave the caller owns. go-tpm hands back the response in an ordinary
// buffer; it is moved into locked memory the moment it arrives, and
// enclave.NewMemory wipes that buffer.
func (s *realTPMSession) Unseal(ctx context.Context, handle tpm2auth.Handle, password enclave.ByteAccess) (enclave.ByteAccess, error) {
	// Create TPM handle
	tpmHandle := tpm2.TPMHandle(handle)

	// First, read the object's public area to get its Name and check if it has a policy
	readPub := tpm2.ReadPublic{
		ObjectHandle: tpmHandle,
	}

	readPubResp, err := readPub.Execute(s.tpm)
	if err != nil {
		return nil, mapTPMError(err)
	}

	// Extract the TPMTPublic structure to check for authorization policy
	pubArea, err := readPubResp.OutPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("failed to read public area contents: %w", err)
	}

	// Check if the object has an authorization policy (authPolicy field is non-empty)
	hasPolicy := len(pubArea.AuthPolicy.Buffer) > 0

	var unsealed []byte
	if hasPolicy {
		// Object has a policy - use policy session for authorization
		unsealed, err = s.unsealWithPCRPolicy(tpmHandle, readPubResp.Name)
	} else {
		// No policy - use simple password authorization
		unsealed, err = s.unsealWithPassword(tpmHandle, readPubResp.Name, password)
	}
	if err != nil {
		return nil, err
	}
	return enclave.NewMemory(unsealed)
}

// unsealWithPassword unseals an object using password authorization.
// The password is borrowed from its enclave for the length of the command:
// go-tpm reads it while marshaling the authorization area.
func (s *realTPMSession) unsealWithPassword(tpmHandle tpm2.TPMHandle, name tpm2.TPM2BName, password enclave.ByteAccess) ([]byte, error) {
	var out []byte
	err := password.WithBytes(func(value []byte) error {
		unsealCmd := tpm2.Unseal{
			ItemHandle: tpm2.AuthHandle{
				Handle: tpmHandle,
				Name:   name,
				Auth:   tpm2.PasswordAuth(value),
			},
		}

		rsp, err := unsealCmd.Execute(s.tpm)
		if err != nil {
			return mapTPMError(err)
		}
		out = rsp.OutData.Buffer
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// unsealWithPCRPolicy unseals an object that has a PCR policy.
func (s *realTPMSession) unsealWithPCRPolicy(tpmHandle tpm2.TPMHandle, name tpm2.TPM2BName) ([]byte, error) {
	// Start a real policy session (not a trial session)
	// Don't pass tpm2.Trial() - that's only for policy calculation, not actual authorization
	sess, cleanup, err := tpm2.PolicySession(s.tpm, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		return nil, fmt.Errorf("failed to create policy session: %w", err)
	}
	defer cleanup()

	// Build PCR selection from config
	pcrSelection := tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      s.hashAlgorithm,
				PCRSelect: buildPCRSelect(s.cfg.PCRSelection),
			},
		},
	}

	// Apply the PCR policy to the session
	_, err = tpm2.PolicyPCR{
		PolicySession: sess.Handle(),
		Pcrs:          pcrSelection,
	}.Execute(s.tpm)
	if err != nil {
		return nil, mapTPMError(err)
	}

	// Now unseal using the policy session
	unsealCmd := tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{
			Handle: tpmHandle,
			Name:   name,
			Auth:   sess,
		},
	}

	rsp, err := unsealCmd.Execute(s.tpm)
	if err != nil {
		return nil, mapTPMError(err)
	}

	return rsp.OutData.Buffer, nil
}

// buildPCRSelect creates a PCR selection bitmask from a list of PCR indices.
func buildPCRSelect(pcrs []int) []byte {
	// PCRSelect is a byte array where each bit represents a PCR
	// TPM 2.0 supports up to 24 PCRs (3 bytes)
	pcrSelect := make([]byte, 3)
	for _, pcr := range pcrs {
		if pcr >= 0 && pcr < 24 {
			byteIndex := pcr / 8
			bitIndex := uint(pcr % 8)
			pcrSelect[byteIndex] |= 1 << bitIndex
		}
	}
	return pcrSelect
}

func (s *realTPMSession) Close(ctx context.Context) error {
	// Unlock the global mutex when closing the session
	defer globalTPMMutex.Unlock()

	if s.tpm != nil {
		return s.tpm.Close()
	}
	return nil
}

// parseHashAlgorithm converts string hash algorithm to TPM algorithm ID.
func parseHashAlgorithm(alg string) tpm2.TPMAlgID {
	switch alg {
	case "SHA1":
		return tpm2.TPMAlgSHA1
	case "SHA256", "":
		return tpm2.TPMAlgSHA256
	case "SHA384":
		return tpm2.TPMAlgSHA384
	case "SHA512":
		return tpm2.TPMAlgSHA512
	default:
		return tpm2.TPMAlgSHA256
	}
}

// mapTPMError maps go-tpm errors to our authentication errors.
func mapTPMError(err error) error {
	if err == nil {
		return nil
	}

	errStr := err.Error()

	// Check for authorization failures (wrong password)
	// TPM error code 0x98e is TPM_RC_BAD_AUTH
	if containsAny(errStr, "auth", "authorization", "0x98e", "bad auth") {
		return tpm2auth.ErrInvalidPassword
	}

	// Check for PCR policy failures
	// TPM error code 0x1d is TPM_RC_POLICY_FAIL
	if containsAny(errStr, "pcr", "policy", "0x1d", "policy fail") {
		return tpm2auth.ErrPCRMismatch
	}

	// Check for invalid handle
	// TPM error code 0x18b is TPM_RC_HANDLE
	if containsAny(errStr, "handle", "0x18b", "invalid handle") {
		return tpm2auth.ErrInvalidHandle
	}

	// Return original error wrapped
	return fmt.Errorf("tpm2: unseal failed: %w", err)
}

// containsAny checks if a string contains any of the substrings (case-insensitive).
func containsAny(s string, substrs ...string) bool {
	sLower := toLower(s)
	for _, substr := range substrs {
		substrLower := toLower(substr)
		if contains(sLower, substrLower) {
			return true
		}
	}
	return false
}

// toLower converts a string to lowercase.
func toLower(s string) string {
	result := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		result[i] = c
	}
	return string(result)
}

// contains checks if s contains substr.
func contains(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(s) < len(substr) {
		return false
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			if s[i+j] != substr[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// testContext creates a context with a reasonable timeout for TPM operations.
func testContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 10*time.Second)
}

// checkDevicePath reports whether a test must skip because the default device
// is absent. A path the environment set must exist: its absence is an error.
func checkDevicePath(path string, set bool) (skip bool, err error) {
	_, err = os.Stat(path)
	switch {
	case err == nil:
		return false, nil
	case set:
		return false, fmt.Errorf("%s is set, but its path cannot be used: %w", devicePathEnv, err)
	default:
		return os.IsNotExist(err), nil
	}
}

// skipIfTPMUnavailable skips the test if the default TPM device is absent, and
// fails it if the path set in the environment is.
func skipIfTPMUnavailable(tb testing.TB) {
	tb.Helper()
	skip, err := checkDevicePath(tpmDevicePath, tpmDevicePathSet)
	if err != nil {
		tb.Fatal(err)
	}
	if skip {
		tb.Skipf("TPM device not available at %s", tpmDevicePath)
	}
}

// resetTPMLockout resets the TPM dictionary attack lockout counter.
// This is called after tests that intentionally cause authentication failures
// to prevent lockout from affecting subsequent tests.
//
// TPM dictionary attack protection triggers after 3 failed auth attempts and
// locks out ALL authentications (even correct ones) for 1000 seconds.
// The lockout state persists in NV storage across TPM restarts.
func resetTPMLockout(t *testing.T) {
	t.Helper()
	t.Log("Resetting TPM dictionary attack lockout counter...")
	if err := resetLockoutAt(t.Logf, tpmDevicePath, tpmDevicePathSet); err != nil {
		t.Errorf("Could not reset TPM lockout counter: %v", err)
	}
}

// resetLockoutAt resets the lockout counter of the TPM at devicePath; set
// reports whether TPM2_DEVICE_PATH named it. It returns an error when it cannot
// tell which transport reaches that TPM, and logs a failed reset as a warning.
func resetLockoutAt(logf func(format string, args ...any), devicePath string, set bool) error {
	tcti, err := lockoutResetTCTI(devicePath)
	if err != nil {
		return err
	}

	// The image's helper script resets the simulator at its own fixed socket and
	// ignores the transport it is given, so it runs only for the image's relay.
	if resetScript := os.Getenv(resetScriptEnv); resetScript != "" && (!set || isImageRelay(devicePath)) {
		logf("Using reset script: %s", resetScript)
		cmd := exec.Command(resetScript)
		cmd.Env = append(os.Environ(), tctiEnv+"="+tcti)
		output, err := cmd.CombinedOutput()
		if err != nil {
			logf("Warning: Could not reset TPM lockout via script %s: %v\nOutput: %s", resetScript, err, string(output))
		} else {
			logf("Successfully reset lockout via helper script")
		}
		return nil
	}

	cmd := exec.Command("tpm2_dictionarylockout", "-c")
	cmd.Env = append(os.Environ(), tctiEnv+"="+tcti)
	output, err := cmd.CombinedOutput()
	if err != nil {
		logf("Warning: Could not reset TPM lockout counter via %s: %v\nOutput: %s", tcti, err, string(output))
		return nil
	}
	logf("Successfully reset lockout via %s", tcti)
	return nil
}

// imageRelayPaths are the paths of the socat relay that pkg/tpm2/Dockerfile
// puts in front of its simulator: the socket and its link in /dev.
var imageRelayPaths = []string{defaultDevicePath, "/tmp/tpm-device.sock"}

// isImageRelay reports whether devicePath is the relay of pkg/tpm2/Dockerfile.
func isImageRelay(devicePath string) bool {
	return slices.Contains(imageRelayPaths, filepath.Clean(devicePath))
}

// lockoutResetTCTI returns the tpm2-tools transport that reaches the TPM at
// devicePath. A character device is its own transport. A Unix socket is a relay
// that does not say which simulator is behind it, so the environment must name
// that simulator in TPM2TOOLS_TCTI.
func lockoutResetTCTI(devicePath string) (string, error) {
	fileInfo, err := os.Stat(devicePath)
	if err != nil {
		return "", err
	}
	if fileInfo.Mode()&os.ModeSocket == 0 {
		return "device:" + devicePath, nil
	}
	if tcti := os.Getenv(tctiEnv); tcti != "" {
		return tcti, nil
	}
	return "", fmt.Errorf("%s is a Unix socket: set %s to the simulator behind it", devicePath, tctiEnv)
}

func TestMain(m *testing.M) {
	// Set the real TPM provider for integration tests
	tpm2auth.SetSystemTPMProvider(sharedProvider)
	os.Exit(m.Run())
}

// TestDevicePathFromEnv verifies the default path and the override. It needs no TPM.
func TestDevicePathFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
		set               bool
	}{
		{name: "empty", want: "/dev/tpmrm0"},
		{name: "set", value: "/tmp/tpm.sock", want: "/tmp/tpm.sock", set: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(devicePathEnv, tc.value)
			if got, set := devicePathFromEnv(); got != tc.want || set != tc.set {
				t.Errorf("got %q, %t, want %q, %t", got, set, tc.want, tc.set)
			}
		})
	}
	t.Run("unset", func(t *testing.T) {
		t.Setenv(devicePathEnv, "") // restores the variable after the test
		if err := os.Unsetenv(devicePathEnv); err != nil {
			t.Fatal(err)
		}
		if got, set := devicePathFromEnv(); got != "/dev/tpmrm0" || set {
			t.Errorf("got %q, %t, want /dev/tpmrm0, false", got, set)
		}
	})
}

// TestCheckDevicePath verifies that only an absent default path skips. It
// needs no TPM.
func TestCheckDevicePath(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		name, path         string
		set, skip, wantErr bool
	}{
		{name: "default missing", path: missing, skip: true},
		{name: "set but missing", path: missing, set: true, wantErr: true},
		{name: "default present", path: dir},
		{name: "set and present", path: dir, set: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			skip, err := checkDevicePath(tc.path, tc.set)
			if skip != tc.skip || (err != nil) != tc.wantErr {
				t.Errorf("got skip %t, error %v, want skip %t, error %t", skip, err, tc.skip, tc.wantErr)
			}
		})
	}
}

// TestLockoutResetTransport verifies that the reset command receives the
// transport of the TPM under test, with two simulators present. It needs no TPM.
func TestLockoutResetTransport(t *testing.T) {
	// Short, because a unix socket path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "lr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	simA, simB := filepath.Join(dir, "a-sock"), filepath.Join(dir, "b-sock")
	relay := filepath.Join(dir, "relay.sock")
	for _, p := range []string{simA, simB, relay} {
		l, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	device := filepath.Join(dir, "device")
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The fake command and the fake script record the transport they were given.
	received := filepath.Join(dir, "received")
	fake := "#!/bin/sh\nprintf '%s %s' \"$TPM2TOOLS_TCTI\" \"$*\" >\"$FAKE_RECEIVED\"\n"
	if err := os.WriteFile(filepath.Join(dir, "tpm2_dictionarylockout"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "reset-script")
	fakeScript := "#!/bin/sh\nprintf 'script %s' \"$TPM2TOOLS_TCTI\" >\"$FAKE_RECEIVED\"\n"
	if err := os.WriteFile(script, []byte(fakeScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_RECEIVED", received)

	for _, tc := range []struct {
		name, path, tcti, script, want string
		set                            bool
	}{
		{name: "relay of the first simulator", path: relay, set: true, tcti: "swtpm:path=" + simA, want: "swtpm:path=" + simA + " -c"},
		{name: "relay of the second simulator", path: relay, set: true, tcti: "swtpm:path=" + simB, want: "swtpm:path=" + simB + " -c"},
		{name: "device ignores a simulator transport", path: device, set: true, tcti: "swtpm:path=" + simA, want: "device:" + device + " -c"},
		{name: "script set and a relay of the second simulator", path: relay, set: true, script: script,
			tcti: "swtpm:path=" + simB, want: "swtpm:path=" + simB + " -c"},
		{name: "script set and the default device path", path: relay, set: false, script: script,
			tcti: "swtpm:path=" + simB, want: "script swtpm:path=" + simB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tctiEnv, tc.tcti)
			t.Setenv(resetScriptEnv, tc.script)
			_ = os.Remove(received)
			if err := resetLockoutAt(t.Logf, tc.path, tc.set); err != nil {
				t.Fatalf("reset: %v", err)
			}
			got, err := os.ReadFile(received)
			if err != nil {
				t.Fatalf("the reset command did not run: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("reset command got %q, want %q", got, tc.want)
			}
		})
	}
	for _, script := range []string{"", script} {
		t.Run(fmt.Sprintf("relay without a transport is refused, script %q", script), func(t *testing.T) {
			t.Setenv(tctiEnv, "")
			t.Setenv(resetScriptEnv, script)
			_ = os.Remove(received)
			if err := resetLockoutAt(t.Logf, relay, true); err == nil {
				t.Error("got no error, want one")
			}
			if _, err := os.Stat(received); err == nil {
				t.Error("a reset ran without a transport")
			}
		})
	}
}

// TestAuthenticateSuccess verifies successful unsealing with correct password.
func TestAuthenticateSuccess(t *testing.T) {
	skipIfTPMUnavailable(t)

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  validHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	ctx, cancel := testContext(t)
	defer cancel()

	err = auth.Authenticate(ctx, sealed(t, correctPassword))
	if err != nil {
		t.Fatalf("expected successful authentication, got error: %v", err)
	}
}

// TestAuthenticateFailureWrongPassword verifies authentication fails with incorrect password.
func TestAuthenticateFailureWrongPassword(t *testing.T) {
	skipIfTPMUnavailable(t)
	defer resetTPMLockout(t) // Reset lockout after this test causes auth failure

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  validHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	ctx, cancel := testContext(t)
	defer cancel()

	err = auth.Authenticate(ctx, sealed(t, wrongPassword))
	if err == nil {
		t.Fatal("expected authentication failure with wrong password")
	}
	if !errors.Is(err, tpm2auth.ErrInvalidPassword) {
		t.Errorf("expected ErrInvalidPassword, got: %v", err)
	}
}

// TestAuthenticateDifferentPasswords verifies the TPM distinguishes between sealed objects.
func TestAuthenticateDifferentPasswords(t *testing.T) {
	skipIfTPMUnavailable(t)
	defer resetTPMLockout(t) // Reset lockout after this test causes auth failures

	tests := []struct {
		name     string
		handle   tpm2auth.Handle
		password string
		wantErr  error
	}{
		{
			name:     "correct password for validHandle",
			handle:   validHandle,
			password: correctPassword,
			wantErr:  nil,
		},
		{
			name:     "wrong password for validHandle",
			handle:   validHandle,
			password: wrongPassword,
			wantErr:  tpm2auth.ErrInvalidPassword,
		},
		{
			name:     "correct password on wrong handle",
			handle:   invalidHandle,
			password: correctPassword,
			wantErr:  tpm2auth.ErrInvalidPassword,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tpm2auth.Config{
				DevicePath:    tpmDevicePath,
				SealedHandle:  tt.handle,
				PCRSelection:  []int{testPCR},
				HashAlgorithm: "SHA256",
			}

			auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
			if err != nil {
				t.Fatalf("failed to create authenticator: %v", err)
			}

			ctx, cancel := testContext(t)
			defer cancel()

			err = auth.Authenticate(ctx, sealed(t, tt.password))
			if tt.wantErr == nil {
				if err != nil {
					t.Errorf("expected success, got error: %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("expected error %v, got nil", tt.wantErr)
				} else if !errors.Is(err, tt.wantErr) {
					t.Errorf("expected error %v, got: %v", tt.wantErr, err)
				}
			}
		})
	}
}

// TestAuthenticatePCRPolicy verifies PCR policy validation.
// Note: The sealed object was created with PCR 7 in its current state,
// so unsealing should succeed as long as PCR 7 hasn't been modified.
func TestAuthenticatePCRPolicy(t *testing.T) {
	skipIfTPMUnavailable(t)

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  pcrPolicyHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	ctx, cancel := testContext(t)
	defer cancel()

	// Should succeed when PCRs match the sealed policy
	// Note: password parameter is ignored for policy-based objects
	err = auth.Authenticate(ctx, sealed(t, correctPassword))
	if err != nil {
		t.Errorf("expected successful authentication with matching PCRs, got error: %v", err)
	}
}

// TestAuthenticateMultiplePCRs verifies unsealing with multiple PCR selections.
func TestAuthenticateMultiplePCRs(t *testing.T) {
	skipIfTPMUnavailable(t)
	defer resetTPMLockout(t) // Reset lockout after this test causes auth failure

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  pcrPolicyHandle,
		PCRSelection:  []int{0, 1, 7}, // Multiple PCRs
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	ctx, cancel := testContext(t)
	defer cancel()

	err = auth.Authenticate(ctx, sealed(t, correctPassword))
	// This test should fail because the object was sealed with only PCR 7,
	// but we're trying to validate with PCRs 0, 1, and 7
	if err == nil {
		t.Error("expected authentication failure with mismatched PCR selection")
	} else if !errors.Is(err, tpm2auth.ErrPCRMismatch) {
		t.Logf("Expected ErrPCRMismatch, got: %v", err)
	}
}

// TestAuthenticateHashAlgorithms verifies different hash algorithms.
func TestAuthenticateHashAlgorithms(t *testing.T) {
	skipIfTPMUnavailable(t)

	tests := []struct {
		name      string
		handle    tpm2auth.Handle
		algorithm string
		wantErr   bool
	}{
		{
			name:      "SHA256 explicit",
			handle:    validHandle,
			algorithm: "SHA256",
			wantErr:   false,
		},
		{
			name:      "SHA256 default (empty string)",
			handle:    validHandle,
			algorithm: "",
			wantErr:   false,
		},
		{
			name:      "SHA384",
			handle:    sha384Handle,
			algorithm: "SHA384",
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tpm2auth.Config{
				DevicePath:    tpmDevicePath,
				SealedHandle:  tt.handle,
				PCRSelection:  []int{testPCR},
				HashAlgorithm: tt.algorithm,
			}

			auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
			if err != nil {
				t.Fatalf("failed to create authenticator: %v", err)
			}

			ctx, cancel := testContext(t)
			defer cancel()

			err = auth.Authenticate(ctx, sealed(t, correctPassword))
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("expected success, got error: %v", err)
			}
		})
	}
}

// TestAuthenticateInvalidHandle verifies error handling for invalid handles.
func TestAuthenticateInvalidHandle(t *testing.T) {
	skipIfTPMUnavailable(t)

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  tpm2auth.Handle(0x81009999), // Non-existent handle
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	ctx, cancel := testContext(t)
	defer cancel()

	err = auth.Authenticate(ctx, sealed(t, correctPassword))
	if err == nil {
		t.Fatal("expected error for invalid handle, got nil")
	}

	// The error should indicate a handle-related issue
	t.Logf("Invalid handle error (expected): %v", err)
}

// TestAuthenticateTPMUnavailable verifies error when TPM device doesn't exist.
func TestAuthenticateTPMUnavailable(t *testing.T) {
	cfg := tpm2auth.Config{
		DevicePath:    "/dev/nonexistent-tpm",
		SealedHandle:  validHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	ctx, cancel := testContext(t)
	defer cancel()

	err = auth.Authenticate(ctx, sealed(t, correctPassword))
	if err == nil {
		t.Fatal("expected error for unavailable TPM, got nil")
	}
	if !errors.Is(err, tpm2auth.ErrTPMUnavailable) {
		t.Errorf("expected ErrTPMUnavailable, got: %v", err)
	}
}

// TestAuthenticateContextCancellation verifies context cancellation is respected.
func TestAuthenticateContextCancellation(t *testing.T) {
	skipIfTPMUnavailable(t)

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  validHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	err = auth.Authenticate(ctx, sealed(t, correctPassword))
	if err == nil {
		t.Fatal("expected error for cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}
}

// TestAuthenticateContextTimeout verifies context timeout is respected.
func TestAuthenticateContextTimeout(t *testing.T) {
	skipIfTPMUnavailable(t)

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  validHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	// Create context with very short timeout
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	defer cancel()

	// Wait for the timeout
	<-ctx.Done()

	err = auth.Authenticate(ctx, sealed(t, correctPassword))
	if err == nil {
		t.Fatal("expected error for timeout context, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected context.DeadlineExceeded, got: %v", err)
	}
}

// TestConcurrentAuthentication verifies thread-safety of the authenticator.
func TestConcurrentAuthentication(t *testing.T) {
	skipIfTPMUnavailable(t)

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  validHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}

	const numGoroutines = 5
	errChan := make(chan error, numGoroutines)

	// One enclave, borrowed by every goroutine at once.
	password := sealed(t, correctPassword)
	for i := 0; i < numGoroutines; i++ {
		go func() {
			ctx, cancel := testContext(t)
			defer cancel()
			errChan <- auth.Authenticate(ctx, password)
		}()
	}

	for i := 0; i < numGoroutines; i++ {
		if err := <-errChan; err != nil {
			t.Errorf("concurrent authentication %d failed: %v", i, err)
		}
	}
}

// BenchmarkAuthenticate measures TPM unsealing performance.
func BenchmarkAuthenticate(b *testing.B) {
	skipIfTPMUnavailable(b)

	cfg := tpm2auth.Config{
		DevicePath:    tpmDevicePath,
		SealedHandle:  validHandle,
		PCRSelection:  []int{testPCR},
		HashAlgorithm: "SHA256",
	}

	auth, err := tpm2auth.NewAuthenticator(cfg, sharedProvider)
	if err != nil {
		b.Fatalf("failed to create authenticator: %v", err)
	}

	password, err := enclave.NewMemory([]byte(correctPassword))
	if err != nil {
		b.Fatalf("seal password: %v", err)
	}
	defer password.Destroy()

	ctx := context.Background()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		if err := auth.Authenticate(ctx, password); err != nil {
			b.Fatalf("authentication failed: %v", err)
		}
	}
}
