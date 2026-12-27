//go:build integration && pkcs11 && cgo

package pkcs11

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	pkcs "github.com/miekg/pkcs11"
)

const (
	softHSMFirstLabel  = "go-auth-first"
	softHSMFirstPIN    = "111111"
	softHSMSecondLabel = "go-auth-second"
	softHSMSecondPIN   = "222222"
)

// setupSoftHSM creates two tokens with different PINs and returns the path of
// the module. PKCS11_MODULE overrides the default path.
func setupSoftHSM(t *testing.T) string {
	t.Helper()
	modulePath := os.Getenv("PKCS11_MODULE")
	if modulePath == "" {
		modulePath = "/usr/lib/softhsm/libsofthsm2.so"
	}
	if _, err := os.Stat(modulePath); err != nil {
		t.Skipf("SoftHSM module not present at %s", modulePath)
	}

	dir := t.TempDir()
	tokens := filepath.Join(dir, "tokens")
	if err := os.Mkdir(tokens, 0o700); err != nil {
		t.Fatalf("create the token directory: %v", err)
	}
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\n"), 0o600); err != nil {
		t.Fatalf("write the SoftHSM configuration: %v", err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)

	for label, pin := range map[string]string{
		softHSMFirstLabel:  softHSMFirstPIN,
		softHSMSecondLabel: softHSMSecondPIN,
	} {
		out, err := exec.Command("softhsm2-util", "--module", modulePath, "--init-token", "--free",
			"--label", label, "--so-pin", "12345678", "--pin", pin).CombinedOutput()
		if err != nil {
			t.Fatalf("init token %s: %v (%s)", label, err, out)
		}
	}
	return modulePath
}

// softHSMSlot returns the slot ID of the token with the label, read from the
// module and not through the code under test.
func softHSMSlot(t *testing.T, modulePath, label string) string {
	t.Helper()
	module := pkcs.New(modulePath)
	if module == nil {
		t.Fatalf("load %s", modulePath)
	}
	defer module.Destroy()
	if err := module.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer module.Finalize()
	slots, err := module.GetSlotList(true)
	if err != nil {
		t.Fatalf("GetSlotList: %v", err)
	}
	for _, slot := range slots {
		info, err := module.GetTokenInfo(slot)
		if err != nil {
			t.Fatalf("GetTokenInfo(%d): %v", slot, err)
		}
		if strings.TrimSpace(info.Label) == label {
			return strconv.FormatUint(uint64(slot), 10)
		}
	}
	t.Fatalf("no slot holds the token %s", label)
	return ""
}

func softHSMAuthenticator(t *testing.T, cfg Config) *Authenticator {
	t.Helper()
	auth, err := NewAuthenticator(cfg, nativeProvider{})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	return auth
}

// TestSoftHSMSelectsTokenBySlot: the slot picks the token, also when the label
// names another one.
func TestSoftHSMSelectsTokenBySlot(t *testing.T) {
	modulePath := setupSoftHSM(t)
	slot := softHSMSlot(t, modulePath, softHSMSecondLabel)

	for name, label := range map[string]string{"slot only": "", "slot wins over label": softHSMFirstLabel} {
		t.Run(name, func(t *testing.T) {
			auth := softHSMAuthenticator(t, Config{ModulePath: modulePath, Slot: slot, TokenLabel: label})
			if err := auth.Authenticate(context.Background(), sealed(t, softHSMSecondPIN)); err != nil {
				t.Fatalf("the PIN of the token in the slot was refused: %v", err)
			}
			err := auth.Authenticate(context.Background(), sealed(t, softHSMFirstPIN))
			if !errors.Is(err, pkcs.Error(pkcs.CKR_PIN_INCORRECT)) {
				t.Fatalf("the PIN of the other token: err = %v, want CKR_PIN_INCORRECT", err)
			}
		})
	}
}

// TestSoftHSMNoMatchingToken: a missing token is an error, and not the one for
// a refused PIN. The module stays usable afterwards.
func TestSoftHSMNoMatchingToken(t *testing.T) {
	modulePath := setupSoftHSM(t)

	auth := softHSMAuthenticator(t, Config{ModulePath: modulePath, TokenLabel: "go-auth-absent"})
	err := auth.Authenticate(context.Background(), sealed(t, softHSMFirstPIN))
	if err == nil || err.Error() != "pkcs11: token not found" {
		t.Fatalf("label: err = %v, want token not found", err)
	}

	// SoftHSM derives slot IDs from 31 bits of the serial number, so no token
	// has this one.
	const absent = "4294967295"
	auth = softHSMAuthenticator(t, Config{ModulePath: modulePath, Slot: absent})
	err = auth.Authenticate(context.Background(), sealed(t, softHSMFirstPIN))
	if !errors.Is(err, pkcs.Error(pkcs.CKR_SLOT_ID_INVALID)) {
		t.Fatalf("slot: err = %v, want CKR_SLOT_ID_INVALID", err)
	}

	auth = softHSMAuthenticator(t, Config{ModulePath: modulePath, TokenLabel: softHSMFirstLabel})
	if err := auth.Authenticate(context.Background(), sealed(t, softHSMFirstPIN)); err != nil {
		t.Fatalf("login after the failures: %v", err)
	}
}

// TestSoftHSMConcurrentLogins: overlapping logins do not disturb each other,
// on one token or two, and a wrong PIN is refused while right ones succeed.
func TestSoftHSMConcurrentLogins(t *testing.T) {
	modulePath := setupSoftHSM(t)
	first := softHSMAuthenticator(t, Config{ModulePath: modulePath, TokenLabel: softHSMFirstLabel})
	second := softHSMAuthenticator(t, Config{ModulePath: modulePath, TokenLabel: softHSMSecondLabel})

	attempts := []struct {
		name string
		auth *Authenticator
		pin  string
		want error
	}{
		{"first token", first, softHSMFirstPIN, nil},
		{"second token", second, softHSMSecondPIN, nil},
		{"wrong PIN", first, softHSMSecondPIN, pkcs.Error(pkcs.CKR_PIN_INCORRECT)},
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		for _, a := range attempts {
			pin := sealed(t, a.pin)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if err := a.auth.Authenticate(context.Background(), pin); !errors.Is(err, a.want) {
					t.Errorf("%s: err = %v, want %v", a.name, err, a.want)
				}
			}()
		}
	}
	close(start)
	wg.Wait()
}
