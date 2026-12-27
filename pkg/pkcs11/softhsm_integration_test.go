//go:build integration && pkcs11 && cgo

package pkcs11

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	pkcs "github.com/miekg/pkcs11"
)

// softHSMDeadline bounds the concurrent logins. It is generous: it only has
// to turn a leaked loginSlot into a failure instead of a hang.
const softHSMDeadline = 60 * time.Second

const (
	softHSMFirstLabel  = "go-auth-first"
	softHSMFirstPIN    = "111111"
	softHSMSecondLabel = "go-auth-second"
	softHSMSecondPIN   = "222222"
)

// setupSoftHSM creates two tokens with different PINs and returns the path of
// the module. PKCS11_MODULE overrides the default path. A module named there
// must exist, so that an image that sets it cannot skip these tests.
func setupSoftHSM(t *testing.T) string {
	t.Helper()
	modulePath := os.Getenv("PKCS11_MODULE")
	if modulePath != "" {
		if _, err := os.Stat(modulePath); err != nil {
			t.Fatalf("PKCS11_MODULE: %v", err)
		}
	} else {
		modulePath = "/usr/lib/softhsm/libsofthsm2.so"
		if _, err := os.Stat(modulePath); err != nil {
			t.Skipf("SoftHSM module not present at %s", modulePath)
		}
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

	// One deadline for every login: a login that never frees loginSlot makes
	// the others fail with DeadlineExceeded instead of hanging the test.
	ctx, cancel := context.WithTimeout(context.Background(), softHSMDeadline)
	defer cancel()

	const rounds = 8
	failures := make(chan string, rounds*len(attempts))
	start := make(chan struct{})
	for range rounds {
		for _, a := range attempts {
			pin := sealed(t, a.pin)
			go func() {
				<-start
				err := a.auth.Authenticate(ctx, pin)
				if errors.Is(err, a.want) {
					failures <- ""
					return
				}
				failures <- fmt.Sprintf("%s: err = %v, want %v", a.name, err, a.want)
			}()
		}
	}
	close(start)

	limit := time.NewTimer(softHSMDeadline + 10*time.Second)
	defer limit.Stop()
	for range rounds * len(attempts) {
		select {
		case msg := <-failures:
			if msg != "" {
				t.Error(msg)
			}
		case <-limit.C:
			t.Fatal("logins still running after their deadline")
		}
	}
	requireLoginSlotFree(t)
}

// TestSoftHSMLogoutFreesSlot: a login frees loginSlot when it ends, also when
// Logout gets a context that has already ended.
func TestSoftHSMLogoutFreesSlot(t *testing.T) {
	modulePath := setupSoftHSM(t)
	cfg := Config{ModulePath: modulePath, TokenLabel: softHSMFirstLabel}

	t.Run("two logins in a row", func(t *testing.T) {
		auth := softHSMAuthenticator(t, cfg)
		if err := auth.Authenticate(context.Background(), sealed(t, softHSMFirstPIN)); err != nil {
			t.Fatalf("first login: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := auth.Authenticate(ctx, sealed(t, softHSMFirstPIN)); err != nil {
			t.Fatalf("second login: %v", err)
		}
		requireLoginSlotFree(t)
	})

	t.Run("logout with an ended context", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		session, err := nativeProvider{}.Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := session.Login(ctx, sealed(t, softHSMFirstPIN)); err != nil {
			t.Fatalf("Login: %v", err)
		}
		ended, end := context.WithCancel(context.Background())
		end()
		if err := session.Logout(ended); !errors.Is(err, context.Canceled) {
			t.Fatalf("Logout: err = %v, want context.Canceled", err)
		}
		requireLoginSlotFree(t)
	})
}
