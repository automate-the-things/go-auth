//go:build pkcs11 && cgo

package pkcs11

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	pkcs "github.com/miekg/pkcs11"
)

// TestNativeLoginError_WrongPINCodes: the numbers that pin_error.go names are
// the module's codes for a wrong PIN, and a login's Error for one matches both
// ErrInvalidPIN and that Error.
func TestNativeLoginError_WrongPINCodes(t *testing.T) {
	for _, pair := range [][2]uint{
		{ckrPINIncorrect, pkcs.CKR_PIN_INCORRECT},
		{ckrPINInvalid, pkcs.CKR_PIN_INVALID},
		{ckrPINLenRange, pkcs.CKR_PIN_LEN_RANGE},
	} {
		if pair[0] != pair[1] {
			t.Errorf("code 0x%X, want 0x%X", pair[0], pair[1])
		}
	}

	tests := []struct {
		code  uint
		wrong bool
	}{
		{pkcs.CKR_PIN_INCORRECT, true},
		{pkcs.CKR_PIN_INVALID, true},
		{pkcs.CKR_PIN_LEN_RANGE, true},
		{pkcs.CKR_PIN_EXPIRED, false},
		{pkcs.CKR_PIN_LOCKED, false},
		{pkcs.CKR_GENERAL_ERROR, false},
		{pkcs.CKR_USER_ALREADY_LOGGED_IN, false},
	}
	for _, tt := range tests {
		code := pkcs.Error(tt.code)
		err := nativeLoginError(code)
		if !errors.Is(err, code) {
			t.Errorf("errors.Is(%q, %v) = false, want true", err, code)
		}
		if got := errors.Is(err, ErrInvalidPIN); got != tt.wrong {
			t.Errorf("errors.Is(%q, ErrInvalidPIN) = %v, want %v", err, got, tt.wrong)
		}
	}

	other := errors.New("pkcs11: not a module code")
	if err := nativeLoginError(other); err != other {
		t.Errorf("nativeLoginError(%v) = %v, want it unchanged", other, err)
	}
}

// TestNativeOpenWaitHonorsContext: a login that waits for another one stops
// waiting when its context ends, with the context's error.
func TestNativeOpenWaitHonorsContext(t *testing.T) {
	loginSlot <- struct{}{}
	defer func() { <-loginSlot }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	session, err := nativeProvider{}.Open(ctx, Config{ModulePath: "mod.so", TokenLabel: "token"})
	if !errors.Is(err, context.DeadlineExceeded) || session != nil {
		t.Fatalf("session = %v, err = %v, want context.DeadlineExceeded", session, err)
	}
}

// TestNativeOpenFailureLetsTheNextLoginIn: a failed Open has no Logout, so it
// must not keep later logins waiting.
func TestNativeOpenFailureLetsTheNextLoginIn(t *testing.T) {
	cfg := Config{ModulePath: filepath.Join(t.TempDir(), "absent.so"), TokenLabel: "token"}
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := nativeProvider{}.Open(ctx, cfg)
		cancel()
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want the module load failure", err)
		}
	}
}

// TestNativeOpenCancelledDoesNotLoadModule: with the slot free and the context
// already ended, select may still pick the slot. Open must then return the
// context's error without loading the module, and free the slot. One call can
// pass by chance, so it runs many.
func TestNativeOpenCancelledDoesNotLoadModule(t *testing.T) {
	cfg := Config{ModulePath: filepath.Join(t.TempDir(), "absent.so"), TokenLabel: "token"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := range 200 {
		session, err := nativeProvider{}.Open(ctx, cfg)
		if !errors.Is(err, context.Canceled) || session != nil {
			t.Fatalf("call %d: session = %v, err = %v, want context.Canceled", i, session, err)
		}
	}
	requireLoginSlotFree(t)
}

// requireLoginSlotFree fails the test when a login still holds loginSlot.
func requireLoginSlotFree(t *testing.T) {
	t.Helper()
	select {
	case loginSlot <- struct{}{}:
		<-loginSlot
	default:
		t.Fatal("loginSlot is still held")
	}
}
