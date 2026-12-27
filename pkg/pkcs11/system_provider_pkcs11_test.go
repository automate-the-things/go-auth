//go:build pkcs11 && cgo

package pkcs11

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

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
