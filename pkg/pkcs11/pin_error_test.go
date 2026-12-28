package pkcs11

import (
	"errors"
	"fmt"
	"testing"
)

// moduleCode has the shape of an Error of github.com/miekg/pkcs11: a return
// value whose text names it.
type moduleCode uint

func (c moduleCode) Error() string { return fmt.Sprintf("pkcs11: 0x%X: module code", uint(c)) }

func TestPINLoginError_WrongPINCodes(t *testing.T) {
	tests := []struct {
		name  string
		code  uint
		wrong bool
	}{
		{"CKR_PIN_INCORRECT", 0xA0, true},
		{"CKR_PIN_INVALID", 0xA1, true},
		{"CKR_PIN_LEN_RANGE", 0xA2, true},
		{"CKR_PIN_EXPIRED", 0xA3, false},
		{"CKR_PIN_LOCKED", 0xA4, false},
		{"CKR_GENERAL_ERROR", 0x05, false},
		{"CKR_DEVICE_REMOVED", 0x32, false},
		{"CKR_USER_ALREADY_LOGGED_IN", 0x100, false},
		{"CKR_TOKEN_NOT_PRESENT", 0xE0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code := moduleCode(tt.code)
			err := pinLoginError(tt.code, code)
			if !errors.Is(err, code) {
				t.Errorf("errors.Is(%q, the module's code) = false, want true", err)
			}
			if got := errors.Is(err, ErrInvalidPIN); got != tt.wrong {
				t.Errorf("errors.Is(%q, ErrInvalidPIN) = %v, want %v", err, got, tt.wrong)
			}
			want := code.Error()
			if tt.wrong {
				want = "pkcs11: invalid PIN: " + want
			}
			if err.Error() != want {
				t.Errorf("error text = %q, want %q", err, want)
			}
		})
	}
}

func TestPINLoginError_Nil(t *testing.T) {
	if err := pinLoginError(ckrPINIncorrect, nil); err != nil {
		t.Errorf("pinLoginError(CKR_PIN_INCORRECT, nil) = %v, want nil", err)
	}
}
