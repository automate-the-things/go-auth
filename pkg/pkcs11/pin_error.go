package pkcs11

import "fmt"

// The PKCS #11 return values (CK_RV) of a login that the token refused because
// the PIN is wrong. They are numbers here so that this file needs no build tag;
// a test under the pkcs11 tag compares them with github.com/miekg/pkcs11.
// CKR_PIN_EXPIRED (0xA3) and CKR_PIN_LOCKED (0xA4) are not among them: the PIN
// may be right, and the token needs an administrator.
const (
	ckrPINIncorrect = 0xA0
	ckrPINInvalid   = 0xA1
	ckrPINLenRange  = 0xA2
)

// isWrongPIN reports whether a login's return value code means a wrong PIN.
func isWrongPIN(code uint) bool {
	switch code {
	case ckrPINIncorrect, ckrPINInvalid, ckrPINLenRange:
		return true
	}
	return false
}

// pinLoginError returns the error of a login that the module answered with
// code. For a wrong PIN it wraps err with ErrInvalidPIN, and errors.Is matches
// both; otherwise it returns err unchanged. err carries only the code, never
// the PIN.
func pinLoginError(code uint, err error) error {
	if err == nil || !isWrongPIN(code) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrInvalidPIN, err)
}
