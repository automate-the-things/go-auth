//go:build pkcs11 && cgo

package pkcs11

import (
	"context"
	"errors"
	"strings"

	enclave "github.com/jeremyhahn/go-enclave"
	pkcs "github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

func init() {
	systemSessionProvider = &nativeProvider{}
}

type nativeProvider struct{}

// loginSlot admits one native login at a time, from Open to Logout. PKCS#11
// initialization is per process, and so is a token's login state: every session
// on a token shares it, so overlapping logins could not tell whose PIN the
// token accepted. The lock covers all modules because two paths can lead to
// the same library. It is a channel so that waiting can honour the context.
var loginSlot = make(chan struct{}, 1)

// Open waits for the login in progress, if any. A session it returns holds
// loginSlot until its Logout.
func (nativeProvider) Open(ctx context.Context, cfg Config) (_ Session, err error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	select {
	case loginSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() {
		if err != nil {
			<-loginSlot
		}
	}()
	// select picks at random when both cases are ready: do not load the
	// module for a caller that has already given up.
	if err = ctx.Err(); err != nil {
		return nil, err
	}

	module := pkcs.New(cfg.ModulePath)
	if module == nil {
		return nil, errors.New("pkcs11: failed to load module")
	}
	if err := module.Initialize(); err != nil {
		module.Destroy()
		return nil, err
	}

	slot, err := selectSlot(module, cfg)
	if err != nil {
		module.Finalize()
		module.Destroy()
		return nil, err
	}

	sessionHandle, err := module.OpenSession(slot, pkcs.CKF_SERIAL_SESSION|pkcs.CKF_RW_SESSION)
	if err != nil {
		module.Finalize()
		module.Destroy()
		return nil, err
	}

	return &nativeSession{module: module, session: sessionHandle}, nil
}

func selectSlot(module *pkcs.Ctx, cfg Config) (uint, error) {
	if cfg.Slot != "" {
		return cfg.slotID()
	}

	slots, err := module.GetSlotList(true)
	if err != nil {
		return 0, err
	}
	label := strings.TrimSpace(cfg.TokenLabel)
	for _, slot := range slots {
		info, err := module.GetTokenInfo(slot)
		if err != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(info.Label), label) {
			return slot, nil
		}
	}
	return 0, errors.New("pkcs11: token not found")
}

type nativeSession struct {
	module  *pkcs.Ctx
	session pkcs.SessionHandle
}

func (s *nativeSession) Login(ctx context.Context, pin enclave.ByteAccess) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Residue R6: miekg/pkcs11's Login takes the PIN as a string and copies it
	// with C.CString, which it frees without wiping. The string is wiped here
	// when Login returns; the C copy and anything the vendor module keeps are
	// beyond reach.
	return nativeLoginError(credential.WithTransientString(pin, func(value string) error {
		return s.module.Login(s.session, pkcs.CKU_USER, value)
	}))
}

// nativeLoginError wraps the module's answer to a wrong PIN with ErrInvalidPIN.
// The module's own Error still matches.
func nativeLoginError(err error) error {
	var code pkcs.Error
	if errors.As(err, &code) {
		return pinLoginError(uint(code), err)
	}
	return err
}

func (s *nativeSession) Logout(ctx context.Context) error {
	defer func() {
		s.module.CloseSession(s.session)
		s.module.Finalize()
		s.module.Destroy()
		<-loginSlot
	}()

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.module.Logout(s.session); err != nil && err != pkcs.Error(pkcs.CKR_USER_NOT_LOGGED_IN) {
		return err
	}
	return nil
}
