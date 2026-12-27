//go:build cgo

package pam

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	pam "github.com/msteinert/pam/v2"
)

// TestConversationStyles checks the answer to every prompt style, while a login
// is running and outside one.
func TestConversationStyles(t *testing.T) {
	const reply = "s3cret"

	for _, tc := range []struct {
		name       string
		style      pam.Style
		want       string
		wantErr    error
		outsideErr error
	}{
		{name: "hidden prompt", style: pam.PromptEchoOff, want: reply, outsideErr: errResponseNotSet},
		{name: "visible prompt", style: pam.PromptEchoOn, wantErr: errUnexpectedEchoOnPrompt, outsideErr: errUnexpectedEchoOnPrompt},
		{name: "error message", style: pam.ErrorMsg},
		{name: "information message", style: pam.TextInfo},
		{name: "binary prompt", style: pam.BinaryPrompt, wantErr: errUnsupportedStyle, outsideErr: errUnsupportedStyle},
		{name: "unknown style", style: pam.Style(-1), wantErr: errUnsupportedStyle, outsideErr: errUnsupportedStyle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &pamSession{}

			got, err := sess.conversation(tc.style, "message")
			if got != "" || !errors.Is(err, tc.outsideErr) {
				t.Errorf("before the login = %q, %v; want empty and %v", got, err, tc.outsideErr)
			}

			sess.setResponse(reply)
			got, err = sess.conversation(tc.style, "message")
			if got != tc.want || !errors.Is(err, tc.wantErr) {
				t.Errorf("during the login = %q, %v; want %q and %v", got, err, tc.want, tc.wantErr)
			}

			sess.clearResponse()
			got, err = sess.conversation(tc.style, "message")
			if got != "" || !errors.Is(err, tc.outsideErr) {
				t.Errorf("after the login = %q, %v; want empty and %v", got, err, tc.outsideErr)
			}
		})
	}
}

// TestConversationKeepsConcurrentRepliesApart: each login has its own session,
// so a prompt is never answered with another login's password.
func TestConversationKeepsConcurrentRepliesApart(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			want := fmt.Sprintf("password-%d", i)
			sess := &pamSession{}
			for range 100 {
				sess.setResponse(want)
				if got, err := sess.conversation(pam.PromptEchoOff, ""); err != nil || got != want {
					t.Errorf("login %d was answered with %q, %v", i, got, err)
				}
				sess.clearResponse()
			}
		})
	}
	wg.Wait()
}

// TestAuthenticateKeepsPAMErrors: a caller can tell a refused login from one
// that PAM could not decide, because libpam's error stays matchable.
func TestAuthenticateKeepsPAMErrors(t *testing.T) {
	pamErrs := []pam.Error{
		pam.ErrAuth,            // refused: wrong password, or a locked one
		pam.ErrMaxtries,        // refused: too many attempts
		pam.ErrPermDenied,      // refused: access rule or lockout module
		pam.ErrAcctExpired,     // refused: expired account
		pam.ErrNewAuthtokReqd,  // refused: the password must be changed
		pam.ErrAuthinfoUnavail, // undecided: the directory did not answer
		pam.ErrSystem,          // undecided: system error
	}
	for _, want := range pamErrs {
		t.Run(want.Error(), func(t *testing.T) {
			sess := &fakeSession{authenticateErr: want}
			auth, err := NewAuthenticator("login", &fakeSessionOpener{session: sess})
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			err = auth.Authenticate(context.Background(), "jane", sealed(t, "s3cret"))
			for _, other := range pamErrs {
				if got := errors.Is(err, other); got != (other == want) {
					t.Errorf("errors.Is(%v, %v) = %v", err, other, got)
				}
			}
			if !sess.closed {
				t.Error("the session was left open")
			}
		})
	}
}

// fakeTransaction answers the two libpam calls of a login.
type fakeTransaction struct {
	authErr, acctErr error
}

func (f *fakeTransaction) Authenticate(pam.Flags) error { return f.authErr }
func (f *fakeTransaction) AcctMgmt(pam.Flags) error     { return f.acctErr }
func (f *fakeTransaction) End() error                   { return nil }

// TestRefusal_MapsAnswerCodes: the libpam session marks the answers that refuse
// the user or the credential with ErrRejected, whichever call gave them, and
// returns every other error as it is.
func TestRefusal_MapsAnswerCodes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		rejected bool
	}{
		{"PAM_AUTH_ERR", pam.ErrAuth, true},
		{"PAM_USER_UNKNOWN", pam.ErrUserUnknown, true},
		{"PAM_MAXTRIES", pam.ErrMaxtries, true},
		{"PAM_ACCT_EXPIRED", pam.ErrAcctExpired, true},
		{"PAM_NEW_AUTHTOK_REQD", pam.ErrNewAuthtokReqd, true},
		{"PAM_PERM_DENIED", pam.ErrPermDenied, true},
		{"PAM_AUTHINFO_UNAVAIL", pam.ErrAuthinfoUnavail, false},
		{"PAM_CRED_INSUFFICIENT", pam.ErrCredInsufficient, false},
		{"PAM_SYSTEM_ERR", pam.ErrSystem, false},
		{"PAM_SERVICE_ERR", pam.ErrService, false},
		{"PAM_CONV_ERR", pam.ErrConv, false},
		{"PAM_ABORT", pam.ErrAbort, false},
		{"PAM_MODULE_UNKNOWN", pam.ErrModuleUnknown, false},
		{"not a PAM error", errors.New("boom"), false},
		{"success", nil, false},
	} {
		for call, txn := range map[string]*fakeTransaction{
			"authenticate": {authErr: tc.err},
			"account":      {acctErr: tc.err},
		} {
			t.Run(tc.name+"/"+call, func(t *testing.T) {
				err := (&pamSession{txn: txn}).Authenticate(context.Background(), sealed(t, "s3cret"))
				if got := errors.Is(err, ErrRejected); got != tc.rejected {
					t.Errorf("errors.Is(%v, ErrRejected) = %v, want %v", err, got, tc.rejected)
				}
				if !errors.Is(err, tc.err) {
					t.Errorf("err = %v, want it to match %v", err, tc.err)
				}
				if !tc.rejected && err != tc.err {
					t.Errorf("err = %v, want %v unchanged", err, tc.err)
				}
			})
		}
	}
}
