// Package pam authenticates users against the host PAM stack. The built-in
// session opener needs cgo; other builds must supply a SessionOpener.
package pam

import (
	"context"
	"errors"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// Session is one PAM transaction. It is not authenticated until Authenticate
// returns nil.
//
// Authenticate BORROWS the password for the length of the call: an
// implementation reads it through WithBytes (or, at the PAM conversation,
// through a copy it wipes), must not retain it, and must not destroy it.
type Session interface {
	// Authenticate verifies the password. A nil error means the user is
	// authenticated, so it must also apply the account checks.
	Authenticate(ctx context.Context, password enclave.ByteAccess) error
	// Close ends the transaction. It is called exactly once after a successful
	// Open, even when Authenticate failed. An error fails the login.
	Close() error
}

// SessionOpener creates new PAM sessions for a given service/username.
type SessionOpener interface {
	// Open starts a transaction for one login. It must release its own resources
	// when it returns an error.
	Open(ctx context.Context, service, username string) (Session, error)
}

var (
	// ErrEmptyServiceName indicates NewAuthenticator was given no PAM service.
	ErrEmptyServiceName = errors.New("pam: service name must not be empty")
	// ErrMissingUsername indicates Authenticate was called without a username.
	ErrMissingUsername = errors.New("pam: username must not be empty")
	// ErrMissingPassword indicates Authenticate was called without a live
	// password enclave. A destroyed one also matches
	// enclave.ErrEnclaveDestroyed.
	ErrMissingPassword = errors.New("pam: password must not be empty")

	errSystemOpenerUnavailable = errors.New("pam: system session opener unavailable; requires cgo build with PAM support")
	systemSessionOpener        SessionOpener
)

// Authenticator drives PAM authentication using a configurable session opener.
type Authenticator struct {
	service       string
	sessionOpener SessionOpener
}

// NewAuthenticator constructs a PAM authenticator for the given service name.
// An empty name returns ErrEmptyServiceName.
//
// A nil opener selects the host PAM stack, which is available only in builds
// with cgo; without cgo a nil opener is an error. The service file is not
// checked here.
func NewAuthenticator(service string, opener SessionOpener) (*Authenticator, error) {
	if service == "" {
		return nil, ErrEmptyServiceName
	}
	if opener == nil {
		if systemSessionOpener == nil {
			return nil, errSystemOpenerUnavailable
		}
		opener = systemSessionOpener
	}
	return &Authenticator{service: service, sessionOpener: opener}, nil
}

// Authenticate validates a user/password pair against the configured PAM
// service. With the default opener it also applies the service's account
// rules, so an account they refuse, such as an expired one, fails even with the
// right password. Every hidden prompt is answered with the password. A visible
// prompt is refused with a conversation error, which normally fails the login.
//
// ctx is checked before the PAM calls; a call in progress is not interrupted.
// A nil ctx means context.Background(). It returns ErrMissingUsername or
// ErrMissingPassword for missing arguments; errors from PAM are returned
// without a sentinel of this package.
//
// The password is BORROWED: it is lent to the PAM conversation and never
// destroyed here; the caller still owns it.
func (a *Authenticator) Authenticate(ctx context.Context, username string, password enclave.ByteAccess) (err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if username == "" {
		return ErrMissingUsername
	}
	if err := credential.Require(password, ErrMissingPassword); err != nil {
		return err
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	session, err := a.sessionOpener.Open(ctx, a.service, username)
	if err != nil {
		return err
	}

	defer func() {
		if closeErr := session.Close(); closeErr != nil {
			if err != nil {
				err = errors.Join(err, closeErr)
			} else {
				err = closeErr
			}
		}
	}()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return session.Authenticate(ctx, password)
}

type defaultSessionOpener struct{}
