package api

import (
	"errors"

	"github.com/jeremyhahn/go-auth/pkg/oauth"
	"github.com/jeremyhahn/go-auth/pkg/otp"
)

// ErrRejected indicates that the login was refused: at least one backend
// answered that the user or the credential is not accepted, and no backend
// failed. An error of Service.Login that does not match it is not such an
// answer: a backend could not decide, or the request lacked an input.
//
// The adapters report it for their backends, whose own values still match. A
// custom Handler reports a refusal by returning or wrapping it.
var ErrRejected = errors.New("api: login rejected")

// rejection marks a backend's error as a refusal. It matches ErrRejected and
// changes neither the text nor what else the error matches.
type rejection struct{ err error }

func (r *rejection) Error() string { return r.err.Error() }

func (r *rejection) Unwrap() error { return r.err }

func (r *rejection) Is(target error) bool { return target == ErrRejected }

// markRejected returns err as a rejection when it matches refusal, the
// backend's own value for a refused login, and unchanged otherwise.
func markRejected(err, refusal error) error {
	if errors.Is(err, refusal) {
		return &rejection{err}
	}
	return err
}

// markOAuthRejected is markRejected for pkg/oauth, which has three values for a
// refused token. An error that also says that the token could not be checked is
// not a refusal.
func markOAuthRejected(err error) error {
	if errors.Is(err, oauth.ErrIntrospectionFailed) || errors.Is(err, oauth.ErrJWKSFetchFailed) {
		return err
	}
	for _, refusal := range []error{oauth.ErrInvalidToken, oauth.ErrExpiredToken, oauth.ErrInvalidClaims} {
		if errors.Is(err, refusal) {
			return &rejection{err}
		}
	}
	return err
}

// markOTPRejected is markRejected for pkg/otp, which also uses ErrInvalidCode
// for a code it could not check, and then wraps the cause beside it.
func markOTPRejected(err error) error {
	if isOnly(err, otp.ErrInvalidCode) {
		return &rejection{err}
	}
	return err
}

// isOnly reports whether err is target, or wraps target and no other cause.
func isOnly(err, target error) bool {
	if err == target {
		return true
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() error }:
		return isOnly(wrapped.Unwrap(), target)
	case interface{ Unwrap() []error }:
		causes := wrapped.Unwrap()
		for _, cause := range causes {
			if !isOnly(cause, target) {
				return false
			}
		}
		return len(causes) > 0
	}
	return false
}

// undecided is the joined error of a login that one backend refused and
// another failed to decide. It is the joined error in every respect but one: it
// does not match ErrRejected. It has no Unwrap method, because errors.Is would
// find the refusal through it.
type undecided struct{ joined error }

func (u *undecided) Error() string { return u.joined.Error() }

func (u *undecided) Is(target error) bool {
	return target != ErrRejected && errors.Is(u.joined, target)
}

func (u *undecided) As(target any) bool { return errors.As(u.joined, target) }

// joinBackendErrors joins the errors of the backends that a login tried. The
// result matches ErrRejected when at least one of them is a rejection and every
// other one comes from a backend that was skipped, because the request held no
// credential of the kind it takes.
func joinBackendErrors(errs []error) error {
	joined := errors.Join(errs...)
	var failed bool
	for _, err := range errs {
		skipped := isOnly(err, ErrMissingOTP) || isOnly(err, ErrMissingPIN)
		if !skipped && !errors.Is(err, ErrRejected) {
			failed = true
		}
	}
	if failed && errors.Is(joined, ErrRejected) {
		return &undecided{joined}
	}
	return joined
}
