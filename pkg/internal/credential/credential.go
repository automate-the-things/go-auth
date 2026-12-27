// Package credential holds the helpers every go-auth backend shares for
// credentials held in go-enclave memory: the argument check, the destroy that
// keeps a failure, and the one sanctioned way to lend a credential to a
// dependency that only accepts a Go string.
//
// Every credential in go-auth is an enclave.ByteAccess. Backends borrow
// the plaintext through WithBytes, which scopes it to a callback over the
// locked pages. A few third-party APIs take a string and nothing else —
// go-ldap's Bind, tacplus's Continue, msteinert/pam's conversation reply,
// miekg/pkcs11's Login and the net/url query of a YubiCloud request.
// WithTransientString is the shape those sites use, and
// docs/security/credential-residues.md registers each of them.
package credential

import (
	"errors"
	"unsafe"

	enclave "github.com/jeremyhahn/go-enclave"
)

// Require reports whether e is usable as a credential argument.
//
// A nil enclave returns missing unchanged, so the caller's sentinel keeps
// meaning "nothing was supplied". A destroyed enclave returns missing joined
// with enclave.ErrEnclaveDestroyed: the caller supplied a credential and
// then gave up its material, which is a lifecycle bug on their side rather
// than an absent field, and errors.Is can tell the two apart.
//
// go-enclave refuses to build an enclave over empty material
// (enclave.ErrEmptyEnclave), so a live enclave is never empty and there is no
// third case to check.
func Require(e enclave.ByteAccess, missing error) error {
	if e == nil {
		return missing
	}
	if !e.IsAlive() {
		return errors.Join(missing, enclave.ErrEnclaveDestroyed)
	}
	return nil
}

// Alive reports whether e holds material. A nil enclave is not alive, the
// answer the pointer type go-enclave had before v0.12 gave for a nil receiver;
// calling IsAlive on a nil enclave.ByteAccess would panic instead.
func Alive(e enclave.ByteAccess) bool {
	return e != nil && e.IsAlive()
}

// Destroy wipes and releases e and returns Destroy's error. A nil enclave
// holds nothing to release and returns nil.
func Destroy(e enclave.ByteAccess) error {
	if e == nil {
		return nil
	}
	return e.Destroy()
}

// WithBytes lends fn a view of e's material for the duration of fn, as
// e.WithBytes does. A nil enclave fails like a destroyed one, with
// enclave.ErrEnclaveDestroyed, and fn is not called.
func WithBytes(e enclave.ByteAccess, fn func([]byte) error) error {
	if e == nil {
		return enclave.ErrEnclaveDestroyed
	}
	return e.WithBytes(fn)
}

// Freeze makes e read-only, so a stray write through a retained view faults
// instead of corrupting the material. Every enclave from enclave.NewMemorySized
// is writable until it is frozen, so each one is frozen as soon as it is
// filled. An enclave without the Freezer capability (every memory enclave has
// it) fails with an *enclave.CapabilityError, and a nil one with
// enclave.ErrEnclaveDestroyed.
func Freeze(e enclave.ByteAccess) error {
	if e == nil {
		return enclave.ErrEnclaveDestroyed
	}
	var f enclave.Freezer
	if !enclave.As(e, &f) {
		return &enclave.CapabilityError{Backend: e.Backend().Name(), Capability: enclave.CapabilityFreeze}
	}
	return f.Freeze()
}

// DestroyAll destroys every enclave in es and folds a failed Destroy into err,
// for the paths that own a credential and must hand its error back.
//
// err is returned unchanged when every Destroy succeeds, so a caller that
// compares it with == or matches a sentinel with errors.Is sees exactly what it
// would have seen before. When err is nil and a Destroy fails, that failure is
// returned; when both fail, the result is joined and matches both. A nil
// enclave is skipped, and Destroy is idempotent, so a credential that was
// already destroyed adds nothing.
func DestroyAll(err error, es ...enclave.ByteAccess) error {
	for _, e := range es {
		if derr := Destroy(e); derr != nil {
			err = errors.Join(err, derr)
		}
	}
	return err
}

// WithTransientString lends fn the material of e as a Go string, for the one
// call into a dependency that accepts nothing else, and wipes that string's
// bytes when fn returns.
//
// The string is backed by a heap buffer this function allocates, fills from
// inside e.WithBytes and zeroes before returning, on every path. Converting
// with string(b) would leave an immutable copy behind until the collector
// reuses it; this leaves a buffer of zeros. What it cannot
// reach is whatever the dependency copies out of the string during the call —
// a BER packet, a C.CString, a protocol buffer. Those copies are the residue
// each call site names.
//
// The string must not outlive fn. The sites that use this were checked at
// their pinned versions to copy the string synchronously and keep no
// reference; a reference that survived anyway would read zeros rather than
// the credential, which is the safe failure. The bytes are mutated after the
// string has been handed out, which Go's string immutability does not
// anticipate, so a dependency that used the string as a map key across the
// call would break — none of the registered ones does.
//
// fn runs while e's read lock is held: it must not call methods on e, and a
// Destroy of e waits for fn to return. e is borrowed and is not destroyed. A nil
// or destroyed e fails with enclave.ErrEnclaveDestroyed, and fn is not called.
func WithTransientString(e enclave.ByteAccess, fn func(string) error) error {
	if e == nil {
		return enclave.ErrEnclaveDestroyed
	}
	return e.WithBytes(func(b []byte) error {
		buf := make([]byte, len(b))
		copy(buf, b)
		defer enclave.Wipe(buf)
		// #nosec G103 -- the string aliases buf so that the wipe above reaches
		// the only copy this package makes; see the function comment.
		return fn(unsafe.String(unsafe.SliceData(buf), len(buf)))
	})
}
