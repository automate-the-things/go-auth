// Package main demonstrates TPM 2.0 authentication.
//
// This example shows how to:
// - Configure the TPM 2.0 authenticator
// - Pass it a TPM provider
// - Tell a wrong password from a changed platform and from other failures
//
// Usage:
//
//	go run ./examples/tpm2
//
// go-auth does not include a TPM provider: the application supplies one. This
// example uses a stand-in, demoProvider, so it needs no TPM and proves nothing
// about the machine it runs on. docs/tpm2/user.md explains how to seal an
// object in a real TPM, and docs/tpm2/engineering.md what a provider must do.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/tpm2"
)

func main() {
	fmt.Println("==> TPM 2.0 Authentication Example (simulated TPM)")
	fmt.Println()

	// The password travels in go-enclave locked memory. In production build it
	// with enclave.NewMemory over a []byte the reader fills, which wipes that
	// slice; a string literal is only for the example.
	password, err := enclave.NewMemory([]byte("my-secret-password"))
	if err != nil {
		log.Fatalf("Failed to seal the password: %v", err)
	}
	// Authenticate borrows it; the caller destroys it.
	defer password.Destroy()

	// The stand-in TPM keeps its own copy of the expected password, in an
	// enclave of its own.
	reference, err := enclave.NewMemory([]byte("my-secret-password"))
	if err != nil {
		log.Printf("Failed to seal the password: %v", err)
		return
	}
	defer reference.Destroy()

	wrong, err := enclave.NewMemory([]byte("not-the-password"))
	if err != nil {
		log.Printf("Failed to seal the password: %v", err)
		return
	}
	defer wrong.Destroy()

	healthy := demoProvider{reference: reference}
	changed := demoProvider{reference: reference, platformChanged: true}

	fmt.Println("Right password:  ", describe(login(healthy, password)))
	fmt.Println("Wrong password:  ", describe(login(healthy, wrong)))
	fmt.Println("Changed platform:", describe(login(changed, password)))
}

// login authenticates once. In an application, create the authenticator once
// and reuse it.
func login(provider tpm2.TPMProvider, password enclave.ByteAccess) error {
	auth, err := tpm2.NewAuthenticator(tpm2.Config{
		// /dev/tpmrm0 is the kernel resource manager, which allows concurrent
		// use; /dev/tpm0 allows one user at a time.
		DevicePath: "/dev/tpmrm0",

		// Persistent handle of the sealed object (0x81000000 - 0x81FFFFFF).
		SealedHandle: 0x81000001,

		// The PCRs used when sealing. PCR 7 measures the secure boot state.
		PCRSelection: []int{7},

		HashAlgorithm: "SHA256",
	}, provider)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return auth.Authenticate(ctx, password)
}

// describe explains the outcome of a login. It uses errors.Is because an error
// can be wrapped, or joined with the one from closing the session.
func describe(err error) string {
	switch {
	case err == nil:
		return "logged in"
	case errors.Is(err, tpm2.ErrSystemProviderUnavailable):
		return "no TPM provider: pass one, or install it with tpm2.SetSystemTPMProvider"
	case errors.Is(err, tpm2.ErrPCRMismatch):
		return "refused: the platform changed since the object was sealed"
	case errors.Is(err, tpm2.ErrInvalidPassword):
		return "refused: wrong password"
	case errors.Is(err, tpm2.ErrTPMUnavailable):
		return "not decided: no TPM, or no permission to use it"
	default:
		return fmt.Sprintf("not decided: %v", err)
	}
}
