// Package main demonstrates PKCS#11 smart card/HSM authentication.
//
// This example shows how to:
// - Configure the PKCS#11 authenticator
// - Authenticate with a PIN
// - Access hardware security modules or smart cards
// - Handle errors properly
//
// Usage:
//
//	CGO_ENABLED=1 go run -tags pkcs11 ./examples/pkcs11
//
// Note: This example requires cgo, the pkcs11 build tag, a PKCS#11 library and
// a connected token/HSM.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/pkcs11"
)

func main() {
	fmt.Println("==> PKCS#11 Smart Card/HSM Authentication Example")
	fmt.Println()

	// Example 1: Authenticate using token label
	tokenLabelExample()

	fmt.Println()

	// Example 2: Authenticate using slot number
	slotExample()
}

// fatalSetup ends the program when no authenticator could be built.
func fatalSetup(err error) {
	if errors.Is(err, pkcs11.ErrSystemProviderUnavailable) {
		log.Fatal("This build has no PKCS#11 provider. Run it with: CGO_ENABLED=1 go run -tags pkcs11 ./examples/pkcs11")
	}
	log.Fatalf("Failed to create PKCS#11 authenticator: %v", err)
}

// reportFailure logs a failed login. The built-in provider returns the token's
// own code, so a wrong PIN reads CKR_PIN_INCORRECT. A program that is always
// built with cgo can match it:
//
//	import p11 "github.com/miekg/pkcs11"
//
//	errors.Is(err, p11.Error(p11.CKR_PIN_INCORRECT))
func reportFailure(err error) {
	if errors.Is(err, context.DeadlineExceeded) {
		log.Print("Not decided: the login ran out of time")
		return
	}
	log.Printf("Authentication failed: %v", err)
}

func tokenLabelExample() {
	fmt.Println("--- Example 1: Authenticate by Token Label ---")

	// Create PKCS#11 authenticator
	// ModulePath points to the PKCS#11 shared library (.so/.dll)
	// Common paths:
	//   - SoftHSM: /usr/lib/softhsm/libsofthsm2.so
	//   - OpenSC: /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
	//   - YubiKey: /usr/local/lib/libykcs11.so
	cfg := pkcs11.Config{
		ModulePath: "/usr/lib/softhsm/libsofthsm2.so",
		TokenLabel: "MyToken",
	}

	auth, err := pkcs11.NewAuthenticator(cfg, nil)
	if err != nil {
		fatalSetup(err)
	}

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The PIN travels in go-enclave locked memory. In production it
	// comes from enclave.NewMemory over a []byte the reader fills,
	// which wipes that slice; a string literal is only for the example.
	pin, err := enclave.NewMemory([]byte("1234"))
	if err != nil {
		log.Fatalf("Failed to seal the PIN: %v", err)
	}
	// Authenticate borrows it; the caller destroys it.
	defer pin.Destroy()

	fmt.Printf("Authenticating to token: %s\n", cfg.TokenLabel)
	fmt.Printf("Module path: %s\n", cfg.ModulePath)

	// Perform authentication
	err = auth.Authenticate(ctx, pin)
	if err != nil {
		reportFailure(err)
		fmt.Println()
		fmt.Println("Note: This example requires:")
		fmt.Println("  1. PKCS#11 library installed (e.g., SoftHSM, OpenSC)")
		fmt.Println("  2. A configured token/smart card")
		fmt.Println("  3. Correct module path for your PKCS#11 provider")
		fmt.Println("  4. Valid PIN for the token")
		fmt.Println()
		fmt.Println("To set up SoftHSM for testing:")
		fmt.Println("  1. Install: apt-get install softhsm2")
		fmt.Println("  2. Initialize: softhsm2-util --init-token --free --label MyToken")
		fmt.Println("  3. Set SO-PIN and user PIN when prompted")
		return
	}

	fmt.Println("✓ Authentication successful!")
	fmt.Println("PIN validated and logged into token.")
}

func slotExample() {
	fmt.Println("--- Example 2: Authenticate by Slot Number ---")

	// Authenticate using the slot ID instead of the token label. It is not the
	// position in the list of slots; "pkcs11-tool --list-slots" shows it.
	cfg := pkcs11.Config{
		ModulePath: "/usr/lib/softhsm/libsofthsm2.so",
		Slot:       "0", // Slot ID as a decimal string
	}

	auth, err := pkcs11.NewAuthenticator(cfg, nil)
	if err != nil {
		fatalSetup(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The PIN travels in go-enclave locked memory. In production it
	// comes from enclave.NewMemory over a []byte the reader fills,
	// which wipes that slice; a string literal is only for the example.
	pin, err := enclave.NewMemory([]byte("1234"))
	if err != nil {
		log.Fatalf("Failed to seal the PIN: %v", err)
	}
	// Authenticate borrows it; the caller destroys it.
	defer pin.Destroy()

	fmt.Printf("Authenticating to slot: %s\n", cfg.Slot)

	err = auth.Authenticate(ctx, pin)
	if err != nil {
		reportFailure(err)
		return
	}

	fmt.Println("✓ Authentication successful!")
	fmt.Println()
	fmt.Println("What PKCS#11 devices are used for (this package only checks a PIN):")
	fmt.Println("  - Hardware Security Modules (HSMs)")
	fmt.Println("  - Smart cards and USB tokens")
	fmt.Println("  - YubiKey PIV")
	fmt.Println("  - Certificate-based authentication")
	fmt.Println("  - Cryptographic key storage")
}
