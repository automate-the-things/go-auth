//go:build ignore

// Package main demonstrates OAuth 2.0 client credentials flow.
//
// This example shows how to:
// - Configure OAuth for client credentials flow
// - Authenticate machine-to-machine (M2M) applications
// - Request access tokens with specific scopes
//
// Usage:
//
//	go run client_credentials_example.go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/oauth"
)

func main() {
	fmt.Println("==> OAuth 2.0 Client Credentials Flow Example")
	fmt.Println()

	// Example 1: Keycloak client credentials
	keycloakExample()

	fmt.Println()

	// Example 2: Auth0 client credentials
	auth0Example()
}

func keycloakExample() {
	fmt.Println("--- Example 1: Keycloak Client Credentials ---")

	// Configure OAuth for Keycloak client credentials flow
	// This is used for service-to-service authentication
	// No user interaction is required
	// The client secret lives in locked memory. NewMemory wipes the
	// slice it is given, and the Authenticator owns the enclave from here on:
	// Close destroys it.
	clientSecret, err := enclave.NewMemory([]byte("your-client-secret"))
	if err != nil {
		log.Fatalf("Failed to seal client secret: %v", err)
	}

	config := &oauth.Config{
		Provider:     oauth.Keycloak("https://keycloak.example.com", "master"),
		Flow:         oauth.FlowClientCredentials,
		ClientID:     "service-account",
		ClientSecret: clientSecret,
		// Request specific scopes your service needs
		Scopes: []string{"api.read", "api.write"},
	}

	auth, err := oauth.NewAuthenticator(config)
	if err != nil {
		log.Fatalf("Failed to create authenticator: %v", err)
	}
	defer auth.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fmt.Println("Requesting access token from Keycloak...")
	fmt.Printf("Client ID: %s\n", config.ClientID)
	fmt.Printf("Scopes: %v\n", config.Scopes)
	fmt.Println()

	// Authenticate and get access token
	// This makes a request to the token endpoint with client credentials
	token, err := auth.AuthenticateClientCredentials(ctx)
	if err != nil {
		// Print a fixed message; the error detail belongs in a protected log.
		log.Print("Authentication failed")
		fmt.Println()
		fmt.Println("Note: This example requires:")
		fmt.Println("  1. A Keycloak server configured and accessible")
		fmt.Println("  2. A service account (confidential client) created")
		fmt.Println("  3. Client ID and secret from Keycloak")
		fmt.Println()
		fmt.Println("To set up Keycloak:")
		fmt.Println("  1. Create a client with 'Client authentication' on (a confidential client)")
		fmt.Println("  2. Turn on 'Service accounts roles'")
		fmt.Println("  3. Configure service account roles")
		fmt.Println("  4. Get credentials from 'Credentials' tab")
		return
	}

	// The Token owns its credentials in locked memory; destroy it when done.
	defer token.Destroy()

	fmt.Println("✓ Access token obtained successfully!")
	fmt.Println()
	fmt.Printf("Access Token: %d bytes, held in locked memory\n", token.AccessToken().Size())
	fmt.Printf("Token Type: %s\n", token.TokenType)
	fmt.Printf("Expires In: %v\n", time.Until(token.Expiry))
	// Client credentials normally issue no refresh token, and an absent one
	// is a nil enclave.ByteAccess: check for nil before calling a method.
	if rt := token.RefreshToken(); rt != nil && rt.IsAlive() {
		fmt.Printf("Refresh Token: %d bytes, held in locked memory\n", rt.Size())
	}

	// Use the access token to call APIs. WithBytes lends the plaintext only
	// for the call, but the request header keeps its own copy as a string in
	// ordinary memory: build the request just before you send it.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com/resource", nil)
	if err != nil {
		log.Fatalf("Failed to build request: %v", err)
	}
	if err := token.AccessToken().WithBytes(func(access []byte) error {
		req.Header.Set("Authorization", "Bearer "+string(access))
		return nil
	}); err != nil {
		log.Fatalf("Failed to read access token: %v", err)
	}
	fmt.Println()
	fmt.Println("The request now carries: Authorization: Bearer <access_token>")
}

func auth0Example() {
	fmt.Println("--- Example 2: Auth0 Client Credentials ---")

	// Configure OAuth for Auth0 client credentials
	// This flow does not send an audience parameter, so the Auth0 tenant
	// needs a default audience that names the target API
	clientSecret, err := enclave.NewMemory([]byte("your-client-secret"))
	if err != nil {
		log.Fatalf("Failed to seal client secret: %v", err)
	}

	config := &oauth.Config{
		Provider:     oauth.Auth0("myapp.us.auth0.com"),
		Flow:         oauth.FlowClientCredentials,
		ClientID:     "your-client-id",
		ClientSecret: clientSecret,
		// Request specific scopes your service needs
		Scopes: []string{"read:users", "write:users"},
	}

	auth, err := oauth.NewAuthenticator(config)
	if err != nil {
		log.Fatalf("Failed to create authenticator: %v", err)
	}
	defer auth.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fmt.Println("Requesting access token from Auth0...")
	fmt.Printf("Domain: myapp.us.auth0.com\n")
	fmt.Printf("Client ID: %s\n", config.ClientID)
	fmt.Println()

	token, err := auth.AuthenticateClientCredentials(ctx)
	if err != nil {
		// Print a fixed message; the error detail belongs in a protected log.
		log.Print("Authentication failed")
		fmt.Println()
		fmt.Println("To set up Auth0:")
		fmt.Println("  1. Create a Machine to Machine Application")
		fmt.Println("  2. Authorize it for your API")
		fmt.Println("  3. Copy Client ID and Secret")
		fmt.Println("  4. Set the tenant's default audience to your API identifier (this flow sends no audience)")
		return
	}

	defer token.Destroy()

	fmt.Println("✓ Access token obtained successfully!")
	fmt.Println()
	fmt.Printf("Access Token: %d bytes, held in locked memory\n", token.AccessToken().Size())
	fmt.Printf("Token Type: %s\n", token.TokenType)
	fmt.Printf("Expires In: %v\n", time.Until(token.Expiry))
	fmt.Println()
	fmt.Println("Client credentials flow benefits:")
	fmt.Println("  - No user interaction required")
	fmt.Println("  - Suitable for backend services and APIs")
	fmt.Println("  - Scope-based access control")
	fmt.Println("  - Standard OAuth 2.0 flow")
}
