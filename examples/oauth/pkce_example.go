//go:build ignore

// Package main demonstrates OAuth 2.0 authorization code flow with PKCE.
//
// This example shows how to:
// - Configure OAuth for authorization code flow
// - Generate PKCE challenge and verifier
// - Start a login that is bound to one browser session
// - Refuse a callback that does not belong to that session
// - Exchange authorization code for tokens
//
// Usage:
//
//	go run pkce_example.go
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"

	"github.com/jeremyhahn/go-auth/pkg/oauth"
)

const (
	sessionCookie = "oauth_login"
	loginTTL      = 10 * time.Minute // how long a user has to finish a login
	maxLogins     = 1000             // each pending login holds locked memory
)

func main() {
	fmt.Println("==> OAuth 2.0 Authorization Code with PKCE Example")
	fmt.Println()

	// PKCE (Proof Key for Code Exchange) is a security extension for OAuth 2.0
	// It's required for public clients (mobile apps, SPAs) and recommended for all clients
	// PKCE prevents authorization code interception attacks

	// Example 1: Microsoft authorization code with PKCE
	microsoftExample()

	fmt.Println()

	// Example 2: Google authorization code with PKCE
	googleExample()
}

func microsoftExample() {
	fmt.Println("--- Example 1: Microsoft OAuth with PKCE ---")

	// Configure OAuth for Microsoft (Azure AD)
	config := &oauth.Config{
		Provider:    oauth.Microsoft(),
		Flow:        oauth.FlowAuthorizationCode,
		ClientID:    "your-client-id",
		RedirectURL: "http://localhost:8080/callback",
		Scopes:      []string{"openid", "profile", "email", "User.Read"},
	}

	auth, err := oauth.NewAuthenticator(config)
	if err != nil {
		log.Fatalf("Failed to create authenticator: %v", err)
	}
	defer auth.Close()

	logins := &pendingLogins{bySession: make(map[string]pendingLogin)}
	defer logins.close()

	// An application serves mux on the redirect URL's address. The user opens
	// /login; after they authenticate, the provider redirects the browser to
	// /callback?code=...&state=...
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", loginHandler(auth, logins))
	mux.HandleFunc("GET /callback", callbackHandler(auth, logins))

	// Start a login the way a browser does. This runs in process: nothing here
	// contacts the provider.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	login := rec.Result()
	if login.StatusCode != http.StatusFound || len(login.Cookies()) != 1 {
		log.Fatalf("Failed to start login: HTTP %d", login.StatusCode)
	}
	authURL, err := login.Location()
	if err != nil {
		log.Fatalf("Failed to read auth URL: %v", err)
	}

	fmt.Println("Login redirects to the authorization URL with PKCE:")
	fmt.Printf("%s\n", authURL)
	fmt.Println()
	fmt.Println("OAuth Flow Steps:")
	fmt.Println("  1. Set a session cookie and redirect user to the authorization URL")
	fmt.Println("  2. User authenticates with Microsoft")
	fmt.Println("  3. User grants consent to requested scopes")
	fmt.Println("  4. Microsoft redirects to your callback URL with code")
	fmt.Println("  5. Check the session cookie, state and code")
	fmt.Println("  6. Exchange code for tokens using ExchangeAuthorizationCodePKCE()")
	fmt.Println()

	// Without a real login the callbacks to show are the refused ones. None of
	// them uses up the login that the legitimate browser still has to finish.
	cookie, state := login.Cookies()[0], authURL.Query().Get("state")
	session := cookie.Value
	refuse := func(name string, cookie *http.Cookie, query url.Values) {
		req := httptest.NewRequest(http.MethodGet, "/callback?"+query.Encode(), nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !logins.has(session) {
			log.Fatalf("Callback %s: HTTP %d, want a refusal that keeps the login", name, rec.Code)
		}
		fmt.Printf("Callback %s: HTTP %d, login still pending\n", name, rec.Code)
	}
	refuse("without the session cookie", nil, url.Values{"code": {"stolen"}, "state": {state}})
	refuse("with a wrong state", cookie, url.Values{"code": {"stolen"}, "state": {"forged"}})
	refuse("without a code", cookie, url.Values{"state": {state}})
	fmt.Println()

	fmt.Println("Code exchange in the callback handler, once the checks pass:")
	fmt.Println()
	fmt.Println("  token, err := auth.ExchangeAuthorizationCodePKCE(r.Context(), code, verifier)")
	fmt.Println("  if err != nil {")
	fmt.Println("      http.Error(w, \"Failed to exchange code\", http.StatusInternalServerError)")
	fmt.Println("      return")
	fmt.Println("  }")
	fmt.Println("  defer token.Destroy()")
	fmt.Println("  // token.AccessToken(), token.IDToken(), token.RefreshToken() lend")
	fmt.Println("  // enclaves: read them only inside WithBytes")
}

// loginHandler starts a login: it remembers the state and verifier under a new
// session, gives the browser that session's cookie, and redirects it to the
// provider.
func loginHandler(auth *oauth.Authenticator, logins *pendingLogins) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The state travels in URLs, so the cookie carries a separate value:
		// knowing the state is not enough to finish the login.
		session, state := randomToken(), randomToken()

		// The verifier comes back in protected memory. The second parameter
		// allows additional query parameters.
		authURL, verifier, err := auth.BuildAuthURLPKCE(state, map[string]string{
			"prompt": "consent", // Force consent screen
		})
		if err != nil {
			http.Error(w, "Failed to start login", http.StatusInternalServerError)
			return
		}
		if !logins.add(session, state, verifier) {
			destroy(verifier)
			http.Error(w, "Too many logins in progress", http.StatusServiceUnavailable)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookie,
			Value:    session,
			Path:     "/callback",
			MaxAge:   int(loginTTL.Seconds()),
			HttpOnly: true,
			// Lax, not Strict: the provider's redirect is a cross-site navigation.
			SameSite: http.SameSiteLaxMode,
			// Some browsers drop a Secure cookie on plain HTTP, even from
			// localhost. If yours does, set this to false for the local run
			// only, or serve localhost over HTTPS.
			Secure: true,
		})
		http.Redirect(w, r, authURL, http.StatusFound)
	}
}

// callbackHandler answers the provider's redirect. Only the browser that
// started a login can finish it, and only once.
func callbackHandler(auth *oauth.Authenticator, logins *pendingLogins) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Error(w, "No login in progress", http.StatusBadRequest)
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing code", http.StatusBadRequest)
			return
		}
		verifier, ok := logins.take(cookie.Value, r.URL.Query().Get("state"))
		if !ok {
			http.Error(w, "Invalid session or state", http.StatusBadRequest)
			return
		}

		// The exchange consumes the verifier, whether it succeeds or fails.
		token, err := auth.ExchangeAuthorizationCodePKCE(r.Context(), code, verifier)
		if err != nil {
			http.Error(w, "Failed to exchange code", http.StatusInternalServerError)
			return
		}
		defer token.Destroy()

		// token.AccessToken(), IDToken() and RefreshToken() lend enclaves;
		// read one only inside WithBytes, at the point you use it
		fmt.Fprintln(w, "Login complete")
	}
}

// pendingLogin is a login that waits for its callback.
type pendingLogin struct {
	state    string
	verifier *oauth.Verifier
	expiry   *time.Timer
}

// pendingLogins holds the pending logins by session. It lives in process
// because a verifier cannot leave protected memory.
type pendingLogins struct {
	mu        sync.Mutex
	bySession map[string]pendingLogin
}

// add stores a login until it is taken or loginTTL passes. It reports false
// when the store is full; the verifier then still belongs to the caller.
func (p *pendingLogins) add(session, state string, verifier *oauth.Verifier) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.bySession) >= maxLogins {
		return false
	}
	expiry := time.AfterFunc(loginTTL, func() { p.drop(session) })
	p.bySession[session] = pendingLogin{state: state, verifier: verifier, expiry: expiry}
	return true
}

// take removes the session's login and returns its verifier if state matches.
// On a mismatch the login stays. The check and the removal share one lock, so
// two callbacks cannot both take a login.
func (p *pendingLogins) take(session, state string) (*oauth.Verifier, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	login, ok := p.bySession[session]
	if !ok || subtle.ConstantTimeCompare([]byte(state), []byte(login.state)) != 1 {
		return nil, false
	}
	login.expiry.Stop()
	delete(p.bySession, session)
	return login.verifier, true
}

// has reports whether the session's login is still pending.
func (p *pendingLogins) has(session string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.bySession[session]
	return ok
}

// drop removes an expired login and destroys its verifier.
func (p *pendingLogins) drop(session string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if login, ok := p.bySession[session]; ok {
		delete(p.bySession, session)
		destroy(login.verifier)
	}
}

// close drops every login that is still pending.
func (p *pendingLogins) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for session, login := range p.bySession {
		login.expiry.Stop()
		delete(p.bySession, session)
		destroy(login.verifier)
	}
}

func destroy(verifier *oauth.Verifier) {
	if err := verifier.Destroy(); err != nil {
		log.Printf("Failed to destroy verifier: %v", err)
	}
}

// randomToken returns 32 random bytes as base64url.
func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b) // never returns an error: it ends the program instead
	return base64.RawURLEncoding.EncodeToString(b)
}

func googleExample() {
	fmt.Println("--- Example 2: Google OAuth with PKCE ---")

	// Configure OAuth for Google
	config := &oauth.Config{
		Provider:    oauth.Google(),
		Flow:        oauth.FlowAuthorizationCode,
		ClientID:    "your-google-client-id.apps.googleusercontent.com",
		RedirectURL: "http://localhost:8080/callback",
		Scopes:      []string{"openid", "profile", "email"},
	}

	auth, err := oauth.NewAuthenticator(config)
	if err != nil {
		log.Fatalf("Failed to create authenticator: %v", err)
	}
	defer auth.Close()

	// A fresh state for this login. A server keeps it, with the verifier, under
	// the browser's session: see loginHandler.
	state := randomToken()

	// Build authorization URL with PKCE
	authURL, verifier, err := auth.BuildAuthURLPKCE(state, map[string]string{
		"access_type": "offline", // Request refresh token
		"prompt":      "consent", // Force consent to get refresh token
	})
	if err != nil {
		log.Fatalf("Failed to build auth URL: %v", err)
	}
	defer verifier.Destroy()

	fmt.Println("Google Sign-In URL with PKCE:")
	fmt.Printf("%s\n", authURL)
	fmt.Println()
	// The verifier is a bearer credential for the length of the flow, so %v
	// renders a redaction, not its value.
	fmt.Printf("Code verifier (held in protected memory): %v\n", verifier)
	fmt.Println()
	fmt.Println("Additional Google-specific parameters:")
	fmt.Println("  - access_type=offline: Request refresh token")
	fmt.Println("  - prompt=consent: Force consent screen")
	fmt.Println("  - prompt=select_account: Allow account selection")
	fmt.Println()
	fmt.Println("PKCE security benefits:")
	fmt.Println("  - Prevents authorization code interception")
	fmt.Println("  - No client secret needed (safe for public clients)")
	fmt.Println("  - Cryptographic proof of code ownership")
	fmt.Println("  - Required for mobile apps and SPAs")
	fmt.Println("  - Recommended for all OAuth 2.0 clients")
	fmt.Println()
	fmt.Println("To implement full OAuth flow:")
	fmt.Println("  1. Generate a fresh state, and hold it and the verifier in process under a new session")
	fmt.Println("  2. Set the session cookie and redirect user to authURL")
	fmt.Println("  3. Implement callback handler at redirect URL")
	fmt.Println("  4. Find the login by session cookie, and validate state matches")
	fmt.Println("  5. Exchange code for tokens using the held verifier")
	fmt.Println("  6. Store tokens securely (encrypted, HTTP-only cookies)")
	fmt.Println("  7. Use refresh token to get new access tokens")
}
