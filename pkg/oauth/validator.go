package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
	"github.com/jeremyhahn/go-enclave"
)

// asymmetricJWTAlgorithms is the JWS algorithm allowlist for every JWT this
// package verifies — access tokens and ID tokens alike. Only asymmetric
// algorithms verified against the provider's JWKS are admitted: "none" and the
// HMAC family are refused, so a token cannot choose an algorithm that turns a
// public key into a shared secret (alg confusion).
var asymmetricJWTAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"ES256", "ES384", "ES512",
	"PS256", "PS384", "PS512",
}

// tokenValidator handles token validation using JWT and/or introspection.
type tokenValidator struct {
	config     *Config
	httpClient HTTPClient
	jwks       keyfunc.Keyfunc
	stopJWKS   context.CancelFunc // ends the key refresh goroutine
	jwksMu     sync.RWMutex
}

// newTokenValidator creates a new token validator.
func newTokenValidator(config *Config, httpClient HTTPClient) (*tokenValidator, error) {
	v := &tokenValidator{
		config:     config,
		httpClient: httpClient,
	}

	// Initialize JWKS if needed for JWT validation
	if config.Validation.Method == ValidationJWT || config.Validation.Method == ValidationHybrid {
		if err := v.initJWKS(context.Background()); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrJWKSFetchFailed, err)
		}
	}

	return v, nil
}

// validationMethods maps each validation method to the function that applies
// it. The token is borrowed by every one of them.
var validationMethods = map[ValidationMethod]func(v *tokenValidator, ctx context.Context, token enclave.ByteAccess) (*TokenClaims, error){
	ValidationJWT:           (*tokenValidator).validateJWT,
	ValidationIntrospection: (*tokenValidator).introspectToken,
	ValidationHybrid:        (*tokenValidator).validateHybrid,
}

// validate validates a token using the configured method. The token is
// borrowed, not destroyed.
func (v *tokenValidator) validate(ctx context.Context, token enclave.ByteAccess) (*TokenClaims, error) {
	if !credential.Alive(token) {
		return nil, ErrMissingToken
	}

	method, ok := validationMethods[v.config.Validation.Method]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrInvalidConfiguration, v.config.Validation.Method)
	}
	return method(v, ctx, token)
}

// validateHybrid tries JWT validation first and falls back to introspection
// when an introspection endpoint is configured.
func (v *tokenValidator) validateHybrid(ctx context.Context, token enclave.ByteAccess) (*TokenClaims, error) {
	claims, err := v.validateJWT(ctx, token)
	if err == nil {
		return claims, nil
	}
	if v.config.Validation.IntrospectionURL != "" {
		return v.introspectToken(ctx, token)
	}
	return nil, err
}

// validateJWT validates a JWT held in an enclave.
func (v *tokenValidator) validateJWT(ctx context.Context, token enclave.ByteAccess) (*TokenClaims, error) {
	var claims *TokenClaims
	err := credential.WithBytes(token, func(b []byte) error {
		// Residue (JWT parse boundary): golang-jwt parses only from a string.
		var err error
		claims, err = v.validateJWTString(ctx, string(b))
		return err
	})
	if errors.Is(err, enclave.ErrEnclaveDestroyed) {
		return nil, ErrMissingToken
	}
	return claims, err
}

// validateJWTString validates a JWT token locally using JWKS. It is the parse
// boundary: tokenString is the residue copy validateJWT and the OIDC validator
// make for golang-jwt, and must not be taken from anywhere else.
func (v *tokenValidator) validateJWTString(ctx context.Context, tokenString string) (*TokenClaims, error) {
	jwks, err := v.keySet()
	if err != nil {
		return nil, err
	}
	return v.validateJWTWith(jwks, tokenString)
}

// keySet returns the key set as it is now. A Close that comes later does not
// change the returned value, so a caller that needs the key set more than once
// takes it once; after Close the key set is gone and keySet fails.
func (v *tokenValidator) keySet() (keyfunc.Keyfunc, error) {
	v.jwksMu.RLock()
	jwks := v.jwks
	v.jwksMu.RUnlock()

	if jwks == nil {
		return nil, fmt.Errorf("%w: jwks not initialized", ErrJWKSFetchFailed)
	}
	return jwks, nil
}

// parseVerifiedJWT parses a JWT, verifies its signature with keyfunc and
// compares its exp and nbf with the clock. It holds the parser options and the
// error mapping for access tokens and ID tokens alike: only the algorithms in
// asymmetricJWTAlgorithms are admitted, and clockSkew is the tolerance. The
// error matches ErrExpiredToken for an expired token, else ErrInvalidToken.
func parseVerifiedJWT(tokenString string, keyfunc jwt.Keyfunc, clockSkew time.Duration) (*jwt.Token, error) {
	token, err := jwt.Parse(tokenString, keyfunc,
		jwt.WithValidMethods(asymmetricJWTAlgorithms),
		jwt.WithLeeway(clockSkew),
	)
	if errors.Is(err, jwt.ErrTokenExpired) {
		return nil, ErrExpiredToken
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if !token.Valid {
		return nil, ErrInvalidToken
	}
	return token, nil
}

// validateJWTWith validates a JWT with the key set jwks, taken by keySet.
func (v *tokenValidator) validateJWTWith(jwks keyfunc.Keyfunc, tokenString string) (*TokenClaims, error) {
	token, err := parseVerifiedJWT(tokenString, jwks.Keyfunc, v.config.Validation.ClockSkew)
	if err != nil {
		return nil, err
	}

	// Extract claims
	claims, err := claimsFromJWT(token)
	if err != nil {
		return nil, err
	}

	// Validate issuer if configured
	if v.config.Validation.Issuer != "" && claims.Issuer != v.config.Validation.Issuer {
		return nil, fmt.Errorf("%w: invalid issuer", ErrInvalidToken)
	}

	if err := v.checkAudience(claims.Audience); err != nil {
		return nil, err
	}

	// Validate required claims
	if err := v.validateRequiredClaims(claims); err != nil {
		return nil, err
	}

	// The parser compared exp and nbf already, except an exp of 0, which it
	// takes for an absent one
	if !claims.ValidWithClockSkew(v.config.Validation.ClockSkew) {
		return nil, ErrExpiredToken
	}

	return claims, nil
}

// introspectToken validates a token using OAuth introspection endpoint. The
// token is form-escaped from its enclave into a locked request body.
func (v *tokenValidator) introspectToken(ctx context.Context, token enclave.ByteAccess) (*TokenClaims, error) {
	if v.config.Validation.IntrospectionURL == "" {
		return nil, fmt.Errorf("%w: introspection url not configured", ErrInvalidConfiguration)
	}

	public := url.Values{}
	public.Set("token_type_hint", "access_token")

	var claims *TokenClaims
	err := withFormBody(public, []sealedFormField{{name: "token", value: token}}, func(body []byte) error {
		var err error
		claims, err = v.sendIntrospection(ctx, body)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrIntrospectionFailed) || errors.Is(err, ErrInvalidToken) ||
			errors.Is(err, ErrExpiredToken) || errors.Is(err, ErrInvalidClaims) {
			return nil, err
		}
		return nil, errors.Join(ErrIntrospectionFailed, err)
	}
	return claims, nil
}

// sendIntrospection posts a locked introspection body, authenticating with the
// client secret, and converts the response to claims. body is borrowed, as in
// sendTokenRequest.
func (v *tokenValidator) sendIntrospection(ctx context.Context, body []byte) (*TokenClaims, error) {
	req, reader, err := newFormRequest(ctx, v.config.Validation.IntrospectionURL, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntrospectionFailed, err)
	}
	defer reader.release()

	if err := credential.WithBytes(v.config.ClientSecret, func(clientSecret []byte) error {
		// Residue R5: net/http carries Basic credentials only as a header string.
		req.SetBasicAuth(v.config.ClientID, string(clientSecret))
		return nil
	}); err != nil {
		return nil, errors.Join(ErrIntrospectionFailed, ErrCredentialUnavailable, err)
	}

	// Execute request
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIntrospectionFailed, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, readStatusError(ErrIntrospectionFailed, resp)
	}

	reply, _, err := readReply(ErrIntrospectionFailed, resp)
	if err != nil {
		return nil, err
	}
	defer enclave.Wipe(reply)

	claims, err := v.introspectionClaims(reply)
	var rejected *claimError
	if errors.As(err, &rejected) {
		// A claim of this reply refused the token: name the reply's status.
		return nil, fmt.Errorf("%w: status %d: %s", rejected.sentinel, http.StatusOK, rejected.reason)
	}
	return claims, err
}

// introspectionClaims converts the body of an introspection reply with status
// 200 to claims and checks them.
func (v *tokenValidator) introspectionClaims(reply []byte) (*TokenClaims, error) {
	// The verdict and the error member are read before, and apart from, the
	// optional claims, so that a malformed claim cannot hide them. An error is
	// a failed introspection, not a verdict on the token, unless the reply
	// also says that the token is inactive. Then the token is refused, and
	// the error keeps the status and the code.
	var verdict struct {
		Active *bool `json:"active"`
	}
	verdictErr := json.Unmarshal(reply, &verdict)
	replyErr := errorInReply(ErrIntrospectionFailed, http.StatusOK, reply)
	inactive := verdictErr == nil && verdict.Active != nil && !*verdict.Active
	switch {
	case inactive && replyErr != nil:
		return nil, errorInReply(ErrInvalidToken, http.StatusOK, reply)
	case replyErr != nil:
		return nil, replyErr
	case verdictErr != nil:
		return nil, undecodableError(ErrIntrospectionFailed, http.StatusOK)
	case inactive || verdict.Active == nil:
		return nil, fmt.Errorf("%w: status %d: the token is not active", ErrInvalidToken, http.StatusOK)
	}

	var result struct {
		Scope         string           `json:"scope"`
		ClientID      string           `json:"client_id"`
		Username      string           `json:"username"`
		TokenType     string           `json:"token_type"`
		Exp           *int64           `json:"exp"` // nil when absent or null
		Iat           int64            `json:"iat"`
		Nbf           *int64           `json:"nbf"` // nil when absent or null
		Sub           string           `json:"sub"`
		Aud           suppliedAudience `json:"aud"` // a string or an array (RFC 7662 section 2.2)
		Iss           suppliedIssuer   `json:"iss"`
		Jti           string           `json:"jti"`
		Email         string           `json:"email"`
		EmailVerified suppliedBool     `json:"email_verified"`
		Name          string           `json:"name"`
	}
	if err := json.Unmarshal(reply, &result); err != nil {
		return nil, undecodableError(ErrIntrospectionFailed, http.StatusOK)
	}

	// RFC 7662 makes iss optional, so an absent iss is accepted. A supplied
	// one, even "" or null, must be the configured issuer: hybrid validation
	// falls back here for a JWT whose issuer it refused.
	if result.Iss.supplied && v.config.Validation.Issuer != "" && result.Iss.value != v.config.Validation.Issuer {
		return nil, &claimError{sentinel: ErrInvalidToken, reason: "invalid issuer"}
	}

	// Convert to TokenClaims
	claims := &TokenClaims{
		Subject:       result.Sub,
		Issuer:        result.Iss.value,
		Audience:      result.Aud.values,
		Email:         result.Email,
		EmailVerified: result.EmailVerified.value,
		Name:          result.Name,
		Custom:        make(map[string]interface{}),

		emailVerifiedSupplied: result.EmailVerified.supplied,
	}

	if result.Username != "" && claims.Subject == "" {
		claims.Subject = result.Username
	}

	if result.Exp != nil {
		claims.ExpiresAt = replyTime(*result.Exp)
	}

	if result.Iat > 0 {
		claims.IssuedAt = time.Unix(result.Iat, 0)
	}

	if result.Nbf != nil {
		claims.NotBefore = replyTime(*result.Nbf)
	}

	if result.Scope != "" {
		claims.Scopes = splitScopes(result.Scope)
	}

	// RFC 7662 makes aud optional, so an absent aud is accepted. A supplied one,
	// even [], "", [""] or null, must contain the configured audience.
	if result.Aud.supplied {
		if err := v.checkAudience(claims.Audience); err != nil {
			return nil, err
		}
	}

	// Validate required claims
	if err := v.validateRequiredClaims(claims); err != nil {
		return nil, err
	}

	// RFC 7662 makes exp and nbf optional, so only supplied ones are compared
	// with the clock.
	if err := v.checkTimes(claims); err != nil {
		return nil, err
	}

	return claims, nil
}

// checkTimes refuses the claims of an introspection reply that are expired or
// not yet valid, with ClockSkew as the tolerance.
func (v *tokenValidator) checkTimes(claims *TokenClaims) error {
	skew := v.config.Validation.ClockSkew
	expiry := &TokenClaims{ExpiresAt: claims.ExpiresAt}
	if !expiry.ValidWithClockSkew(skew) {
		return &claimError{sentinel: ErrExpiredToken, reason: "exp is in the past"}
	}
	if !claims.ValidWithClockSkew(skew) {
		return &claimError{sentinel: ErrInvalidToken, reason: "nbf is in the future"}
	}
	return nil
}

// maxReplyTime is the start of the year 9999, in seconds since the epoch.
const maxReplyTime = 253370764800

// replyTime converts a supplied exp or nbf of an introspection reply. Values
// before the epoch or after maxReplyTime become that bound: they keep their
// meaning for the comparison with the clock, while time.Time would overflow,
// or take one of them for an unset time, and the cache could not encode them.
func replyTime(seconds int64) time.Time {
	return time.Unix(min(max(seconds, 0), maxReplyTime), 0)
}

// suppliedAudience is the aud member of an introspection reply. supplied is
// set whenever the member is present, null included, so that an empty value
// is told apart from an absent one.
type suppliedAudience struct {
	values   jwt.ClaimStrings
	supplied bool
}

// UnmarshalJSON implements json.Unmarshaler. encoding/json calls it for null
// too, since the field is not a pointer.
func (a *suppliedAudience) UnmarshalJSON(data []byte) error {
	// encoding/json decodes a repeated member into the same field, so an
	// earlier occurrence must not survive a later one.
	a.supplied = true
	a.values = nil
	if string(data) == "null" {
		return nil
	}
	return a.values.UnmarshalJSON(data)
}

// suppliedIssuer is the iss member of an introspection reply. supplied is set
// whenever the member is present, null included, so that an empty value is
// told apart from an absent one.
type suppliedIssuer struct {
	value    string
	supplied bool
}

// UnmarshalJSON implements json.Unmarshaler. encoding/json calls it for null
// too, since the field is not a pointer.
func (i *suppliedIssuer) UnmarshalJSON(data []byte) error {
	// encoding/json decodes a repeated member into the same field, so an
	// earlier occurrence must not survive a later one.
	i.supplied = true
	i.value = ""
	if string(data) == "null" {
		return nil
	}
	return json.Unmarshal(data, &i.value)
}

// suppliedBool is a bool member of an introspection reply, such as
// email_verified. supplied is set only for a bool value, so that an absent or
// null member is told apart from an explicit false.
type suppliedBool struct {
	value    bool
	supplied bool
}

// UnmarshalJSON implements json.Unmarshaler. encoding/json calls it for null
// too, since the field is not a pointer. A value that is neither a bool nor
// null fails the decoding, as it did for a plain bool field.
func (b *suppliedBool) UnmarshalJSON(data []byte) error {
	// encoding/json decodes a repeated member into the same field, so the
	// last occurrence decides, a null one included.
	b.supplied = false
	b.value = false
	if string(data) == "null" {
		return nil
	}
	if err := json.Unmarshal(data, &b.value); err != nil {
		return err
	}
	b.supplied = true
	return nil
}

// claimError refuses a token by one of its claims. Its text is the sentinel's
// and the reason, as for a JWT; the introspection path adds the reply's
// status between them.
type claimError struct {
	sentinel error
	reason   string
}

func (e *claimError) Error() string { return e.sentinel.Error() + ": " + e.reason }

func (e *claimError) Unwrap() error { return e.sentinel }

// checkAudience refuses an audience that does not contain the configured one.
// Without a configured audience every audience passes.
func (v *tokenValidator) checkAudience(audience []string) error {
	if v.config.Validation.Audience != "" && !containsString(audience, v.config.Validation.Audience) {
		return &claimError{sentinel: ErrInvalidToken, reason: "invalid audience"}
	}
	return nil
}

// initJWKS initializes the JWKS key set.
func (v *tokenValidator) initJWKS(ctx context.Context) error {
	if v.config.Validation.JWKSURL == "" {
		return fmt.Errorf("jwks url is required")
	}

	// The key set refreshes itself in a goroutine that runs until ctx ends.
	ctx, stop := context.WithCancel(ctx)
	jwks, err := keyfunc.NewDefaultCtx(ctx, []string{v.config.Validation.JWKSURL})
	if err != nil {
		stop()
		return err
	}

	v.jwksMu.Lock()
	v.jwks = jwks
	v.stopJWKS = stop
	v.jwksMu.Unlock()

	return nil
}

// validateRequiredClaims checks if all required claims are present.
func (v *tokenValidator) validateRequiredClaims(claims *TokenClaims) error {
	if len(v.config.Validation.RequiredClaims) == 0 {
		return nil
	}

	// Build a map of all available claims
	availableClaims := map[string]bool{
		"sub":            claims.Subject != "",
		"iss":            claims.Issuer != "",
		"aud":            len(claims.Audience) > 0,
		"exp":            !claims.ExpiresAt.IsZero(),
		"iat":            !claims.IssuedAt.IsZero(),
		"nbf":            !claims.NotBefore.IsZero(),
		"email":          claims.Email != "",
		"email_verified": claims.emailVerifiedSupplied, // an explicit false counts as present
		"name":           claims.Name != "",
	}

	// Check custom claims
	for key := range claims.Custom {
		availableClaims[key] = true
	}

	// Verify all required claims are present
	for _, required := range v.config.Validation.RequiredClaims {
		if !availableClaims[required] {
			return &claimError{sentinel: ErrInvalidClaims, reason: "missing required claim " + required}
		}
	}

	return nil
}

// Close stops the key refresh and drops the key set. It is idempotent.
func (v *tokenValidator) Close() {
	v.jwksMu.Lock()
	defer v.jwksMu.Unlock()

	if v.stopJWKS != nil {
		v.stopJWKS()
	}
	v.jwks = nil
}
