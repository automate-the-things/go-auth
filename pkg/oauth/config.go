package oauth

import (
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
	"github.com/jeremyhahn/go-enclave"
)

// FlowType identifies the OAuth 2.0 flow to use.
type FlowType string

const (
	// FlowTokenValidation validates existing tokens without issuing new ones.
	FlowTokenValidation FlowType = "token_validation"

	// FlowClientCredentials uses OAuth 2.0 client credentials flow.
	FlowClientCredentials FlowType = "client_credentials"

	// FlowPassword uses OAuth 2.0 resource owner password credentials flow.
	FlowPassword FlowType = "password"

	// FlowAuthorizationCode uses OAuth 2.0 authorization code flow with PKCE.
	FlowAuthorizationCode FlowType = "authorization_code"
)

// ValidationMethod identifies how tokens should be validated.
type ValidationMethod string

const (
	// ValidationJWT performs local JWT validation using JWKS.
	ValidationJWT ValidationMethod = "jwt"

	// ValidationIntrospection performs remote token introspection.
	ValidationIntrospection ValidationMethod = "introspection"

	// ValidationHybrid attempts JWT first, falls back to introspection.
	ValidationHybrid ValidationMethod = "hybrid"
)

// TokenValidationConfig contains settings for token validation.
type TokenValidationConfig struct {
	// Method determines how tokens are validated. It defaults to
	// ValidationHybrid for FlowTokenValidation. Every other flow has no
	// default and requires a method when OIDC is enabled.
	Method ValidationMethod

	// JWKSURL is the URL to the provider's JWKS endpoint for JWT validation.
	JWKSURL string

	// IntrospectionURL is the URL to the OAuth introspection endpoint.
	IntrospectionURL string

	// Audience specifies the expected audience claim (optional). A JWT must
	// carry it in aud. An introspection reply that supplies aud must contain
	// it, so a supplied empty value ([], "" or [""]) is refused, and so is
	// "aud": null. A reply without the aud member is accepted, because RFC
	// 7662 makes the member optional. Add "aud" to RequiredClaims to refuse
	// such a reply.
	Audience string

	// Issuer specifies the expected issuer claim. When it is empty, Validate
	// sets it to Provider.Issuer(); it stays empty, and iss is not compared,
	// only when the provider has no issuer either. A JWT must carry it in
	// iss. An introspection reply, also the one hybrid validation falls back
	// to, that supplies iss must carry it, so a supplied "" or null is
	// refused. A reply without the iss member is accepted, because RFC 7662
	// makes the member optional. Add "iss" to RequiredClaims to refuse such a
	// reply.
	Issuer string

	// ClockSkew is the tolerance for clock drift between systems wherever a
	// token's times are compared with the clock: exp and nbf of a JWT, of an
	// introspection reply and of a cached token, and also iat and auth_time of
	// an ID token. Default: 60 seconds
	ClockSkew time.Duration

	// RequiredClaims specifies claim names that must be present in the token.
	RequiredClaims []string
}

// CacheConfig contains settings for token caching.
type CacheConfig struct {
	// Enabled determines if caching is active.
	Enabled bool

	// MaxSize is the maximum number of tokens to cache (LRU eviction).
	MaxSize int

	// TTL is how long to cache valid tokens.
	TTL time.Duration
}

// Config contains the complete OAuth authenticator configuration.
type Config struct {
	// Provider is the OAuth provider configuration.
	Provider Provider

	// Flow determines which OAuth flow to use.
	Flow FlowType

	// ClientID is the OAuth client identifier.
	ClientID string

	// ClientSecret is the OAuth client secret, held in locked memory. It is
	// required for the client credentials and password flows and for
	// introspection, and optional for the authorization code flow (a public
	// client has none).
	//
	// NewAuthenticator TAKES OWNERSHIP of it on every return path: the
	// Authenticator destroys it in Close, and NewAuthenticator destroys it
	// itself before returning an error. Do not destroy it, read it, or hand it
	// to a second Authenticator once it has been passed in.
	ClientSecret enclave.ByteAccess

	// Scopes are the OAuth scopes to request.
	Scopes []string

	// RedirectURL is the callback URL for authorization code flow.
	RedirectURL string

	// Validation contains token validation settings.
	Validation TokenValidationConfig

	// Cache contains token caching settings.
	Cache CacheConfig

	// OIDC contains OpenID Connect specific configuration.
	// When nil or OIDC.Enabled=false, operates in pure OAuth 2.0 mode.
	// This is fully backward compatible - existing OAuth-only code is unaffected.
	OIDC *OIDCConfig

	// Timeout is the HTTP client timeout for OAuth requests.
	Timeout time.Duration

	// TLSConfig allows custom TLS configuration.
	TLSConfig *tls.Config

	// InsecureSkipVerify disables TLS certificate verification (not recommended).
	InsecureSkipVerify bool
}

// Validate checks if the configuration is valid for the specified flow.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: config is nil", ErrInvalidConfiguration)
	}

	if c.Provider == nil {
		return fmt.Errorf("%w: provider is required", ErrInvalidConfiguration)
	}

	// The provider's issuer is the expected issuer unless one is set.
	if c.Validation.Issuer == "" {
		c.Validation.Issuer = c.Provider.Issuer()
	}

	if strings.TrimSpace(c.ClientID) == "" {
		return fmt.Errorf("%w: client_id is required", ErrInvalidConfiguration)
	}

	// Validate flow-specific requirements
	switch c.Flow {
	case FlowTokenValidation:
		if err := c.validateTokenValidation(); err != nil {
			return err
		}
	case FlowClientCredentials:
		if err := c.validateClientCredentials(); err != nil {
			return err
		}
	case FlowPassword:
		if err := c.validatePassword(); err != nil {
			return err
		}
	case FlowAuthorizationCode:
		if err := c.validateAuthorizationCode(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: %s", ErrFlowNotSupported, c.Flow)
	}

	// Validate OIDC configuration if enabled
	if c.OIDC != nil && c.OIDC.Enabled {
		if err := c.validateOIDC(); err != nil {
			return err
		}
	}

	// Validate cache config
	if c.Cache.Enabled {
		if c.Cache.MaxSize <= 0 {
			c.Cache.MaxSize = 1000 // Default
		}
		if c.Cache.TTL <= 0 {
			c.Cache.TTL = 5 * time.Minute // Default
		}
	}

	// Set default timeout if not specified
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}

	// Set default clock skew for every flow: each one reads token times.
	if c.Validation.ClockSkew <= 0 {
		c.Validation.ClockSkew = 60 * time.Second
	}

	return nil
}

func (c *Config) validateTokenValidation() error {
	if c.Validation.Method == "" {
		c.Validation.Method = ValidationHybrid // Default
	}

	switch c.Validation.Method {
	case ValidationJWT:
		if strings.TrimSpace(c.Validation.JWKSURL) == "" {
			return fmt.Errorf("%w: jwks_url required for jwt validation", ErrInvalidConfiguration)
		}
	case ValidationIntrospection:
		if strings.TrimSpace(c.Validation.IntrospectionURL) == "" {
			return fmt.Errorf("%w: introspection_url required for introspection validation", ErrInvalidConfiguration)
		}
		if !credential.Alive(c.ClientSecret) {
			return fmt.Errorf("%w: client_secret required for introspection", ErrInvalidConfiguration)
		}
	case ValidationHybrid:
		if strings.TrimSpace(c.Validation.JWKSURL) == "" {
			return fmt.Errorf("%w: jwks_url required for hybrid validation", ErrInvalidConfiguration)
		}
		// Introspection URL is optional for hybrid (JWT-only fallback is acceptable)
	default:
		return fmt.Errorf("%w: validation method %s", ErrInvalidConfiguration, c.Validation.Method)
	}

	return nil
}

func (c *Config) validateClientCredentials() error {
	if !credential.Alive(c.ClientSecret) {
		return fmt.Errorf("%w: client_secret required for client credentials flow", ErrInvalidConfiguration)
	}
	if c.Provider.TokenURL() == "" {
		return fmt.Errorf("%w: token_url required for client credentials flow", ErrInvalidConfiguration)
	}
	return nil
}

func (c *Config) validatePassword() error {
	if !credential.Alive(c.ClientSecret) {
		return fmt.Errorf("%w: client_secret required for password flow", ErrInvalidConfiguration)
	}
	if c.Provider.TokenURL() == "" {
		return fmt.Errorf("%w: token_url required for password flow", ErrInvalidConfiguration)
	}
	return nil
}

func (c *Config) validateAuthorizationCode() error {
	if strings.TrimSpace(c.RedirectURL) == "" {
		return fmt.Errorf("%w: redirect_url required for authorization code flow", ErrInvalidConfiguration)
	}
	if c.Provider.AuthURL() == "" {
		return fmt.Errorf("%w: auth_url required for authorization code flow", ErrInvalidConfiguration)
	}
	if strings.Contains(c.Provider.AuthURL(), "#") {
		// RFC 6749 section 3.1: the parameters would land behind the "#".
		return fmt.Errorf("%w: auth_url must not have a fragment", ErrInvalidConfiguration)
	}
	if c.Provider.TokenURL() == "" {
		return fmt.Errorf("%w: token_url required for authorization code flow", ErrInvalidConfiguration)
	}
	return nil
}

func (c *Config) validateOIDC() error {
	if c.OIDC == nil {
		return nil
	}

	// ID tokens are checked by the token validator, which exists only when a
	// method is set. validateTokenValidation has already applied its default.
	if c.Validation.Method == "" {
		return fmt.Errorf("%w: validation method required for oidc", ErrInvalidConfiguration)
	}

	// Set defaults for OIDC configuration
	if c.OIDC.DiscoveryCacheTTL <= 0 {
		c.OIDC.DiscoveryCacheTTL = 24 * time.Hour
	}

	if c.OIDC.NonceLifetime <= 0 {
		c.OIDC.NonceLifetime = 10 * time.Minute
	}

	if c.OIDC.UserInfo.CacheTTL <= 0 {
		c.OIDC.UserInfo.CacheTTL = 5 * time.Minute
	}

	if c.OIDC.UserInfo.CacheMaxSize <= 0 {
		c.OIDC.UserInfo.CacheMaxSize = defaultUserInfoCacheMaxSize
	}

	if c.OIDC.UserInfo.Timeout <= 0 {
		c.OIDC.UserInfo.Timeout = 10 * time.Second
	}

	// If discovery is enabled, we need an issuer. Validate has already set
	// the provider's issuer when none was given.
	if !c.OIDC.SkipDiscovery && c.Validation.Issuer == "" {
		return fmt.Errorf("%w: issuer required for oidc discovery", ErrInvalidConfiguration)
	}

	// If discovery is skipped, manual configuration must be provided
	if c.OIDC.SkipDiscovery && c.OIDC.Discovery == nil {
		return fmt.Errorf("%w: oidc discovery document required when discovery is disabled", ErrInvalidConfiguration)
	}

	return nil
}
