package oauth

import "errors"

var (
	// ErrMissingToken indicates no token was provided for validation.
	ErrMissingToken = errors.New("oauth: missing token")

	// ErrInvalidToken indicates the token was refused: it is malformed or not yet
	// valid, its signature is not accepted, its issuer or audience is wrong, or
	// an introspection reply with status 200 has active false, also beside an
	// error member, or has neither active nor an error member. An active of
	// null, and an error of null or "", count as absent. Any other reply with an
	// error member, and one that cannot be decoded, is a failed introspection:
	// ErrIntrospectionFailed.
	ErrInvalidToken = errors.New("oauth: invalid token")

	// ErrExpiredToken indicates the token has expired, by the exp of the JWT or
	// of the introspection reply. An expired ID token matches it beside
	// ErrOIDCInvalidIDToken.
	ErrExpiredToken = errors.New("oauth: token expired")

	// ErrInvalidConfiguration indicates the authenticator configuration is invalid.
	ErrInvalidConfiguration = errors.New("oauth: invalid configuration")

	// ErrProviderNotSupported is exported, but no function of this package
	// returns it.
	ErrProviderNotSupported = errors.New("oauth: provider not supported")

	// ErrFlowNotSupported indicates the requested OAuth flow is not supported.
	ErrFlowNotSupported = errors.New("oauth: flow not supported")

	// ErrInvalidClaims indicates the token claims are invalid or missing required fields.
	ErrInvalidClaims = errors.New("oauth: invalid claims")

	// ErrIntrospectionFailed indicates token introspection failed.
	ErrIntrospectionFailed = errors.New("oauth: introspection failed")

	// ErrJWKSFetchFailed indicates JWKS retrieval failed.
	ErrJWKSFetchFailed = errors.New("oauth: jwks fetch failed")

	// ErrTokenExchangeFailed indicates OAuth token exchange failed.
	ErrTokenExchangeFailed = errors.New("oauth: token exchange failed")

	// ErrCredentialUnavailable indicates a credential enclave an operation needed
	// was nil or had already been destroyed.
	ErrCredentialUnavailable = errors.New("oauth: credential is missing or destroyed")

	// ErrCredentialChanged indicates a credential enclave reported a different
	// size while a request body was being assembled from it than when the body
	// was measured. Enclaves are immutable, so this is a defect, never a race a
	// caller can win.
	ErrCredentialChanged = errors.New("oauth: credential changed size while a request was assembled")

	// ErrMalformedTokenResponse indicates a token endpoint returned a credential
	// field that is not a JSON string.
	ErrMalformedTokenResponse = errors.New("oauth: malformed credential in token response")

	// ErrCacheClosed indicates an entry was offered to a cache after it was
	// closed. Nothing is stored: a closed cache would never destroy it.
	ErrCacheClosed = errors.New("oauth: cache is closed")

	// ErrRequestBodyReleased indicates the transport read a request body after
	// the call that lent it had returned and the locked buffer was released.
	ErrRequestBodyReleased = errors.New("oauth: request body was released before it was fully written")

	// OIDC-specific errors

	// ErrOIDCNotEnabled indicates OIDC functionality is not enabled.
	ErrOIDCNotEnabled = errors.New("oauth: oidc not enabled")

	// ErrOIDCDiscoveryFailed indicates OIDC discovery document fetch failed.
	ErrOIDCDiscoveryFailed = errors.New("oauth: oidc discovery failed")

	// ErrOIDCInvalidDiscovery indicates the OIDC discovery document is invalid or incomplete.
	ErrOIDCInvalidDiscovery = errors.New("oauth: invalid oidc discovery document")

	// ErrOIDCMissingIDToken indicates no ID token was returned when one was required.
	ErrOIDCMissingIDToken = errors.New("oauth: missing id token")

	// ErrOIDCInvalidIDToken indicates the ID token is invalid or failed validation.
	ErrOIDCInvalidIDToken = errors.New("oauth: invalid id token")

	// ErrOIDCInvalidNonce indicates nonce validation failed.
	ErrOIDCInvalidNonce = errors.New("oauth: invalid nonce")

	// ErrOIDCNonceExpired indicates the nonce has expired.
	ErrOIDCNonceExpired = errors.New("oauth: nonce expired")

	// ErrOIDCNonceNotFound indicates the nonce was not found in the store.
	ErrOIDCNonceNotFound = errors.New("oauth: nonce not found")

	// ErrOIDCNonceStoreClosed indicates a nonce was requested after the
	// authenticator was closed.
	ErrOIDCNonceStoreClosed = errors.New("oauth: nonce store is closed")

	// ErrOIDCInvalidAtHash indicates at_hash validation failed.
	ErrOIDCInvalidAtHash = errors.New("oauth: invalid at_hash")

	// ErrOIDCUnsupportedAtHashAlgorithm indicates the ID token's signing
	// algorithm has no at_hash hash function, so at_hash cannot be checked. It
	// always comes joined with ErrOIDCInvalidAtHash: a check that cannot run
	// rejects the token. Every algorithm the package accepts has a hash, so no
	// exported method returns this error today.
	ErrOIDCUnsupportedAtHashAlgorithm = errors.New("oauth: id token algorithm has no at_hash hash")

	// ErrOIDCAuthTimeTooOld indicates the auth_time is older than max_age.
	ErrOIDCAuthTimeTooOld = errors.New("oauth: authentication too old")

	// ErrOIDCInvalidACR indicates the acr claim doesn't match required values.
	ErrOIDCInvalidACR = errors.New("oauth: invalid acr")

	// ErrOIDCUserInfoFailed indicates UserInfo endpoint request failed.
	ErrOIDCUserInfoFailed = errors.New("oauth: userinfo request failed")

	// ErrOIDCInvalidUserInfo indicates UserInfo response is invalid.
	ErrOIDCInvalidUserInfo = errors.New("oauth: invalid userinfo response")
)
