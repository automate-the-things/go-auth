package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
	"github.com/jeremyhahn/go-enclave"
)

// flowHandler manages OAuth 2.0 flows for obtaining tokens.
type flowHandler struct {
	config     *Config
	httpClient HTTPClient
}

// newFlowHandler creates a new OAuth flow handler.
func newFlowHandler(config *Config, httpClient HTTPClient) *flowHandler {
	return &flowHandler{
		config:     config,
		httpClient: httpClient,
	}
}

// clientSecretFields returns the client_secret form field, or none for a
// public client. A secret that was configured and has since been destroyed —
// by Close — is still returned, so the request fails closed with
// ErrCredentialUnavailable instead of silently going out unauthenticated.
func (f *flowHandler) clientSecretFields() []sealedFormField {
	if f.config.ClientSecret == nil {
		return nil
	}
	return []sealedFormField{{name: "client_secret", value: f.config.ClientSecret}}
}

// authorizationCodeFields returns the public form fields of an authorization
// code exchange, with or without PKCE.
func (f *flowHandler) authorizationCodeFields(code string) url.Values {
	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	data.Set("client_id", f.config.ClientID)
	data.Set("redirect_uri", f.config.RedirectURL)

	return data
}

// setScope adds the configured scopes to values, space-separated. With none
// configured the parameter is left out.
func (f *flowHandler) setScope(values url.Values) {
	if len(f.config.Scopes) > 0 {
		values.Set("scope", strings.Join(f.config.Scopes, " "))
	}
}

// exchangeAuthorizationCode exchanges an authorization code for tokens without
// PKCE.
func (f *flowHandler) exchangeAuthorizationCode(ctx context.Context, code string) (*Token, error) {
	if strings.TrimSpace(code) == "" {
		return nil, fmt.Errorf("%w: authorization code is required", ErrTokenExchangeFailed)
	}

	return f.postTokenRequest(ctx, f.authorizationCodeFields(code), f.clientSecretFields())
}

// exchangeAuthorizationCodePKCE exchanges an authorization code for tokens with
// a PKCE verifier held in protected memory.
//
// The verifier is checked against RFC 7636 inside its enclave and then
// form-escaped from the enclave straight into the locked request body — see
// withFormBody. Every character the check admits is unreserved, so the escape
// is a copy.
func (f *flowHandler) exchangeAuthorizationCodePKCE(ctx context.Context, code string, verifier enclave.ByteAccess) (*Token, error) {
	if strings.TrimSpace(code) == "" {
		return nil, fmt.Errorf("%w: authorization code is required", ErrTokenExchangeFailed)
	}

	if verifier == nil || verifier.Size() == 0 {
		return nil, fmt.Errorf("%w: code verifier is missing or already destroyed", ErrTokenExchangeFailed)
	}

	if err := credential.WithBytes(verifier, validatePKCEVerifier); err != nil {
		return nil, errors.Join(ErrTokenExchangeFailed, err)
	}

	sealed := append(f.clientSecretFields(), sealedFormField{name: "code_verifier", value: verifier})
	return f.postTokenRequest(ctx, f.authorizationCodeFields(code), sealed)
}

// authenticateClientCredentials performs the client credentials flow. The
// client secret is required, so it is sent even when nil and fails closed.
func (f *flowHandler) authenticateClientCredentials(ctx context.Context) (*Token, error) {
	data := url.Values{}
	data.Set("grant_type", "client_credentials")
	data.Set("client_id", f.config.ClientID)

	f.setScope(data)

	return f.postTokenRequest(ctx, data, []sealedFormField{
		{name: "client_secret", value: f.config.ClientSecret},
	})
}

// authenticatePassword performs the resource owner password credentials flow.
// The password is borrowed, not destroyed.
func (f *flowHandler) authenticatePassword(ctx context.Context, username string, password enclave.ByteAccess) (*Token, error) {
	if strings.TrimSpace(username) == "" || !credential.Alive(password) {
		return nil, fmt.Errorf("%w: username and password are required", ErrTokenExchangeFailed)
	}

	data := url.Values{}
	data.Set("grant_type", "password")
	data.Set("username", username)
	data.Set("client_id", f.config.ClientID)

	f.setScope(data)

	return f.postTokenRequest(ctx, data, []sealedFormField{
		{name: "password", value: password},
		{name: "client_secret", value: f.config.ClientSecret},
	})
}

// refreshToken uses a refresh token to obtain a new access token. The refresh
// token is borrowed, not destroyed.
func (f *flowHandler) refreshToken(ctx context.Context, refreshToken enclave.ByteAccess) (*Token, error) {
	if !credential.Alive(refreshToken) {
		return nil, fmt.Errorf("%w: refresh token is required", ErrTokenExchangeFailed)
	}

	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("client_id", f.config.ClientID)

	f.setScope(data)

	sealed := append([]sealedFormField{{name: "refresh_token", value: refreshToken}}, f.clientSecretFields()...)
	return f.postTokenRequest(ctx, data, sealed)
}

// postTokenRequest assembles the public and sealed parameters into a locked
// form body, posts it to the token endpoint and parses the token response.
func (f *flowHandler) postTokenRequest(ctx context.Context, public url.Values, sealed []sealedFormField) (*Token, error) {
	tokenURL := f.config.Provider.TokenURL()
	if tokenURL == "" {
		return nil, fmt.Errorf("%w: token url not configured", ErrTokenExchangeFailed)
	}

	var token *Token
	err := withFormBody(public, sealed, func(body []byte) error {
		var err error
		token, err = f.sendTokenRequest(ctx, tokenURL, body)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrTokenExchangeFailed) {
			return nil, err
		}
		// A credential that is missing, an enclave that cannot be opened, or
		// locked pages that cannot be had all fail the exchange — and stay
		// matchable, so ErrLockedMemoryUnavailable still reaches the caller.
		return nil, errors.Join(ErrTokenExchangeFailed, err)
	}

	return token, nil
}

// sendTokenRequest posts an encoded form body to the token endpoint and parses
// the token response.
//
// body is borrowed for the duration of the call and never retained: it is the
// locked scratch buffer withFormBody unmaps as soon as this returns, so keeping
// a reference here would be a use-after-free rather than a stale read. The
// borrowing is enforced rather than promised — see requestBody.
func (f *flowHandler) sendTokenRequest(ctx context.Context, tokenURL string, body []byte) (*Token, error) {
	req, reader, err := newFormRequest(ctx, tokenURL, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTokenExchangeFailed, err)
	}
	defer reader.release()

	req.Header.Set("Accept", "application/json")

	resp, err := f.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenExchangeFailed, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, readStatusError(ErrTokenExchangeFailed, resp)
	}

	// Residue R5: the transport's response copies are not ours; this one is wiped.
	respBody, _, err := readReply(ErrTokenExchangeFailed, resp)
	if err != nil {
		return nil, err
	}
	defer enclave.Wipe(respBody)

	return parseTokenResponse(respBody)
}

// parseTokenResponse decodes a token endpoint response, sealing the access,
// refresh and ID tokens straight into enclaves.
//
// The credentials are decoded as raw JSON and unquoted directly into locked
// pages, so none of them is ever a Go string; the raw copies encoding/json
// makes are wiped before this returns. On any error every enclave already
// created is destroyed. respBody is a reply with status 200, and every error
// names that status.
func parseTokenResponse(respBody []byte) (*Token, error) {
	// Some providers report a failed exchange with status 200. The error
	// member is read on its own, so that a malformed field cannot hide it.
	if err := errorInReply(ErrTokenExchangeFailed, http.StatusOK, respBody); err != nil {
		return nil, err
	}

	var tokenResp struct {
		AccessToken  rawMember `json:"access_token"`
		TokenType    string    `json:"token_type"`
		RefreshToken rawMember `json:"refresh_token"`
		ExpiresIn    int64     `json:"expires_in"`
		Scope        string    `json:"scope"`
		IDToken      rawMember `json:"id_token"`
	}
	defer func() {
		tokenResp.AccessToken.wipe()
		tokenResp.RefreshToken.wipe()
		tokenResp.IDToken.wipe()
	}()

	if err := json.Unmarshal(respBody, &tokenResp); err != nil {
		return nil, undecodableError(ErrTokenExchangeFailed, http.StatusOK)
	}

	token := &Token{TokenType: tokenResp.TokenType}

	fields := []struct {
		raw  rawMember
		dest *enclave.ByteAccess
	}{
		{tokenResp.AccessToken, &token.accessToken},
		{tokenResp.RefreshToken, &token.refreshToken},
		{tokenResp.IDToken, &token.idToken},
	}
	for _, field := range fields {
		sealed, err := sealJSONString(field.raw)
		if err != nil {
			return nil, fmt.Errorf("%w: status %d: %w", ErrTokenExchangeFailed, http.StatusOK, errors.Join(err, token.Destroy()))
		}
		*field.dest = sealed
	}

	if token.accessToken == nil {
		return nil, errors.Join(
			fmt.Errorf("%w: status %d: no access token in response", ErrTokenExchangeFailed, http.StatusOK),
			token.Destroy(),
		)
	}

	if tokenResp.TokenType == "" {
		token.TokenType = "Bearer"
	}

	if tokenResp.ExpiresIn > 0 {
		token.Expiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	}

	if tokenResp.Scope != "" {
		token.Scopes = splitScopes(tokenResp.Scope)
	}

	return token, nil
}

// maxReply bounds every provider reply this package reads. A token,
// introspection, userinfo or discovery reply is a few kilobytes; a provider
// that sends more than 1 MiB is refused, so that it cannot exhaust memory.
const maxReply = 1 << 20

// maxErrorReply bounds how much of a reply with an error status, or of one
// about to be retried, is read: its error member comes first in practice, and
// the rest is not reported.
const maxErrorReply = 64 << 10

// errReplyTooLarge stands for a reply longer than maxReply.
var errReplyTooLarge = errors.New("the reply is too large")

// errUndecodableReply stands for any reply that cannot be decoded. The decoder's
// own text is left out because it can quote the reply.
var errUndecodableReply = errors.New("the reply could not be decoded")

// errUnrecognizedErrorCode stands for an error member that is not one of the
// knownErrorCodes.
var errUnrecognizedErrorCode = errors.New("the reply carries an unrecognized error code")

// knownErrorCodes are the error codes an error text of this package may carry:
// the registered OAuth and OpenID Connect codes and those of the providers this
// package has presets for. Any other value, however well formed, can be a
// credential that the provider repeats, so it never reaches an error text.
var knownErrorCodes = func() map[string]string {
	codes := map[string]string{}
	for _, code := range []string{
		// RFC 6749 sections 4.1.2.1 and 5.2.
		"invalid_request", "unauthorized_client", "access_denied",
		"unsupported_response_type", "invalid_scope", "server_error",
		"temporarily_unavailable", "invalid_client", "invalid_grant",
		"unsupported_grant_type",
		// RFC 6750 section 3.1.
		"invalid_token", "insufficient_scope",
		// RFC 7009 section 2.2.1.
		"unsupported_token_type",
		// RFC 8628 section 3.5.
		"authorization_pending", "slow_down", "expired_token",
		// RFC 8707 section 2.
		"invalid_target",
		// RFC 9449 sections 5 and 8.
		"invalid_dpop_proof", "use_dpop_nonce",
		// OpenID Connect Core 1.0 section 3.1.2.6.
		"interaction_required", "login_required", "account_selection_required",
		"consent_required", "invalid_request_uri", "invalid_request_object",
		"request_not_supported", "request_uri_not_supported",
		"registration_not_supported",
		// GitHub.
		"bad_verification_code", "incorrect_client_credentials",
		"redirect_uri_mismatch", "unverified_user_email",
		"incorrect_device_code", "device_flow_disabled",
		// Microsoft.
		"invalid_resource",
		// Google.
		"admin_policy_enforced", "org_internal", "deleted_client",
		// Auth0.
		"mfa_required", "too_many_attempts",
	} {
		codes[code] = code
	}
	return codes
}()

// maxErrorCode bounds the decoded length of an error code; every one of the
// knownErrorCodes is shorter.
const maxErrorCode = 64

// replyErrorCode looks at the raw "error" member of a reply. present reports
// whether the reply carries an error at all: an absent member, null and "" do
// not. code is set only when the member is a JSON string that decodes to one
// of the knownErrorCodes, and is then the list's own string, so that nothing a
// provider sends can reach an error text.
func replyErrorCode(raw []byte) (code string, present bool) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || bytes.Equal(raw, []byte(`""`)) {
		return "", false
	}
	var buf [maxErrorCode]byte
	defer clear(buf[:])
	n, ok := decodeASCIIString(raw, buf[:])
	if !ok {
		return "", true
	}
	// The lookup does not copy the bytes; the code returned is the list's own.
	return knownErrorCodes[string(buf[:n])], true
}

// decodeASCIIString decodes the JSON string raw into buf and returns its
// length. It reports false when raw is not a JSON string, when it decodes to a
// character outside ASCII and when it does not fit in buf: no known error code
// is any of these.
func decodeASCIIString(raw, buf []byte) (int, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return 0, false
	}
	in := raw[1 : len(raw)-1]
	n := 0
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c >= utf8.RuneSelf:
			return 0, false
		case c == '\\':
			if i+1 == len(in) {
				return 0, false
			}
			i++
			switch in[i] {
			case '"', '\\', '/':
				c = in[i]
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'u':
				if len(in)-i < 5 {
					return 0, false
				}
				r := 0
				for _, h := range in[i+1 : i+5] {
					d, ok := hexDigit(h)
					if !ok {
						return 0, false
					}
					r = r<<4 | d
				}
				if r >= utf8.RuneSelf {
					return 0, false
				}
				c = byte(r)
				i += 4
			default:
				return 0, false
			}
		}
		if n == len(buf) {
			return 0, false
		}
		buf[n] = c
		n++
	}
	return n, true
}

// hexDigit returns the value of the hexadecimal digit h.
func hexDigit(h byte) (int, bool) {
	switch {
	case '0' <= h && h <= '9':
		return int(h - '0'), true
	case 'a' <= h && h <= 'f':
		return int(h-'a') + 10, true
	case 'A' <= h && h <= 'F':
		return int(h-'A') + 10, true
	}
	return 0, false
}

// replyError is the error for a reply that carries an error member: the status
// and the code when it is known, otherwise errUnrecognizedErrorCode.
// error_description and every other member are left out, since a provider can
// echo input there.
func replyError(sentinel error, status int, raw []byte) error {
	if code, _ := replyErrorCode(raw); code != "" {
		return fmt.Errorf("%w: status %d: %s", sentinel, status, code)
	}
	return fmt.Errorf("%w: status %d: %w", sentinel, status, errUnrecognizedErrorCode)
}

// replyErrorMember returns the raw "error" member of a JSON reply body. It is
// decoded apart from every other member, so that a member of the wrong type
// beside it cannot hide it. cut reports that body is only the start of the
// reply, cut at maxErrorReply; cutErrorMember then reads it. The caller wipes
// the result.
func replyErrorMember(body []byte, cut bool) rawMember {
	if cut {
		return cutErrorMember(body)
	}
	var reply struct {
		Error rawMember `json:"error"`
	}
	if json.Unmarshal(body, &reply) != nil {
		reply.Error.wipe()
		return nil
	}
	return reply.Error
}

// rawMember is a raw JSON member of a provider's reply, such as a token or an
// error code, which can hold a credential. encoding/json decodes a repeated
// member into the same field, and keys match without regard to case, so the
// last member counts. json.RawMessage would append each value to the earlier
// one's buffer cut to length zero, leaving the tail of a longer earlier value
// beyond the new length, or dropping its buffer unwiped when the new value is
// longer. UnmarshalJSON wipes the earlier value over its full capacity before
// it stores a copy of the new one; the owner calls wipe when done.
type rawMember []byte

// UnmarshalJSON implements json.Unmarshaler. encoding/json calls it for null
// too, since the field is not a pointer, and the member is then "null".
func (m *rawMember) UnmarshalJSON(data []byte) error {
	m.wipe()
	*m = newRawMember(data)
	return nil
}

// newRawMember returns a copy of data in a buffer from memberBuffer, or nil
// for nil.
func newRawMember(data []byte) rawMember {
	if data == nil {
		return nil
	}
	buf := memberBuffer(len(data))
	copy(buf, data)
	return buf
}

// memberBuffer returns a new buffer of n bytes for the value of a rawMember.
// A test replaces it to hold on to every buffer handed out.
var memberBuffer = func(n int) []byte { return make([]byte, n) }

// wipe clears the member over its full capacity and empties it.
func (m *rawMember) wipe() {
	enclave.Wipe((*m)[:cap(*m)])
	*m = nil
}

// cutErrorMember finds the top-level "error" member in body, the start of a
// reply cut at maxErrorReply, which json.Unmarshal would refuse as a whole. It
// walks the members of the top-level object up to the cut and checks each
// complete key and value with json.Valid; a value is skipped, so an "error"
// key nested in another member or written inside a string does not count. A
// member that the cut ends in the middle is not used, and nor is one after the
// cut. When the object holds the key more than once before the cut, the last
// complete member counts, as it does for json.Unmarshal; when the text before
// the cut is not well formed, there is no member. Keys match "error" without
// regard to case, as json.Unmarshal matches them. body is scanned in place:
// no decoder buffer holds a copy. The caller wipes the result, a copy.
func cutErrorMember(body []byte) rawMember {
	i := skipJSONSpace(body, 0)
	if i == len(body) || body[i] != '{' {
		return nil
	}
	var found []byte
	for i++; ; {
		i = skipJSONSpace(body, i)
		keyEnd := jsonValueEnd(body, i)
		if keyEnd == scanShort {
			break
		}
		if keyEnd == scanBad || body[i] != '"' {
			return nil
		}
		key := body[i:keyEnd]
		i = skipJSONSpace(body, keyEnd)
		if i == len(body) {
			break
		}
		if body[i] != ':' {
			return nil
		}
		i = skipJSONSpace(body, i+1)
		valueEnd := jsonValueEnd(body, i)
		if valueEnd == scanShort {
			break
		}
		if valueEnd == scanBad {
			return nil
		}
		if isErrorKey(key) {
			found = body[i:valueEnd]
		}
		i = skipJSONSpace(body, valueEnd)
		if i == len(body) {
			break
		}
		switch body[i] {
		case ',':
			i++
		case '}':
			// The object ends before the cut: only space may follow it.
			if skipJSONSpace(body, i+1) != len(body) {
				return nil
			}
			return newRawMember(found)
		default:
			return nil
		}
	}
	return newRawMember(found)
}

// Results of jsonValueEnd besides an index.
const (
	scanBad   = -1 // the text is not well formed
	scanShort = -2 // the text ends before the value does
)

// jsonValueEnd returns the index just after the JSON value that starts at
// body[i], scanBad or scanShort. Brackets are matched outside strings only, and
// the complete value is then checked with json.Valid.
func jsonValueEnd(body []byte, i int) int {
	if i >= len(body) {
		return scanShort
	}
	end := scanShort
	switch body[i] {
	case '"':
		end = jsonStringEnd(body, i)
	case '{', '[':
		depth := 0
		for j := i; j < len(body); j++ {
			switch body[j] {
			case '"':
				j = jsonStringEnd(body, j)
				if j < 0 {
					return j
				}
				j-- // the loop steps past the closing quote
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
			if depth == 0 {
				end = j + 1
				break
			}
		}
	default:
		// A number or a literal: it ends at the first byte that cannot
		// continue it; when the text ends first, the cut may be inside it.
		j := i
		for j < len(body) && (body[j] == '-' || body[j] == '+' || body[j] == '.' ||
			'0' <= body[j] && body[j] <= '9' || 'a' <= body[j] && body[j] <= 'z' || 'A' <= body[j] && body[j] <= 'Z') {
			j++
		}
		if j < len(body) {
			end = j
		}
	}
	if end < 0 {
		return end
	}
	if !json.Valid(body[i:end]) {
		return scanBad
	}
	return end
}

// jsonStringEnd returns the index just after the JSON string that starts at
// body[i], scanBad or scanShort. Escapes are checked later by json.Valid.
func jsonStringEnd(body []byte, i int) int {
	for j := i + 1; j < len(body); j++ {
		switch c := body[j]; {
		case c == '\\':
			j++
		case c == '"':
			return j + 1
		case c < 0x20:
			return scanBad
		}
	}
	return scanShort
}

// skipJSONSpace returns the index of the first byte at or after i that is not
// JSON white space.
func skipJSONSpace(body []byte, i int) int {
	for i < len(body) && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
		i++
	}
	return i
}

// isErrorKey reports whether the JSON string key decodes to "error" without
// regard to case.
func isErrorKey(key []byte) bool {
	var buf [len("error")]byte
	n, ok := decodeASCIIString(key, buf[:])
	return ok && bytes.EqualFold(buf[:n], []byte("error"))
}

// errorInReply returns the error for a complete reply whose JSON body carries
// an error member, or nil when it carries none.
func errorInReply(sentinel error, status int, body []byte) error {
	return errorInBody(sentinel, status, body, false)
}

// errorInBody is errorInReply for a body that may be cut, as replyErrorMember
// describes.
func errorInBody(sentinel error, status int, body []byte, cut bool) error {
	raw := replyErrorMember(body, cut)
	defer raw.wipe()
	if _, present := replyErrorCode(raw); !present {
		return nil
	}
	return replyError(sentinel, status, raw)
}

// undecodableError is the error for a reply whose body cannot be decoded.
func undecodableError(sentinel error, status int) error {
	return fmt.Errorf("%w: status %d: %w", sentinel, status, errUndecodableReply)
}

// replyStatus describes a reply by its status and, from a JSON body that
// carries an error, the known code or errUnrecognizedErrorCode:
// "status 429: temporarily_unavailable", "status 503: the reply carries an
// unrecognized error code" or "status 503". cut is as replyErrorMember
// describes.
func replyStatus(status int, body []byte, cut bool) string {
	raw := replyErrorMember(body, cut)
	defer raw.wipe()
	code, present := replyErrorCode(raw)
	switch {
	case code != "":
		return fmt.Sprintf("status %d: %s", status, code)
	case present:
		return fmt.Sprintf("status %d: %s", status, errUnrecognizedErrorCode)
	}
	return fmt.Sprintf("status %d", status)
}

// statusError is the error for a reply with status other than 200. It keeps
// the status and, from a JSON body, the known error code or
// errUnrecognizedErrorCode. cut is as replyErrorMember describes.
func statusError(sentinel error, status int, body []byte, cut bool) error {
	if err := errorInBody(sentinel, status, body, cut); err != nil {
		return err
	}
	return fmt.Errorf("%w: status %d", sentinel, status)
}

// readReply reads the body of resp, a provider's reply, by one rule for every
// endpoint and status, final or about to be retried; no other code of this
// package reads a provider's body. sentinel names the endpoint in every error.
//
//   - A declared length above maxReply refuses the reply with errReplyTooLarge
//     before any of its body is read.
//   - A reply with status 200 is kept whole, up to maxReply bytes. Of any other
//     status at most the first maxErrorReply bytes are kept, and cut reports
//     that the reply went on; the rest of a reply of unknown length (chunked,
//     or decompressed by the transport) is read on to maxReply+1 bytes and
//     wiped, and the rest of one with a declared length is left unread.
//   - A reply longer than maxReply is refused with errReplyTooLarge and never
//     parsed in part, nor is its code named. When the read that brings byte
//     maxReply+1 also fails, the error matches errReplyTooLarge and the cause.
//   - A read that fails before, the caller's context or the client's timeout
//     included, refuses the reply with the status, the code of the kept part
//     when it is not 200 and has one, and the cause, which errors.Is finds;
//     the text names only the kind of the cause, which can quote the reply.
//   - Every buffer that held the reply is wiped, except the result, which the
//     caller wipes.
func readReply(sentinel error, resp *http.Response) (body []byte, cut bool, err error) {
	status := resp.StatusCode
	if resp.ContentLength > maxReply {
		return nil, false, fmt.Errorf("%w: status %d: %w", sentinel, status, errReplyTooLarge)
	}
	keep := maxErrorReply
	if status == http.StatusOK {
		keep = maxReply
	}
	body, readErr := readAtMost(resp.Body, keep+1)
	size := len(body)
	if size > keep {
		enclave.Wipe(body[keep:])
		body, cut = body[:keep], true
		if readErr == nil && keep < maxReply && resp.ContentLength < 0 {
			var n int
			n, readErr = discardAtMost(resp.Body, maxReply+1-size)
			size += n
		}
	}
	if size > maxReply {
		enclave.Wipe(body)
		if readErr != nil {
			return nil, false, fmt.Errorf("%w: status %d: %w; reading the reply: %w", sentinel, status, errReplyTooLarge, redact(readErr))
		}
		return nil, false, fmt.Errorf("%w: status %d: %w", sentinel, status, errReplyTooLarge)
	}
	if readErr != nil {
		defer enclave.Wipe(body)
		if status != http.StatusOK {
			if codeErr := errorInBody(sentinel, status, body, true); codeErr != nil {
				return nil, false, fmt.Errorf("%w; reading the reply: %w", codeErr, redact(readErr))
			}
		}
		return nil, false, fmt.Errorf("%w: status %d: reading the reply: %w", sentinel, status, redact(readErr))
	}
	return body, cut, nil
}

// readAtMost reads r into a buffer of its own until r ends, a read fails or
// limit bytes are read, and returns what it read with the error, if any; the
// end of r is no error. Each smaller buffer it leaves behind as it grows is
// wiped. The caller wipes the result, also on an error.
func readAtMost(r io.Reader, limit int) ([]byte, error) {
	buf := make([]byte, 0, min(limit, 512))
	for len(buf) < limit {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(limit, 2*cap(buf)))
			copy(grown, buf)
			enclave.Wipe(buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// discardAtMost reads and wipes at most limit bytes of r, as readAtMost
// ends, and returns how many it read.
func discardAtMost(r io.Reader, limit int) (int, error) {
	buf := make([]byte, min(limit, 32<<10))
	defer enclave.Wipe(buf)
	read := 0
	for read < limit {
		n, err := r.Read(buf[:min(len(buf), limit-read)])
		read += n
		if errors.Is(err, io.EOF) {
			return read, nil
		}
		if err != nil {
			return read, err
		}
	}
	return read, nil
}

// readStatusError reads resp, a reply with status other than 200, as
// readReply does, and returns its error.
func readStatusError(sentinel error, resp *http.Response) error {
	body, cut, err := readReply(sentinel, resp)
	if err != nil {
		return err
	}
	defer enclave.Wipe(body)
	return statusError(sentinel, resp.StatusCode, body, cut)
}

// newFormRequest builds a POST carrying body as an
// application/x-www-form-urlencoded request body that the transport can read
// only until the returned requestBody is released. The caller must release it
// before the bytes behind body go away.
func newFormRequest(ctx context.Context, target string, body []byte) (*http.Request, *requestBody, error) {
	reader := &requestBody{buf: body}

	// Residue R5: the transport copies the locked body into its own write buffers.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, reader)
	if err != nil {
		return nil, nil, err
	}

	// NewRequestWithContext only infers these for the reader types it knows.
	// Without them the request would be chunked, which token endpoints are not
	// obliged to accept, and neither a retry nor a 307/308 redirect could replay it.
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(reader.rewind()), nil
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return req, reader, nil
}

// reservedAuthParams are the authorization-request parameters this package owns.
// A caller that could set them through additionalParams could decouple the URL
// from the state and PKCE verifier the caller was handed — the code_challenge
// case is the sharp one: the flow would fail at the token endpoint, long after
// the mistake, with nothing pointing back at it.
var reservedAuthParams = map[string]struct{}{
	"client_id":             {},
	"redirect_uri":          {},
	"response_type":         {},
	"state":                 {},
	"scope":                 {},
	"code_challenge":        {},
	"code_challenge_method": {},
}

// buildAuthURL builds the authorization URL for the authorization code flow.
func (f *flowHandler) buildAuthURL(state string, codeChallenge string, additionalParams map[string]string) (string, error) {
	for key := range additionalParams {
		if _, reserved := reservedAuthParams[key]; reserved {
			return "", fmt.Errorf("%w: %q is set by this package and cannot be passed in additionalParams", ErrInvalidConfiguration, key)
		}
	}

	params := url.Values{}
	params.Set("client_id", f.config.ClientID)
	params.Set("redirect_uri", f.config.RedirectURL)
	params.Set("response_type", "code")
	params.Set("state", state)

	f.setScope(params)

	// Add PKCE challenge if provided
	if codeChallenge != "" {
		params.Set("code_challenge", codeChallenge)
		params.Set("code_challenge_method", "S256")
	}

	if oidc := f.config.OIDC; oidc != nil && oidc.Enabled {
		if oidc.MaxAge > 0 {
			params.Set("max_age", strconv.Itoa(oidc.MaxAge))
		}
		if len(oidc.ACRValues) > 0 {
			params.Set("acr_values", strings.Join(oidc.ACRValues, " "))
		}
	}

	// Add any additional parameters; they may override max_age and acr_values
	for key, value := range additionalParams {
		params.Set(key, value)
	}

	return mergeAuthQuery(f.config.Provider.AuthURL(), params)
}

// mergeAuthQuery adds params to endpoint, the authorization endpoint, whose own
// query RFC 6749 section 3.1 says must be kept, and in which no parameter may
// appear twice. A parameter of params replaces every part of the endpoint's
// query whose name, once decoded (max%5Fage is max_age), is the same; every
// other part stays byte for byte and in its order, also one whose name cannot
// be decoded, and empty parts (an endpoint ending in ? or &) are left out. An
// endpoint with a fragment, which RFC 6749 forbids and behind which the
// parameters would land, is refused.
func mergeAuthQuery(endpoint string, params url.Values) (string, error) {
	if strings.Contains(endpoint, "#") {
		return "", fmt.Errorf("%w: auth_url must not have a fragment", ErrInvalidConfiguration)
	}
	base, query, _ := strings.Cut(endpoint, "?")
	var parts []string
	for _, part := range strings.Split(query, "&") {
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		if decoded, err := url.QueryUnescape(name); err == nil && params.Has(decoded) {
			continue
		}
		parts = append(parts, part)
	}
	if encoded := params.Encode(); encoded != "" {
		parts = append(parts, encoded)
	}
	if len(parts) == 0 {
		return base, nil
	}
	return base + "?" + strings.Join(parts, "&"), nil
}

// requestBody is a form body assembled in locked memory, readable only while
// the caller that owns the bytes is still inside the call it lent them for.
//
// net/http can return a response before it has finished writing the request
// body — a server that rejects the request early leaves the write in flight —
// so the transport may read from the body after Do has returned. For an
// ordinary heap body that is harmless. For the locked buffer withFormBody
// assembles, which is unmapped as soon as the request returns, a late read
// would fault the process rather than read stale bytes. release closes that
// window: a read after it returns an error instead of touching the memory.
type requestBody struct {
	mu  sync.Mutex
	buf []byte
	pos int
}

func (b *requestBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.readAt(p, &b.pos)
}

// readAt copies from *pos and advances it. The caller holds b.mu.
func (b *requestBody) readAt(p []byte, pos *int) (int, error) {
	if b.buf == nil {
		return 0, ErrRequestBodyReleased
	}
	if *pos >= len(b.buf) {
		return 0, io.EOF
	}

	n := copy(p, b.buf[*pos:])
	*pos += n
	return n, nil
}

// rewind returns a reader over the whole body for a retry or a redirect. It has
// its own cursor, because the transport may still be reading an earlier attempt
// when a server answers early. Reads fail once the body is released.
func (b *requestBody) rewind() io.Reader {
	return &requestBodyReplay{body: b}
}

// requestBodyReplay reads a requestBody from the start, under its lock.
type requestBodyReplay struct {
	body *requestBody
	pos  int
}

func (r *requestBodyReplay) Read(p []byte) (int, error) {
	r.body.mu.Lock()
	defer r.body.mu.Unlock()

	return r.body.readAt(p, &r.pos)
}

// release drops the reference to the borrowed bytes. It is idempotent.
func (b *requestBody) release() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.buf = nil
}
