package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/nwaples/tacplus"
	radiuslib "layeh.com/radius"

	ldapauth "github.com/jeremyhahn/go-auth/pkg/ldap"
	"github.com/jeremyhahn/go-auth/pkg/oauth"
	"github.com/jeremyhahn/go-auth/pkg/otp"
	"github.com/jeremyhahn/go-auth/pkg/pam"
	"github.com/jeremyhahn/go-auth/pkg/pkcs11"
	"github.com/jeremyhahn/go-auth/pkg/radius"
	"github.com/jeremyhahn/go-auth/pkg/tacacs"
	"github.com/jeremyhahn/go-auth/pkg/tpm2"
	"github.com/jeremyhahn/go-auth/pkg/yubikey"
)

// hangGuard ends a login or a fake server that would otherwise wait forever.
// No test depends on its length.
const hangGuard = time.Minute

const sharedSecret = "a shared secret of 32 bytes or more"

// attempt is one login: the adapter over a real authenticator, and the
// credentials to give it.
type attempt struct {
	handler  Handler
	password enclave.ByteAccess
	otp      enclave.ByteAccess
}

// login sends the attempt through a Service with this one backend.
func (a attempt) login(t *testing.T, name BackendName) error {
	t.Helper()
	return loginAll(t, a.password, a.otp, Backend{Name: name, Handler: a.handler})
}

// loginAll logs in through a Service with the given backends, in order.
func loginAll(t *testing.T, password, code enclave.ByteAccess, backends ...Backend) error {
	t.Helper()
	svc, err := NewService(Config{Backends: backends})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), hangGuard)
	defer cancel()
	return svc.Login(ctx, LoginRequest{Username: "user", Password: password, OTP: code})
}

// skipIfFIPSRefused skips the test when a constructor refused to work under
// FIPS 140-only mode, and fails it for any other error.
func skipIfFIPSRefused(t *testing.T, err, refusal error) {
	t.Helper()
	if errors.Is(err, refusal) {
		t.Skipf("backend unavailable under FIPS 140-only mode: %v", err)
	}
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
}

// closeAtEnd closes a server or an authenticator when the test ends.
func closeAtEnd(t *testing.T, c io.Closer) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("Close: %v", err)
		}
	})
}

// pamSession is a pam.SessionOpener and its session: the login's answer is err.
type pamSession struct{ err error }

func (s pamSession) Open(context.Context, string, string) (pam.Session, error) { return s, nil }
func (s pamSession) Authenticate(context.Context, enclave.ByteAccess) error    { return s.err }
func (s pamSession) Close() error                                              { return nil }

func pamHandler(t *testing.T, answer error) Handler {
	t.Helper()
	auth, err := pam.NewAuthenticator("login", pamSession{answer})
	if err != nil {
		t.Fatalf("pam.NewAuthenticator: %v", err)
	}
	return PAM(auth)
}

func pamAttempt(answer error) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		return attempt{handler: pamHandler(t, answer), password: sealed(t, "password")}
	}
}

// pkcs11Session is a pkcs11.SessionProvider and its session.
type pkcs11Session struct{ err error }

func (s pkcs11Session) Open(context.Context, pkcs11.Config) (pkcs11.Session, error) { return s, nil }
func (s pkcs11Session) Login(context.Context, enclave.ByteAccess) error             { return s.err }
func (s pkcs11Session) Logout(context.Context) error                                { return nil }

// moduleCode has the shape of an Error of github.com/miekg/pkcs11, which
// pkg/api does not import.
type moduleCode struct {
	code uint
	name string
}

func (c moduleCode) Error() string { return fmt.Sprintf("pkcs11: 0x%X: %s", c.code, c.name) }

func pkcs11Handler(t *testing.T, answer error) Handler {
	t.Helper()
	auth, err := pkcs11.NewAuthenticator(pkcs11.Config{ModulePath: "module.so", TokenLabel: "token"}, pkcs11Session{answer})
	if err != nil {
		t.Fatalf("pkcs11.NewAuthenticator: %v", err)
	}
	return PKCS11(auth)
}

func pkcs11Attempt(answer error) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		return attempt{handler: pkcs11Handler(t, answer), password: sealed(t, "1234")}
	}
}

// tpmSession is a tpm2.TPMProvider and its session. openErr fails Open.
type tpmSession struct{ openErr, err error }

func (s tpmSession) Open(context.Context, tpm2.Config) (tpm2.TPMSession, error) {
	if s.openErr != nil {
		return nil, s.openErr
	}
	return s, nil
}

func (s tpmSession) Unseal(context.Context, tpm2.Handle, enclave.ByteAccess) (enclave.ByteAccess, error) {
	return nil, s.err
}

func (s tpmSession) Close(context.Context) error { return nil }

func tpm2Attempt(session tpmSession) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		t.Helper()
		auth, err := tpm2.NewAuthenticator(tpm2.Config{
			DevicePath:   "/dev/tpmrm0",
			SealedHandle: 0x81000001,
			PCRSelection: []int{7},
		}, session)
		if err != nil {
			t.Fatalf("tpm2.NewAuthenticator: %v", err)
		}
		return attempt{handler: TPM2(auth), password: sealed(t, "password")}
	}
}

// radiusAttempt logs in to a loopback RADIUS server that answers every request
// with code.
func radiusAttempt(code radiuslib.Code) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		t.Helper()
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		done := make(chan struct{})
		t.Cleanup(func() {
			_ = conn.Close()
			<-done
		})
		go func() {
			defer close(done)
			buf := make([]byte, radiuslib.MaxPacketLength)
			for {
				n, addr, err := conn.ReadFrom(buf)
				if err != nil {
					return
				}
				request, err := radiuslib.Parse(buf[:n], []byte(sharedSecret))
				if err != nil {
					continue
				}
				if raw, err := request.Response(code).Encode(); err == nil {
					_, _ = conn.WriteTo(raw, addr)
				}
			}
		}()

		auth, err := radius.NewAuthenticator(conn.LocalAddr().String(), sealed(t, sharedSecret))
		skipIfFIPSRefused(t, err, radius.ErrFIPSUnsupported)
		closeAtEnd(t, auth)
		return attempt{handler: RADIUS(auth), password: sealed(t, "password")}
	}
}

// tacacsStatus answers every authentication start with its status.
type tacacsStatus uint8

func (s tacacsStatus) HandleAuthenStart(context.Context, *tacplus.AuthenStart, *tacplus.ServerSession) *tacplus.AuthenReply {
	return &tacplus.AuthenReply{Status: uint8(s)}
}

func (tacacsStatus) HandleAuthorRequest(context.Context, *tacplus.AuthorRequest, *tacplus.ServerSession) *tacplus.AuthorResponse {
	return nil
}

func (tacacsStatus) HandleAcctRequest(context.Context, *tacplus.AcctRequest, *tacplus.ServerSession) *tacplus.AcctReply {
	return nil
}

// tacacsAttempt logs in to an in-process TACACS+ server that answers status.
func tacacsAttempt(status uint8) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		t.Helper()
		server := &tacplus.ServerConnHandler{
			Handler:    tacacsStatus(status),
			ConnConfig: tacplus.ConnConfig{Secret: []byte(sharedSecret)},
		}
		dial := func(context.Context, string, string) (net.Conn, error) {
			client, served := net.Pipe()
			if err := served.SetDeadline(time.Now().Add(hangGuard)); err != nil {
				return nil, err
			}
			go func() {
				defer served.Close()
				server.Serve(served)
			}()
			return client, nil
		}
		auth, err := tacacs.NewAuthenticator("tacacs.example.com:49", sealed(t, sharedSecret), tacacs.WithDialContext(dial))
		skipIfFIPSRefused(t, err, tacacs.ErrFIPSUnsupported)
		closeAtEnd(t, auth)
		return attempt{handler: TACACS(auth), password: sealed(t, "password")}
	}
}

const (
	ldapUserDN    = "uid=user,dc=example,dc=com"
	ldapServiceDN = "cn=service,dc=example,dc=com"
)

// ldapAttempt logs in to a loopback ldaps:// responder that answers each bind
// with the result code its DN has in codes. The authenticator binds a service
// account first when codes has one.
func ldapAttempt(codes map[string]uint16) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		t.Helper()
		// An unused test server lends its certificate.
		lender := httptest.NewTLSServer(http.NotFoundHandler())
		certificates, root := lender.TLS.Certificates, lender.Certificate()
		lender.Close()

		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certificates, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		done := make(chan struct{})
		t.Cleanup(func() {
			_ = listener.Close()
			<-done
		})
		go func() {
			defer close(done)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				serveBinds(conn, codes)
			}
		}()

		roots := x509.NewCertPool()
		roots.AddCert(root)
		options := []ldapauth.Option{
			ldapauth.WithUserDNTemplate("uid=%s,dc=example,dc=com"),
			ldapauth.WithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}),
		}
		if _, ok := codes[ldapServiceDN]; ok {
			options = append(options, ldapauth.WithServiceAccount(ldapServiceDN, sealed(t, "service password")))
		}
		auth, err := ldapauth.NewAuthenticator("ldaps://"+listener.Addr().String(), options...)
		if err != nil {
			t.Fatalf("ldapauth.NewAuthenticator: %v", err)
		}
		closeAtEnd(t, auth)
		return attempt{handler: LDAP(auth), password: sealed(t, "password")}
	}
}

// serveBinds answers the bind requests on conn until the client unbinds or
// closes it.
func serveBinds(conn net.Conn, codes map[string]uint16) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(hangGuard)); err != nil {
		return
	}
	for {
		request, err := ber.ReadPacket(conn)
		if err != nil || len(request.Children) < 2 {
			return
		}
		id, bind := request.Children[0], request.Children[1]
		if bind.Tag != ldap.ApplicationBindRequest || len(bind.Children) < 2 {
			return
		}
		dn, _ := bind.Children[1].Value.(string)

		answer := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, "")
		answer.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, uint64(codes[dn]), ""))
		answer.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		answer.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "bind refused", ""))
		response := ber.NewSequence("")
		response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id.Value, ""))
		response.AppendChild(answer)
		if _, err := conn.Write(response.Bytes()); err != nil {
			return
		}
	}
}

func oauthAttempt(t *testing.T, validation oauth.TokenValidationConfig, token string) attempt {
	t.Helper()
	auth, err := oauth.NewAuthenticator(&oauth.Config{
		Provider:     oauth.Google(),
		Flow:         oauth.FlowTokenValidation,
		ClientID:     "client",
		ClientSecret: sealed(t, "client secret"),
		Validation:   validation,
		Timeout:      hangGuard,
	})
	if err != nil {
		t.Fatalf("oauth.NewAuthenticator: %v", err)
	}
	closeAtEnd(t, auth)
	return attempt{handler: OAuth(auth), password: sealed(t, token)}
}

// jwtAttempt logs in with a JWT that is signed by a key of the authenticator's
// key set. change edits the claims of an acceptable token.
func jwtAttempt(change func(jwt.MapClaims)) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		// An uncompressed point is 0x04, then X and Y with 32 bytes each.
		point, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("PublicKey.Bytes: %v", err)
		}
		keySet := fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"key","x":%q,"y":%q}]}`,
			base64.RawURLEncoding.EncodeToString(point[1:33]), base64.RawURLEncoding.EncodeToString(point[33:]))

		claims := jwt.MapClaims{
			"sub":   "user",
			"aud":   "audience",
			"email": "user@example.com",
			"exp":   time.Now().Add(24 * time.Hour).Unix(),
		}
		change(claims)
		token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		token.Header["kid"] = "key"
		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatalf("SignedString: %v", err)
		}
		return oauthAttempt(t, oauth.TokenValidationConfig{
			Method:         oauth.ValidationJWT,
			JWKSURL:        answering(t, http.StatusOK, keySet).URL,
			Audience:       "audience",
			RequiredClaims: []string{"email"},
		}, signed)
	}
}

// introspectionAttempt logs in with a token that the introspection endpoint
// answers with status and body.
func introspectionAttempt(status int, body string) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		return oauthAttempt(t, oauth.TokenValidationConfig{
			Method:           oauth.ValidationIntrospection,
			IntrospectionURL: answering(t, status, body).URL,
		}, "opaque token")
	}
}

// answering starts an HTTP server that gives every request the same answer.
func answering(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	return server
}

func otpAuth(t *testing.T) *otp.Authenticator {
	t.Helper()
	auth, err := otp.NewAuthenticator(otp.Config{
		Type:        otp.TypeTOTP,
		Seed:        sealed(t, "a one-time password seed of 32 bytes or more"),
		Issuer:      "issuer",
		AccountName: "user",
		Algorithm:   otp.AlgorithmSHA256,
	})
	if err != nil {
		t.Fatalf("otp.NewAuthenticator: %v", err)
	}
	closeAtEnd(t, auth)
	return auth
}

// wrongTOTP submits a code that no time step can produce.
func wrongTOTP(t *testing.T) attempt {
	return attempt{handler: OTP(otpAuth(t)), password: sealed(t, "unused"), otp: sealed(t, "abcdef")}
}

func closedOTP(t *testing.T) attempt {
	auth := otpAuth(t)
	if err := auth.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return attempt{handler: OTP(auth), password: sealed(t, "unused"), otp: sealed(t, "123456")}
}

var errUnreadable = errors.New("memory cannot be read")

// unreadable is a live credential whose bytes cannot be lent.
type unreadable struct{ enclave.ByteAccess }

func (unreadable) WithBytes(func([]byte) error) error { return errUnreadable }

func unreadableOTP(t *testing.T) attempt {
	return attempt{handler: OTP(otpAuth(t)), password: sealed(t, "unused"), otp: unreadable{sealed(t, "123456")}}
}

// yubikeyAttempt logs in to a validation service that answers body.
func yubikeyAttempt(body string) func(*testing.T) attempt {
	return func(t *testing.T) attempt {
		t.Helper()
		server := answering(t, http.StatusOK, body)
		auth, err := yubikey.NewAuthenticator(yubikey.Config{
			ClientID: "1",
			APIKey:   sealed(t, base64.StdEncoding.EncodeToString([]byte(sharedSecret))),
		}, yubikey.NewHTTPValidator(server.Client(), server.URL))
		skipIfFIPSRefused(t, err, yubikey.ErrFIPSUnsupported)
		closeAtEnd(t, auth)
		return attempt{handler: YubiKey(auth), password: sealed(t, "unused"), otp: sealed(t, "cccccccccccc")}
	}
}

func TestRejection_NineBackends(t *testing.T) {
	errPAM := errors.New("pam: module unknown")
	errToken := errors.New("pkcs11: device removed")
	// The shape of the native provider's errors: a module code, which it wraps
	// with ErrInvalidPIN for a wrong PIN.
	pinIncorrect := moduleCode{0xA0, "CKR_PIN_INCORRECT"}
	pinLocked := moduleCode{0xA4, "CKR_PIN_LOCKED"}

	tests := []struct {
		name     string
		backend  BackendName
		attempt  func(*testing.T) attempt
		rejected bool
		// own is the backend's own value, where it has one for this case.
		own error
		// ldapCode is the result code of the go-ldap error, for LDAP.
		ldapCode uint16
		// text is the backend's error text. It is empty for OAuth, whose texts
		// are not part of this contract.
		text string
	}{
		{name: "PAM refusal", backend: BackendPAM, rejected: true,
			attempt: pamAttempt(pam.ErrRejected),
			own:     pam.ErrRejected, text: "pam: login rejected"},
		{name: "PAM other error", backend: BackendPAM,
			attempt: pamAttempt(errPAM),
			own:     errPAM, text: "pam: module unknown"},

		{name: "RADIUS Access-Reject", backend: BackendRADIUS, rejected: true,
			attempt: radiusAttempt(radiuslib.CodeAccessReject),
			own:     radius.ErrRejected, text: "radius: access rejected"},
		{name: "RADIUS unexpected code", backend: BackendRADIUS,
			attempt: radiusAttempt(radiuslib.CodeAccessChallenge),
			text:    "radius: unexpected response code Access-Challenge"},

		{name: "TACACS+ status FAIL", backend: BackendTACACS, rejected: true,
			attempt: tacacsAttempt(tacplus.AuthenStatusFail),
			own:     tacacs.ErrAuthenticationFailed, text: "tacacs: authentication failed"},
		{name: "TACACS+ status ERROR", backend: BackendTACACS,
			attempt: tacacsAttempt(tacplus.AuthenStatusError),
			text:    "tacacs: authentication error"},

		{name: "LDAP user bind code 49", backend: BackendLDAP, rejected: true,
			attempt: ldapAttempt(map[string]uint16{ldapUserDN: ldap.LDAPResultInvalidCredentials}),
			own:     ldapauth.ErrInvalidCredentials, ldapCode: ldap.LDAPResultInvalidCredentials,
			text: `ldap: user bind failed: ldap: invalid credentials: LDAP Result Code 49 "Invalid Credentials": bind refused`},
		{name: "LDAP user bind code 49 after a service bind", backend: BackendLDAP, rejected: true,
			attempt: ldapAttempt(map[string]uint16{ldapServiceDN: ldap.LDAPResultSuccess, ldapUserDN: ldap.LDAPResultInvalidCredentials}),
			own:     ldapauth.ErrInvalidCredentials, ldapCode: ldap.LDAPResultInvalidCredentials,
			text: `ldap: user bind failed: ldap: invalid credentials: LDAP Result Code 49 "Invalid Credentials": bind refused`},
		{name: "LDAP service-account bind code 49", backend: BackendLDAP,
			attempt:  ldapAttempt(map[string]uint16{ldapServiceDN: ldap.LDAPResultInvalidCredentials}),
			ldapCode: ldap.LDAPResultInvalidCredentials,
			text:     `ldap: service bind failed: LDAP Result Code 49 "Invalid Credentials": bind refused`},
		{name: "LDAP user bind other code", backend: BackendLDAP,
			attempt:  ldapAttempt(map[string]uint16{ldapUserDN: ldap.LDAPResultUnavailable}),
			ldapCode: ldap.LDAPResultUnavailable,
			text:     `ldap: user bind failed: LDAP Result Code 52 "Unavailable": bind refused`},

		{name: "OAuth wrong audience", backend: BackendOAuth, rejected: true,
			attempt: jwtAttempt(func(c jwt.MapClaims) { c["aud"] = "another" }),
			own:     oauth.ErrInvalidToken},
		{name: "OAuth expired token", backend: BackendOAuth, rejected: true,
			attempt: jwtAttempt(func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-24 * time.Hour).Unix() }),
			own:     oauth.ErrExpiredToken},
		{name: "OAuth missing claim", backend: BackendOAuth, rejected: true,
			attempt: jwtAttempt(func(c jwt.MapClaims) { delete(c, "email") }),
			own:     oauth.ErrInvalidClaims},
		{name: "OAuth inactive token", backend: BackendOAuth, rejected: true,
			attempt: introspectionAttempt(http.StatusOK, `{"active":false}`),
			own:     oauth.ErrInvalidToken},
		{name: "OAuth introspection status 500", backend: BackendOAuth,
			attempt: introspectionAttempt(http.StatusInternalServerError, "down"),
			own:     oauth.ErrIntrospectionFailed},

		{name: "OTP wrong code", backend: BackendOTP, rejected: true,
			attempt: wrongTOTP,
			own:     otp.ErrInvalidCode, text: "otp: invalid code"},
		{name: "OTP closed authenticator", backend: BackendOTP,
			attempt: closedOTP,
			own:     otp.ErrClosed, text: "otp: authenticator is closed"},
		{name: "OTP unreadable code", backend: BackendOTP,
			attempt: unreadableOTP,
			own:     errUnreadable, text: "otp: invalid code: memory cannot be read"},

		{name: "PKCS11 wrong PIN", backend: BackendPKCS11, rejected: true,
			attempt: pkcs11Attempt(pkcs11.ErrInvalidPIN),
			own:     pkcs11.ErrInvalidPIN, text: "pkcs11: invalid PIN"},
		{name: "PKCS11 wrong PIN from a module", backend: BackendPKCS11, rejected: true,
			attempt: pkcs11Attempt(fmt.Errorf("%w: %w", pkcs11.ErrInvalidPIN, pinIncorrect)),
			own:     pinIncorrect, text: "pkcs11: invalid PIN: pkcs11: 0xA0: CKR_PIN_INCORRECT"},
		{name: "PKCS11 locked PIN", backend: BackendPKCS11,
			attempt: pkcs11Attempt(pinLocked),
			own:     pinLocked, text: "pkcs11: 0xA4: CKR_PIN_LOCKED"},
		{name: "PKCS11 other error", backend: BackendPKCS11,
			attempt: pkcs11Attempt(errToken),
			own:     errToken, text: "pkcs11: device removed"},

		{name: "TPM2 wrong password", backend: BackendTPM2, rejected: true,
			attempt: tpm2Attempt(tpmSession{err: tpm2.ErrInvalidPassword}),
			own:     tpm2.ErrInvalidPassword, text: "tpm2: invalid authorization"},
		{name: "TPM2 PCR mismatch", backend: BackendTPM2,
			attempt: tpm2Attempt(tpmSession{err: tpm2.ErrPCRMismatch}),
			own:     tpm2.ErrPCRMismatch, text: "tpm2: pcr policy validation failed"},
		{name: "TPM2 unavailable", backend: BackendTPM2,
			attempt: tpm2Attempt(tpmSession{openErr: tpm2.ErrTPMUnavailable}),
			own:     tpm2.ErrTPMUnavailable, text: "tpm2: device unavailable"},

		{name: "YubiKey BAD_OTP", backend: BackendYubiKey, rejected: true,
			attempt: yubikeyAttempt("status=BAD_OTP\r\n"),
			own:     yubikey.ErrInvalidOTP, text: "yubikey: invalid OTP"},
		{name: "YubiKey response for another nonce", backend: BackendYubiKey,
			attempt: yubikeyAttempt("status=OK\r\nnonce=another\r\n"),
			own:     yubikey.ErrResponseNonceMismatch, text: "yubikey: response nonce mismatch"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.attempt(t).login(t, tt.backend)
			if err == nil {
				t.Fatal("Login succeeded, want an error")
			}
			if got := errors.Is(err, ErrRejected); got != tt.rejected {
				t.Errorf("errors.Is(%q, ErrRejected) = %v, want %v", err, got, tt.rejected)
			}
			if tt.own != nil && !errors.Is(err, tt.own) {
				t.Errorf("error %q does not match the backend's own %q", err, tt.own)
			}
			if tt.ldapCode != 0 {
				var ldapErr *ldap.Error
				if !errors.As(err, &ldapErr) {
					t.Errorf("error %q does not carry the go-ldap error", err)
				} else if ldapErr.ResultCode != tt.ldapCode {
					t.Errorf("result code = %d, want %d", ldapErr.ResultCode, tt.ldapCode)
				}
			}
			if tt.text != "" {
				if want := string(tt.backend) + ": " + tt.text; err.Error() != want {
					t.Errorf("error text = %q, want %q", err, want)
				}
			}
		})
	}
}

func TestRejection_MissingInputIsNotRejection(t *testing.T) {
	// accepting would accept the login if it were asked.
	accepting := func(t *testing.T) Backend {
		return Backend{Name: BackendPAM, Handler: pamHandler(t, nil)}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name string
		call func(t *testing.T) error
		want error
	}{
		{"no username", func(t *testing.T) error {
			svc := &Service{backends: []Backend{accepting(t)}}
			return svc.Login(context.Background(), LoginRequest{Password: sealed(t, "password")})
		}, ErrMissingCredentials},
		{"no password", func(t *testing.T) error {
			return loginAll(t, nil, nil, accepting(t))
		}, ErrMissingCredentials},
		{"unknown backend", func(t *testing.T) error {
			svc := &Service{backends: []Backend{accepting(t)}}
			return svc.Login(context.Background(), LoginRequest{Backend: "other", Username: "user", Password: sealed(t, "password")})
		}, ErrBackendNotFound},
		{"no backends", func(t *testing.T) error {
			return (&Service{}).Login(context.Background(), LoginRequest{Username: "user", Password: sealed(t, "password")})
		}, ErrNoBackends},
		{"canceled before the login", func(t *testing.T) error {
			svc := &Service{backends: []Backend{accepting(t)}}
			return svc.Login(canceled, LoginRequest{Username: "user", Password: sealed(t, "password")})
		}, context.Canceled},
		{"canceled during the login", func(t *testing.T) error {
			return pamAttempt(context.Canceled)(t).login(t, BackendPAM)
		}, context.Canceled},
		{"YubiKey without an OTP", func(t *testing.T) error {
			return loginAll(t, sealed(t, "password"), nil, Backend{Name: BackendYubiKey, Handler: YubiKey(&fakeOTPAuthenticator{})})
		}, ErrMissingOTP},
		// Login requires a live password, so these are reached only directly.
		{"OTP without a code", func(t *testing.T) error {
			return OTP(otpAuth(t)).Authenticate(context.Background(), "user", nil, nil)
		}, ErrMissingOTP},
		{"PKCS11 without a PIN", func(t *testing.T) error {
			return pkcs11Handler(t, nil).Authenticate(context.Background(), "user", nil, nil)
		}, ErrMissingPIN},
		{"TPM2 without a password", func(t *testing.T) error {
			return tpm2Attempt(tpmSession{})(t).handler.Authenticate(context.Background(), "user", nil, nil)
		}, ErrMissingPIN},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.call(t)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if errors.Is(err, ErrRejected) {
				t.Errorf("error %q matches ErrRejected", err)
			}
		})
	}
}

// outageError is a failure that a caller finds with errors.As.
type outageError struct{ host string }

func (e *outageError) Error() string { return e.host + " unreachable" }

var errWipe = errors.New("memory cannot be wiped")

// unwipeable is a credential whose Destroy fails.
type unwipeable struct{ enclave.ByteAccess }

func (unwipeable) Destroy() error { return errWipe }

func TestLogin_JoinedRejection(t *testing.T) {
	outage := &outageError{host: "token"}
	rejecting := func(t *testing.T) Backend {
		return Backend{Name: BackendPAM, Handler: pamHandler(t, pam.ErrRejected)}
	}
	rejectingToo := func(t *testing.T) Backend {
		return Backend{Name: BackendPKCS11, Handler: pkcs11Handler(t, pkcs11.ErrInvalidPIN)}
	}
	failing := func(t *testing.T) Backend {
		return Backend{Name: BackendPKCS11, Handler: pkcs11Handler(t, outage)}
	}
	// No login here has an OTP, so the YubiKey adapter skips each of them.
	skipping := func(*testing.T) Backend {
		return Backend{Name: BackendYubiKey, Handler: YubiKey(&fakeOTPAuthenticator{})}
	}
	// A handler that lacked an input and also met a fault did not just skip.
	skippingWithFault := func(*testing.T) Backend {
		return Backend{Name: "custom", Handler: HandlerFunc(func(context.Context, string, enclave.ByteAccess, enclave.ByteAccess) error {
			return fmt.Errorf("%w: %w", ErrMissingOTP, outage)
		})}
	}

	const (
		rejectedText    = "pam: pam: login rejected"
		rejectedTooText = "pkcs11: pkcs11: invalid PIN"
		failedText      = "pkcs11: token unreachable"
		skippedText     = "yubikey: api: otp required"
	)

	tests := []struct {
		name     string
		backends []func(*testing.T) Backend
		wipeErr  bool
		rejected bool
		own      []error
		text     []string
	}{
		{name: "rejected and rejected", rejected: true,
			backends: []func(*testing.T) Backend{rejecting, rejectingToo},
			own:      []error{pam.ErrRejected, pkcs11.ErrInvalidPIN},
			text:     []string{rejectedText, rejectedTooText}},
		{name: "rejected and skipped", rejected: true,
			backends: []func(*testing.T) Backend{rejecting, skipping},
			own:      []error{pam.ErrRejected, ErrMissingOTP},
			text:     []string{rejectedText, skippedText}},
		{name: "skipped and rejected", rejected: true,
			backends: []func(*testing.T) Backend{skipping, rejecting},
			own:      []error{pam.ErrRejected, ErrMissingOTP},
			text:     []string{skippedText, rejectedText}},
		{name: "rejected and failed",
			backends: []func(*testing.T) Backend{rejecting, failing},
			own:      []error{pam.ErrRejected, outage},
			text:     []string{rejectedText, failedText}},
		{name: "failed and rejected",
			backends: []func(*testing.T) Backend{failing, rejecting},
			own:      []error{pam.ErrRejected, outage},
			text:     []string{failedText, rejectedText}},
		{name: "rejected, skipped and failed",
			backends: []func(*testing.T) Backend{rejecting, skipping, failing},
			own:      []error{pam.ErrRejected, ErrMissingOTP, outage},
			text:     []string{rejectedText, skippedText, failedText}},
		{name: "rejected and skipped with a fault",
			backends: []func(*testing.T) Backend{rejecting, skippingWithFault},
			own:      []error{pam.ErrRejected, ErrMissingOTP, outage},
			text:     []string{rejectedText, "custom: api: otp required: token unreachable"}},
		{name: "skipped alone",
			backends: []func(*testing.T) Backend{skipping},
			own:      []error{ErrMissingOTP},
			text:     []string{skippedText}},
		{name: "skipped and failed",
			backends: []func(*testing.T) Backend{skipping, failing},
			own:      []error{ErrMissingOTP, outage},
			text:     []string{skippedText, failedText}},
		// The login was decided; only the wipe afterwards failed.
		{name: "rejected with a failed wipe", rejected: true, wipeErr: true,
			backends: []func(*testing.T) Backend{rejecting},
			own:      []error{pam.ErrRejected, errWipe},
			text:     []string{rejectedText, errWipe.Error()}},
		{name: "rejected and failed with a failed wipe", wipeErr: true,
			backends: []func(*testing.T) Backend{rejecting, failing},
			own:      []error{pam.ErrRejected, outage, errWipe},
			text:     []string{rejectedText, failedText, errWipe.Error()}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var backends []Backend
			for _, backend := range tt.backends {
				backends = append(backends, backend(t))
			}
			password := sealed(t, "password")
			if tt.wipeErr {
				password = unwipeable{password}
			}
			err := loginAll(t, password, nil, backends...)
			if err == nil {
				t.Fatal("Login succeeded, want an error")
			}
			if got := errors.Is(err, ErrRejected); got != tt.rejected {
				t.Errorf("errors.Is(%q, ErrRejected) = %v, want %v", err, got, tt.rejected)
			}
			for _, own := range tt.own {
				if !errors.Is(err, own) {
					t.Errorf("error %q does not match %q", err, own)
				}
				if own == error(outage) {
					var found *outageError
					if !errors.As(err, &found) || found != outage {
						t.Errorf("errors.As found %v in %q, want the outage", found, err)
					}
				}
			}
			if want := strings.Join(tt.text, "\n"); err.Error() != want {
				t.Errorf("error text = %q, want %q", err, want)
			}
		})
	}
}

// failingPasswordAuthenticator returns err for every login.
type failingPasswordAuthenticator struct{ err error }

func (f failingPasswordAuthenticator) Authenticate(context.Context, string, enclave.ByteAccess) error {
	return f.err
}

// TestRejection_OAuthUncheckedToken covers a token error that also names a
// failed request: the token was not checked, so it was not refused.
func TestRejection_OAuthUncheckedToken(t *testing.T) {
	for _, cause := range []error{oauth.ErrIntrospectionFailed, oauth.ErrJWKSFetchFailed} {
		t.Run(cause.Error(), func(t *testing.T) {
			auth := failingPasswordAuthenticator{fmt.Errorf("%w: %w", oauth.ErrInvalidToken, cause)}
			err := loginAll(t, sealed(t, "token"), nil, Backend{Name: BackendOAuth, Handler: OAuth(auth)})
			if !errors.Is(err, cause) || !errors.Is(err, oauth.ErrInvalidToken) {
				t.Errorf("error = %v, want both OAuth values", err)
			}
			if errors.Is(err, ErrRejected) {
				t.Errorf("errors.Is(%q, ErrRejected) = true, want false", err)
			}
		})
	}
}

func TestRejection_CustomHandler(t *testing.T) {
	returning := func(name BackendName, err error) Backend {
		return Backend{Name: name, Handler: HandlerFunc(func(context.Context, string, enclave.ByteAccess, enclave.ByteAccess) error {
			return err
		})}
	}
	outage := &outageError{host: "database"}
	refusal := fmt.Errorf("account locked: %w", ErrRejected)

	tests := []struct {
		name     string
		backends []Backend
		rejected bool
		text     string
	}{
		{"bare", []Backend{returning("custom", ErrRejected)}, true, "custom: api: login rejected"},
		{"wrapped", []Backend{returning("custom", refusal)}, true, "custom: account locked: api: login rejected"},
		{"beside a rejection", []Backend{returning("custom", refusal), {Name: BackendPAM, Handler: pamHandler(t, pam.ErrRejected)}}, true,
			"custom: account locked: api: login rejected\npam: pam: login rejected"},
		{"beside a failure", []Backend{returning("custom", refusal), returning("other", outage)}, false,
			"custom: account locked: api: login rejected\nother: database unreachable"},
		{"beside a missing PIN", []Backend{returning("custom", refusal), returning("token", ErrMissingPIN)}, true,
			"custom: account locked: api: login rejected\ntoken: " + ErrMissingPIN.Error()},
		{"failure alone", []Backend{returning("other", outage)}, false, "other: database unreachable"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := loginAll(t, sealed(t, "password"), nil, tt.backends...)
			if err == nil {
				t.Fatal("Login succeeded, want an error")
			}
			if got := errors.Is(err, ErrRejected); got != tt.rejected {
				t.Errorf("errors.Is(%q, ErrRejected) = %v, want %v", err, got, tt.rejected)
			}
			if err.Error() != tt.text {
				t.Errorf("error text = %q, want %q", err, tt.text)
			}
		})
	}

	t.Run("beside a success", func(t *testing.T) {
		if err := loginAll(t, sealed(t, "password"), nil, returning("custom", refusal), returning("other", nil)); err != nil {
			t.Errorf("Login error = %v, want nil", err)
		}
	})
}
