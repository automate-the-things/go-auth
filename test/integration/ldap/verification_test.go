//go:build integration

package ldap_integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
	enclave "github.com/jeremyhahn/go-enclave"

	ldapauth "github.com/jeremyhahn/go-auth/pkg/ldap"
)

const (
	serviceDN    = "cn=admin,dc=example,dc=com"
	userDN       = "cn=alice,dc=example,dc=com"
	userTemplate = "cn=%s,dc=example,dc=com"
)

// tlsFixture returns a server configuration whose certificate names only host,
// and a pool that trusts that certificate.
func tlsFixture(t *testing.T, host string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ldap stub"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, roots
}

// TestLDAPVerifiedTLS logs in with certificate verification on, over StartTLS
// and LDAPS. The stub listens on 127.0.0.1, so that is the name an empty
// ServerName must become. A refused certificate must stop every bind,
// including the service account's.
func TestLDAPVerifiedTLS(t *testing.T) {
	_, otherRoots := tlsFixture(t, "127.0.0.1")
	hostCert, hostRoots := tlsFixture(t, "127.0.0.1")
	namedCert, namedRoots := tlsFixture(t, "directory.example.com")

	certs := []struct {
		name       string
		server     *tls.Config
		client     *tls.Config
		wantAccept bool
	}{
		{"only RootCAs", hostCert, &tls.Config{RootCAs: hostRoots}, true},
		{"explicit ServerName", namedCert, &tls.Config{RootCAs: namedRoots, ServerName: "directory.example.com"}, true},
		{"untrusted CA", hostCert, &tls.Config{RootCAs: otherRoots}, false},
		{"default configuration, private CA", hostCert, nil, false},
		{"certificate for another name", namedCert, &tls.Config{RootCAs: namedRoots}, false},
		{"wrong ServerName", hostCert, &tls.Config{RootCAs: hostRoots, ServerName: "wrong.example.com"}, false},
	}
	transports := []struct {
		name, scheme string
		server       func(*tls.Config) stubOption
		client       []ldapauth.Option
		wantPrefix   string
	}{
		{"StartTLS", "ldap://", withStartTLS, []ldapauth.Option{ldapauth.WithStartTLS()}, "ldap: starttls failed: "},
		{"LDAPS", "ldaps://", withLDAPS, nil, "ldap: dial failed: "},
	}

	for _, transport := range transports {
		for _, tc := range certs {
			t.Run(transport.name+"/"+tc.name, func(t *testing.T) {
				opts := []stubOption{transport.server(tc.server)}
				if !tc.wantAccept {
					opts = append(opts, withRefusedHandshake())
				}
				srv := startStubServer(t, map[string]string{serviceDN: "secret", userDN: "password"}, opts...)

				wantName := ""
				if tc.client != nil {
					wantName = tc.client.ServerName
				}
				auth, err := ldapauth.NewAuthenticator(transport.scheme+srv.Addr(), append([]ldapauth.Option{
					ldapauth.WithUserDNTemplate(userTemplate),
					ldapauth.WithServiceAccount(serviceDN, sealed(t, "secret")),
					ldapauth.WithTLSConfig(tc.client),
				}, transport.client...)...)
				if err != nil {
					t.Fatalf("NewAuthenticator: %v", err)
				}
				t.Cleanup(func() { _ = auth.Close() })

				err = auth.Authenticate(context.Background(), "alice", sealed(t, "password"))
				if tc.client != nil && tc.client.ServerName != wantName {
					t.Errorf("the caller's ServerName became %q, want %q", tc.client.ServerName, wantName)
				}
				// Close waits for the connection goroutines, so a late bind
				// would be in the log.
				srv.Close()
				if tc.wantAccept {
					if err != nil {
						t.Fatalf("Authenticate: %v", err)
					}
					assertBinds(t, srv, []bindRecord{
						{dn: serviceDN, success: true, tls: true},
						{dn: userDN, success: true, tls: true},
					})
					return
				}
				if err == nil || !strings.HasPrefix(err.Error(), transport.wantPrefix) {
					t.Fatalf("Authenticate = %v, want an error starting %q", err, transport.wantPrefix)
				}
				assertBinds(t, srv, nil)
			})
		}
	}
}

// TestLDAPAuthenticateReferralRefused answers the user bind with a referral to
// a server that would accept the password. The login must fail and the
// password must not travel there.
func TestLDAPAuthenticateReferralRefused(t *testing.T) {
	creds := map[string]string{userDN: "password"}
	target := startStubServer(t, creds)
	srv := startStubServer(t, creds, withHandler(appBindRequest,
		func(_ *stubServer, sess *session, messageID int64, _ *ber.Packet) error {
			return writeReferral(sess.conn, messageID, "ldap://"+target.Addr())
		}))

	auth, err := ldapauth.NewAuthenticator("ldap://"+srv.Addr(), ldapauth.WithUserDNTemplate(userTemplate))
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })

	err = auth.Authenticate(context.Background(), "alice", sealed(t, "password"))
	if !goldap.IsErrorWithCode(err, goldap.LDAPResultReferral) {
		t.Fatalf("Authenticate = %v, want result code %d", err, goldap.LDAPResultReferral)
	}
	target.Close()
	assertBinds(t, target, nil)
}

// writeReferral answers a bind with resultCode referral (RFC 4511 4.1.10).
func writeReferral(conn net.Conn, messageID int64, uri string) error {
	resp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appBindResponse, nil, "Response")
	resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, goldap.LDAPResultReferral, "resultCode"))
	resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	referral := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "referral")
	referral.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, uri, "URI"))
	resp.AppendChild(referral)
	return writeMessage(conn, messageID, resp)
}

// emptyPassword is a live handle that holds no bytes. go-enclave refuses to
// make one, but Authenticate accepts any ByteAccess.
type emptyPassword struct{ enclave.ByteAccess }

func (emptyPassword) WithBytes(fn func([]byte) error) error { return fn(nil) }

// TestLDAPAuthenticateEmptyPasswordRefused guards against the unauthenticated
// bind of RFC 4513 5.1.2: many directories answer a DN with an empty password
// with success. The stub here would accept it.
func TestLDAPAuthenticateEmptyPasswordRefused(t *testing.T) {
	for name, password := range map[string]enclave.ByteAccess{
		"nil":   nil,
		"empty": emptyPassword{sealed(t, "ignored")},
	} {
		t.Run(name, func(t *testing.T) {
			srv := startStubServer(t, map[string]string{userDN: ""})
			auth, err := ldapauth.NewAuthenticator("ldap://"+srv.Addr(), ldapauth.WithUserDNTemplate(userTemplate))
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			t.Cleanup(func() { _ = auth.Close() })

			if err := auth.Authenticate(context.Background(), "alice", password); err == nil {
				t.Fatal("an empty password was accepted")
			}
			srv.Close()
			assertBinds(t, srv, nil)
		})
	}
}
