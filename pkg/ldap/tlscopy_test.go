package ldapauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// selfSigned returns a server certificate for host that is its own CA.
func selfSigned(t *testing.T, host string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// handshake runs a TLS handshake of client against a server presenting cert.
func handshake(t *testing.T, client *tls.Config, cert tls.Certificate) error {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		s, err := ln.Accept()
		if err != nil {
			return
		}
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		_ = tls.Server(s, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	}()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(c, client).Handshake()
}

// TestTrustAddedAfterConstructionIsIgnored adds the server's CA to the
// caller's pool after NewAuthenticator: the server stays untrusted.
func TestTrustAddedAfterConstructionIsIgnored(t *testing.T) {
	const host = "dc.example.com"
	cert, leaf := selfSigned(t, host)
	pool := x509.NewCertPool()
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	auth, err := NewAuthenticator("ldaps://"+host, WithUserDNTemplate("cn=%s"), WithTLSConfig(cfg))
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	if err := handshake(t, auth.tlsConfig, cert); err == nil {
		t.Fatal("handshake with an empty pool succeeded")
	}

	pool.AddCert(leaf)

	withCA := cfg.Clone()
	withCA.ServerName = host
	if err := handshake(t, withCA, cert); err != nil {
		t.Fatalf("handshake with the CA in the caller's pool: %v", err)
	}
	if err := handshake(t, auth.tlsConfig, cert); err == nil {
		t.Fatal("a CA added to the caller's pool after construction is trusted")
	}
}

// TestTLSConfigListsAreCopied changes the caller's certificates and lists in
// place after construction; the copy keeps the old values.
func TestTLSConfigListsAreCopied(t *testing.T) {
	cert, leaf := selfSigned(t, "client.example.com")
	named, _ := selfSigned(t, "named.example.com")
	der, namedDER := cert.Certificate[0][0], named.Certificate[0][0]
	cfg := &tls.Config{
		MinVersion:        tls.VersionTLS12,
		Certificates:      []tls.Certificate{cert},
		NameToCertificate: map[string]*tls.Certificate{"named.example.com": &named},
		NextProtos:        []string{"ldap"},
		CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences:  []tls.CurveID{tls.CurveP256},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{Config: []byte{1}, PrivateKey: []byte{2}},
		},
	}
	auth, err := NewAuthenticator("ldaps://dc.example.com", WithUserDNTemplate("cn=%s"), WithTLSConfig(cfg))
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	leaf.Subject.CommonName = "other.example.com"
	leaf.DNSNames[0] = "other.example.com"
	cfg.Certificates[0].Certificate[0][0] ^= 0xff
	cfg.Certificates[0] = tls.Certificate{}
	named.Leaf.Subject.CommonName = "other.example.com"
	named.Certificate[0][0] ^= 0xff
	cfg.NameToCertificate["named.example.com"] = nil
	cfg.NextProtos[0] = "other"
	cfg.CipherSuites[0] = tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	cfg.CurvePreferences[0] = tls.X25519
	cfg.EncryptedClientHelloKeys[0].Config[0] = 9
	cfg.EncryptedClientHelloKeys[0].PrivateKey[0] = 9

	got := auth.tlsConfig
	if len(got.Certificates) != 1 || len(got.Certificates[0].Certificate) != 1 {
		t.Fatal("certificate list changed with the caller's")
	}
	gotNamed := got.NameToCertificate["named.example.com"]
	if gotNamed == nil || gotNamed == &named || gotNamed.Leaf == nil || gotNamed.Leaf == named.Leaf {
		t.Fatal("NameToCertificate entry is shared with the caller's")
	}
	gotLeaf := got.Certificates[0].Leaf
	switch {
	case got.Certificates[0].Certificate[0][0] != der:
		t.Error("certificate bytes changed with the caller's")
	case gotLeaf == nil || gotLeaf == leaf:
		t.Error("the certificate's leaf is shared with the caller's")
	case gotLeaf.Subject.CommonName != "client.example.com" || gotLeaf.DNSNames[0] != "client.example.com":
		t.Error("the certificate's leaf changed with the caller's")
	case gotNamed.Leaf.Subject.CommonName != "named.example.com" || gotNamed.Certificate[0][0] != namedDER:
		t.Error("NameToCertificate entry changed with the caller's")
	case got.NextProtos[0] != "ldap":
		t.Error("NextProtos changed with the caller's")
	case got.CipherSuites[0] != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		t.Error("CipherSuites changed with the caller's")
	case got.CurvePreferences[0] != tls.CurveP256:
		t.Error("CurvePreferences changed with the caller's")
	case got.EncryptedClientHelloKeys[0].Config[0] != 1 || got.EncryptedClientHelloKeys[0].PrivateKey[0] != 2:
		t.Error("EncryptedClientHelloKeys changed with the caller's")
	}
}

// TestUnparsableCertificateLeafIsDropped: a certificate whose DER does not
// parse keeps no leaf in the copy, so crypto/tls reports the chain at the
// handshake, and the constructor does not panic.
func TestUnparsableCertificateLeafIsDropped(t *testing.T) {
	_, leaf := selfSigned(t, "client.example.com")
	for _, cert := range []tls.Certificate{
		{Certificate: [][]byte{{0x30, 0x00}}, Leaf: leaf},
		{Leaf: leaf},
	} {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		auth, err := NewAuthenticator("ldaps://dc.example.com", WithUserDNTemplate("cn=%s"), WithTLSConfig(cfg))
		if err != nil {
			t.Fatalf("NewAuthenticator: %v", err)
		}
		if got := auth.tlsConfig.Certificates[0].Leaf; got != nil {
			t.Errorf("leaf = %v, want none for a chain that does not parse", got.Subject)
		}
	}
}
