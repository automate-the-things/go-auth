package radius

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	radiuslib "layeh.com/radius"
)

// TestRadSecAcceptsTrustedServer is the control for the refusals below: the
// same server and login succeed when the client trusts the server's CA and
// takes the server name from the address.
func TestRadSecAcceptsTrustedServer(t *testing.T) {
	skipUnderFIPSActivation(t)
	pool, server, _ := generateTestCerts(t)

	if err := loginOverRadSec(t, server, &tls.Config{RootCAs: pool}, 1); err != nil {
		t.Fatalf("login to a trusted RadSec server: %v", err)
	}
}

// TestRadSecRefusesUntrustedCA proves that a server whose certificate comes
// from a CA outside RootCAs is refused before any RADIUS packet is sent.
func TestRadSecRefusesUntrustedCA(t *testing.T) {
	skipUnderFIPSActivation(t)
	_, server, _ := generateTestCerts(t)
	otherPool, _, _ := generateTestCerts(t)

	err := loginOverRadSec(t, server, &tls.Config{RootCAs: otherPool}, 0)
	requireCertificateRefusal[x509.UnknownAuthorityError](t, err)
}

// TestRadSecRefusesWrongServerName proves that a certificate from the trusted
// CA is refused, before any RADIUS packet is sent, when it does not cover
// ServerName.
func TestRadSecRefusesWrongServerName(t *testing.T) {
	skipUnderFIPSActivation(t)
	pool, server, _ := generateTestCerts(t)

	err := loginOverRadSec(t, server, &tls.Config{RootCAs: pool, ServerName: "wrong.invalid"}, 0)
	requireCertificateRefusal[x509.HostnameError](t, err)
}

// loginOverRadSec runs one PAP login through the production TLS dialer against
// a server that presents serverCert and accepts every request, and returns the
// login's error. When the server has stopped, the test fails unless it read
// exactly wantPackets RADIUS packets.
func loginOverRadSec(t *testing.T, serverCert tls.Certificate, clientConfig *tls.Config, wantPackets int) error {
	t.Helper()
	const secret = "radsec"

	// packets belongs to the server's goroutine until the server has stopped.
	// Cleanups run last in, first out: this one runs after the server's.
	var packets int
	t.Cleanup(func() {
		if packets != wantPackets {
			t.Errorf("server read %d RADIUS packet(s), want %d", packets, wantPackets)
		}
	})
	serverConfig := &tls.Config{Certificates: []tls.Certificate{serverCert}}
	address := startRadSecServer(t, serverConfig, func(request []byte) []byte {
		packets++
		packet, err := radiuslib.Parse(request, []byte(secret))
		if err != nil {
			t.Errorf("parse the request: %v", err)
			return nil
		}
		response, err := packet.Response(radiuslib.CodeAccessAccept).Encode()
		if err != nil {
			t.Errorf("encode the Access-Accept: %v", err)
			return nil
		}
		return response
	})

	auth, err := NewAuthenticator(address, sealed(t, secret), WithTLSConfig(clientConfig))
	if err != nil {
		t.Fatalf("create the authenticator: %v", err)
	}
	t.Cleanup(func() {
		if err := auth.Close(); err != nil {
			t.Errorf("close the authenticator: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return auth.Authenticate(ctx, "user", sealed(t, "password"))
}

// requireCertificateRefusal fails the test unless err is the TLS client's
// refusal of the server certificate, for the reason Cause.
func requireCertificateRefusal[Cause error](t *testing.T, err error) {
	t.Helper()
	var refusal *tls.CertificateVerificationError
	if !errors.As(err, &refusal) {
		t.Fatalf("login error = %v (%T), want a *tls.CertificateVerificationError", err, err)
	}
	var cause Cause
	if !errors.As(refusal, &cause) {
		t.Fatalf("certificate refused with %v (%T), want a %T", refusal.Err, refusal.Err, cause)
	}
}
