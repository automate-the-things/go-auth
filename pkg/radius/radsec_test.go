package radius

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"strings"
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

// TestRadSecSendsLargeRequestInOneRecord proves that a RadSec request larger
// than one network segment travels in one TLS record. FreeRADIUS takes each
// record as one whole RADIUS packet, and crypto/tls sizes the first records of
// a connection to about 1200 bytes unless dynamic record sizing is off. A
// tls.Conn Read returns the data of at most one record, so the server's first
// Read must return the whole packet its length field states. The caller's
// configuration must keep the field as it was.
func TestRadSecSendsLargeRequestInOneRecord(t *testing.T) {
	skipUnderFIPSActivation(t)
	const minRequestLength = 1200
	pool, serverCert, _ := generateTestCerts(t)
	_, eapCfg := mustLoadTLSConfigs(t)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on TCP: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	type firstRead struct {
		n, length int
		err       error
	}
	reads := make(chan firstRead, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			reads <- firstRead{err: err}
			return
		}
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{serverCert}})
		// Closing without an answer ends the login; only the read matters.
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(radSecConnTimeout)); err != nil {
			reads <- firstRead{err: err}
			return
		}
		buf := make([]byte, radiuslib.MaxPacketLength)
		n, err := conn.Read(buf)
		if err != nil {
			reads <- firstRead{err: err}
			return
		}
		length := 0
		if n >= 4 {
			length = int(binary.BigEndian.Uint16(buf[2:4]))
		}
		reads <- firstRead{n: n, length: length}
	}()

	radSecCfg := &tls.Config{RootCAs: pool}
	auth, err := NewAuthenticator(listener.Addr().String(), sealed(t, "radsec"),
		WithTLSConfig(radSecCfg),
		// The identity goes in the first request, so it alone makes that
		// request larger than one segment.
		WithEAPTLS(&EAPTLSConfig{
			TLSConfig:     eapCfg,
			Identity:      strings.Repeat("i", 2000),
			OuterIdentity: "user",
		}),
	)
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
	loginErr := auth.Authenticate(ctx, "user", sealed(t, ""))
	if loginErr == nil {
		t.Error("login succeeded against a server that never answers")
	}

	// A client that fails before it connects leaves the server in Accept.
	// Closing the listener ends that goroutine; its send is buffered.
	var got firstRead
	select {
	case got = <-reads:
	case <-time.After(radSecConnTimeout):
		_ = listener.Close()
		t.Fatalf("the server read no request within %v; the login returned %v", radSecConnTimeout, loginErr)
	}
	if got.err != nil {
		t.Fatalf("server read: %v", got.err)
	}
	if got.length <= minRequestLength {
		t.Fatalf("request length %d, want more than %d for the test to mean anything", got.length, minRequestLength)
	}
	if got.n != got.length {
		t.Errorf("the first TLS record carried %d of the request's %d bytes, want all of them", got.n, got.length)
	}
	if radSecCfg.DynamicRecordSizingDisabled {
		t.Error("the caller's TLS configuration has DynamicRecordSizingDisabled set, want it unchanged")
	}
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
