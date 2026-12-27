package radius

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// TestAuthenticateEAPTLSOverUDP is the control for the socket path: EAP-TLS
// through the production UDP client succeeds.
func TestAuthenticateEAPTLSOverUDP(t *testing.T) {
	skipUnderFIPSActivation(t)
	serverCfg, clientCfg := mustLoadTLSConfigs(t)
	srv := newFakeEAPTLSServer(t, []byte("sharedsecret"), serverCfg, decisionAccept)
	t.Cleanup(srv.Close)

	if err := loginEAPTLSOverWire(t, srv, clientCfg, startEAPTLSOverUDP); err != nil {
		t.Fatalf("EAP-TLS login over UDP: %v", err)
	}
	srv.assertHandshakeComplete()
}

// TestAuthenticateEAPTLSOverRadSec uses WithTLSConfig and WithEAPTLS together.
// The client opens one TLS connection for each round trip.
func TestAuthenticateEAPTLSOverRadSec(t *testing.T) {
	skipUnderFIPSActivation(t)
	serverCfg, clientCfg := mustLoadTLSConfigs(t)
	srv := newFakeEAPTLSServer(t, []byte("sharedsecret"), serverCfg, decisionAccept)
	t.Cleanup(srv.Close)

	var connections, requests atomic.Int32
	start := func(t *testing.T, handler func(request []byte) []byte) (string, []Option) {
		t.Helper()
		radSecServer, radSecClient := radSecTLSConfigs(t)
		radSecServer.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			connections.Add(1)
			return nil, nil
		}
		address := startRadSecServer(t, radSecServer, func(request []byte) []byte {
			requests.Add(1)
			return handler(request)
		})
		return address, []Option{WithTLSConfig(radSecClient)}
	}

	if err := loginEAPTLSOverWire(t, srv, clientCfg, start); err != nil {
		t.Fatalf("EAP-TLS login over RadSec: %v", err)
	}
	srv.assertHandshakeComplete()
	if requests.Load() < 2 {
		t.Errorf("the login took %d round trip(s), want several", requests.Load())
	}
	if connections.Load() != requests.Load() {
		t.Errorf("server counted %d TLS connection(s) for %d round trip(s), want one each", connections.Load(), requests.Load())
	}
}

// TestAuthenticateEAPTLSRefusesUntrustedCA proves that the client refuses an
// EAP-TLS server whose certificate comes from a CA outside RootCAs.
func TestAuthenticateEAPTLSRefusesUntrustedCA(t *testing.T) {
	skipUnderFIPSActivation(t)
	otherPool, _, _ := generateTestCerts(t)
	testEAPTLSCertificateRefusal[x509.UnknownAuthorityError](t, func(clientCfg *tls.Config) {
		clientCfg.RootCAs = otherPool
	})
}

// TestAuthenticateEAPTLSRefusesWrongServerName proves that the client refuses
// an EAP-TLS server whose trusted certificate does not cover ServerName.
func TestAuthenticateEAPTLSRefusesWrongServerName(t *testing.T) {
	skipUnderFIPSActivation(t)
	testEAPTLSCertificateRefusal[x509.HostnameError](t, func(clientCfg *tls.Config) {
		clientCfg.ServerName = "wrong.invalid"
	})
}

// testEAPTLSCertificateRefusal logs in on both transports with an EAP-TLS
// client configuration that misconfigure has changed so that the client refuses
// the server certificate, for the reason Cause. The RadSec connection itself is
// trusted. The login must fail whatever the server then decides.
func testEAPTLSCertificateRefusal[Cause error](t *testing.T, misconfigure func(clientCfg *tls.Config)) {
	t.Helper()
	transports := []struct {
		name  string
		start startEAPTLSWire
	}{
		{name: "udp", start: startEAPTLSOverUDP},
		{name: "radsec", start: startEAPTLSOverRadSec},
	}
	decisions := []struct {
		name     string
		decision finalDecision
		check    func(t *testing.T, err error)
	}{
		{name: "Access-Reject", decision: decisionReject, check: func(t *testing.T, err error) {
			t.Helper()
			if !errors.Is(err, ErrRejected) {
				t.Fatalf("login error = %v, want ErrRejected", err)
			}
		}},
		{name: "Access-Accept", decision: decisionAccept, check: requireCertificateRefusal[Cause]},
	}

	for _, transport := range transports {
		t.Run(transport.name, func(t *testing.T) {
			for _, tt := range decisions {
				t.Run(tt.name, func(t *testing.T) {
					serverCfg, clientCfg := mustLoadTLSConfigs(t)
					misconfigure(clientCfg)
					srv := newFakeEAPTLSServer(t, []byte("sharedsecret"), serverCfg, tt.decision)
					srv.tolerateHandshakeError = true
					t.Cleanup(srv.Close)

					tt.check(t, loginEAPTLSOverWire(t, srv, clientCfg, transport.start))

					// Without this, a client that accepts the certificate
					// would still pass the Access-Reject case.
					if !srv.handshakeComplete() {
						t.Fatal("the server decided before its handshake ended")
					}
					if srv.handshakeErr == nil {
						t.Error("the server-side handshake succeeded, want it refused by the client")
					}
				})
			}
		})
	}
}

// startEAPTLSWire starts a server with handler on one transport. It returns the
// server's address and the options that select the transport.
type startEAPTLSWire func(t *testing.T, handler func(request []byte) []byte) (address string, opts []Option)

func startEAPTLSOverUDP(t *testing.T, handler func(request []byte) []byte) (string, []Option) {
	t.Helper()
	return startUDPServer(t, handler), nil
}

func startEAPTLSOverRadSec(t *testing.T, handler func(request []byte) []byte) (string, []Option) {
	t.Helper()
	serverCfg, clientCfg := radSecTLSConfigs(t)
	return startRadSecServer(t, serverCfg, handler), []Option{WithTLSConfig(clientCfg)}
}

// radSecTLSConfigs returns the two ends of a trusted RadSec connection. Their
// CA is not the one of the EAP-TLS handshake inside.
func radSecTLSConfigs(t *testing.T) (serverCfg, clientCfg *tls.Config) {
	t.Helper()
	pool, server, _ := generateTestCerts(t)
	return &tls.Config{Certificates: []tls.Certificate{server}}, &tls.Config{RootCAs: pool}
}

// loginEAPTLSOverWire runs one EAP-TLS login against srv on the transport of
// start, and returns the login's error. srv runs on the calling goroutine,
// which must be the test's.
func loginEAPTLSOverWire(t *testing.T, srv *fakeEAPTLSServer, clientCfg *tls.Config, start startEAPTLSWire) error {
	t.Helper()
	handler, serve := serveEAPTLS(srv)
	address, opts := start(t, handler)

	auth, err := NewAuthenticator(
		address,
		sealed(t, string(srv.secret)),
		append(opts, WithEAPTLS(&EAPTLSConfig{TLSConfig: clientCfg}))...,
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
	password := sealed(t, "")
	login := make(chan error, 1)
	go func() { login <- auth.Authenticate(ctx, "user@example", password) }()
	return serve(login)
}
