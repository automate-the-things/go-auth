//go:build integration

package radius_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	radiuslib "github.com/jeremyhahn/go-auth/pkg/radius"
)

const (
	testAddr    = "127.0.0.1:1812"
	testTLSAddr = "127.0.0.1:2083"
	testSecret  = "testing123"
)

func newAuthenticator(t *testing.T) *radiuslib.Authenticator {
	t.Helper()
	auth, err := radiuslib.NewAuthenticator(testAddr, sealed(t, testSecret))
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })
	return auth
}

func newTLSAuthenticator(t *testing.T) *radiuslib.Authenticator {
	t.Helper()
	tlsCfg := loadTLSConfig(t)
	auth, err := radiuslib.NewAuthenticator(testTLSAddr, sealed(t, testSecret), radiuslib.WithTLSConfig(tlsCfg))
	if err != nil {
		t.Fatalf("failed to create TLS authenticator: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })
	return auth
}

func newEAPTLSAuthenticator(t *testing.T) *radiuslib.Authenticator {
	t.Helper()
	tlsCfg := loadTLSConfig(t)
	config := &radiuslib.EAPTLSConfig{
		TLSConfig:     tlsCfg,
		Identity:      "radius-client",
		OuterIdentity: "radius-client",
		FragmentSize:  1600,
	}
	auth, err := radiuslib.NewAuthenticator(testAddr, sealed(t, testSecret), radiuslib.WithEAPTLS(config))
	if err != nil {
		t.Fatalf("failed to create EAP-TLS authenticator: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })
	return auth
}

func loadTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("failed to resolve caller file path")
	}
	certDir := filepath.Join(filepath.Dir(filename), "..", "..", "..", "pkg", "radius", "testdata", "certs")
	caPEM, err := os.ReadFile(filepath.Join(certDir, "ca.pem"))
	if err != nil {
		t.Fatalf("failed to read CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("failed to append CA cert")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, "client.pem"), filepath.Join(certDir, "client.key"))
	if err != nil {
		t.Fatalf("failed to load client cert: %v", err)
	}
	return &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   "127.0.0.1",
	}
}

// newEAPTLSOverTLSAuthenticator runs EAP-TLS inside RadSec. Both handshakes use
// the certificates of the test image.
func newEAPTLSOverTLSAuthenticator(t *testing.T) *radiuslib.Authenticator {
	t.Helper()
	auth, err := radiuslib.NewAuthenticator(
		testTLSAddr,
		sealed(t, testSecret),
		radiuslib.WithTLSConfig(loadTLSConfig(t)),
		radiuslib.WithEAPTLS(&radiuslib.EAPTLSConfig{
			TLSConfig:     loadTLSConfig(t),
			Identity:      "radius-client",
			OuterIdentity: "radius-client",
			FragmentSize:  1600,
		}),
	)
	if err != nil {
		t.Fatalf("failed to create EAP-TLS over RadSec authenticator: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })
	return auth
}

// untrustedRoots returns a pool that holds only a new CA, which did not sign
// the server certificate.
func untrustedRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Untrusted RADIUS CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create CA cert: %v", err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool
}

func withTimeout(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 5*time.Second)
}

func TestAuthenticateSuccess(t *testing.T) {
	auth := newAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	if err := auth.Authenticate(ctx, "radiususer", sealed(t, "radiuspass")); err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
}

func TestAuthenticateRejectsWrongPassword(t *testing.T) {
	auth := newAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	err := auth.Authenticate(ctx, "radiususer", sealed(t, "wrongpass"))
	if err == nil {
		t.Fatal("expected failure for wrong password")
	}
	if err != radiuslib.ErrRejected {
		t.Fatalf("expected ErrRejected, got %v", err)
	}
}

func TestAuthenticateRejectsUnknownUser(t *testing.T) {
	auth := newAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	err := auth.Authenticate(ctx, "unknown", sealed(t, "radiuspass"))
	if err == nil {
		t.Fatal("expected failure for unknown user")
	}
	if err != radiuslib.ErrRejected {
		t.Fatalf("expected ErrRejected, got %v", err)
	}
}

func TestAuthenticateSuccessTLS(t *testing.T) {
	auth := newTLSAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	if err := auth.Authenticate(ctx, "radiususer", sealed(t, "radiuspass")); err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
}

func TestAuthenticateRejectsWrongPasswordTLS(t *testing.T) {
	auth := newTLSAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	err := auth.Authenticate(ctx, "radiususer", sealed(t, "wrongpass"))
	if err == nil {
		t.Fatal("expected failure for wrong password")
	}
	if err != radiuslib.ErrRejected {
		t.Fatalf("expected ErrRejected, got %v", err)
	}
}

func TestAuthenticateRejectsUnknownUserTLS(t *testing.T) {
	auth := newTLSAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	err := auth.Authenticate(ctx, "unknown", sealed(t, "radiuspass"))
	if err == nil {
		t.Fatal("expected failure for unknown user")
	}
	if err != radiuslib.ErrRejected {
		t.Fatalf("expected ErrRejected, got %v", err)
	}
}

func TestAuthenticateEAPTLSSuccess(t *testing.T) {
	auth := newEAPTLSAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	if err := auth.Authenticate(ctx, "radius-client", sealed(t, "")); err != nil {
		t.Fatalf("expected EAP-TLS success, got error: %v", err)
	}
}

func TestAuthenticateEAPTLSSuccessTLS(t *testing.T) {
	auth := newEAPTLSOverTLSAuthenticator(t)

	ctx, cancel := withTimeout(t)
	defer cancel()

	if err := auth.Authenticate(ctx, "radius-client", sealed(t, "")); err != nil {
		t.Fatalf("expected EAP-TLS over RadSec success, got error: %v", err)
	}
}

func TestAuthenticateRefusesUntrustedCATLS(t *testing.T) {
	tlsCfg := loadTLSConfig(t)
	tlsCfg.RootCAs = untrustedRoots(t)
	requireRadSecCertificateRefusal[x509.UnknownAuthorityError](t, tlsCfg)
}

func TestAuthenticateRefusesWrongServerNameTLS(t *testing.T) {
	tlsCfg := loadTLSConfig(t)
	tlsCfg.ServerName = "wrong.invalid"
	requireRadSecCertificateRefusal[x509.HostnameError](t, tlsCfg)
}

func TestAuthenticateEAPTLSRefusesUntrustedCA(t *testing.T) {
	tlsCfg := loadTLSConfig(t)
	tlsCfg.RootCAs = untrustedRoots(t)
	requireEAPTLSRefusal(t, tlsCfg)
}

func TestAuthenticateEAPTLSRefusesWrongServerName(t *testing.T) {
	tlsCfg := loadTLSConfig(t)
	tlsCfg.ServerName = "wrong.invalid"
	requireEAPTLSRefusal(t, tlsCfg)
}

// requireRadSecCertificateRefusal logs in by PAP over RadSec with valid
// credentials, and expects the client to refuse the server certificate for the
// reason Cause.
func requireRadSecCertificateRefusal[Cause error](t *testing.T, tlsCfg *tls.Config) {
	t.Helper()
	auth, err := radiuslib.NewAuthenticator(testTLSAddr, sealed(t, testSecret), radiuslib.WithTLSConfig(tlsCfg))
	if err != nil {
		t.Fatalf("failed to create TLS authenticator: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })

	ctx, cancel := withTimeout(t)
	defer cancel()

	err = auth.Authenticate(ctx, "radiususer", sealed(t, "radiuspass"))
	var refusal *tls.CertificateVerificationError
	if !errors.As(err, &refusal) {
		t.Fatalf("expected a *tls.CertificateVerificationError, got %v (%T)", err, err)
	}
	var cause Cause
	if !errors.As(refusal, &cause) {
		t.Fatalf("expected the certificate to be refused with a %T, got %v (%T)", cause, refusal.Err, refusal.Err)
	}
}

// requireEAPTLSRefusal logs in by EAP-TLS over UDP with tlsCfg, whose client
// certificate is valid but which does not accept the server's. The login must
// fail before its deadline. The error is the server's choice, so any will do.
func requireEAPTLSRefusal(t *testing.T, tlsCfg *tls.Config) {
	t.Helper()

	// The control: with the right configuration the login succeeds, so an
	// unreachable or broken server cannot pass for a refusal.
	controlCtx, cancelControl := withTimeout(t)
	defer cancelControl()
	if err := newEAPTLSAuthenticator(t).Authenticate(controlCtx, "radius-client", sealed(t, "")); err != nil {
		t.Fatalf("expected EAP-TLS success with the trusted configuration, got error: %v", err)
	}

	auth, err := radiuslib.NewAuthenticator(testAddr, sealed(t, testSecret), radiuslib.WithEAPTLS(&radiuslib.EAPTLSConfig{
		TLSConfig:     tlsCfg,
		Identity:      "radius-client",
		OuterIdentity: "radius-client",
		FragmentSize:  1600,
	}))
	if err != nil {
		t.Fatalf("failed to create EAP-TLS authenticator: %v", err)
	}
	t.Cleanup(func() { _ = auth.Close() })

	ctx, cancel := withTimeout(t)
	defer cancel()

	err = auth.Authenticate(ctx, "radius-client", sealed(t, ""))
	if err == nil {
		t.Fatal("expected failure for a server certificate the client does not accept")
	}
	if ctx.Err() != nil {
		t.Fatalf("expected an error before the deadline, got %v after it", err)
	}
}
