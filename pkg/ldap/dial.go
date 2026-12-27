package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// defaultLDAPISocket is where OpenLDAP listens when an ldapi URL names no path.
const defaultLDAPISocket = "/var/run/slapd/ldapi"

// errMissingHost refuses a network URL that names no host.
var errMissingHost = errors.New("url names no host")

// target is what an LDAP URL says to connect to.
type target struct {
	network string
	address string
	host    string // the name a certificate must carry; empty for ldapi
	tls     bool   // TLS from the first byte
}

// parseTarget accepts the URLs go-ldap's DialURL accepts.
func parseTarget(rawURL string) (target, error) {
	// net/url rejects the percent-encoded socket path an ldapi URL carries as
	// its host.
	if scheme, rest, ok := strings.Cut(rawURL, "://"); ok && strings.EqualFold(scheme, "ldapi") {
		return parseSocketTarget(rest)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return target{}, err
	}
	t := target{network: "tcp", host: u.Hostname()}
	if t.host == "" {
		return target{}, errMissingHost
	}
	port := ldap.DefaultLdapPort
	switch u.Scheme {
	case "ldap":
	case "ldaps":
		t.tls = true
		port = ldap.DefaultLdapsPort
	case "cldap":
		t.network = "udp"
	default:
		return target{}, fmt.Errorf("unknown scheme %q", u.Scheme)
	}
	if u.Port() != "" {
		port = u.Port()
	}
	t.address = net.JoinHostPort(t.host, port)
	return t, nil
}

func parseSocketTarget(rest string) (target, error) {
	// A query or fragment would be dropped silently, and a client that
	// treats it as part of the path would reach another socket: neither is
	// accepted.
	if strings.ContainsAny(rest, "?#") {
		return target{}, fmt.Errorf("%w: a query or fragment is not allowed", ErrInvalidLDAPIURL)
	}
	// The authority, up to the first "/", may carry the socket path
	// percent-encoded; net/url refuses that in a host, so it is unescaped
	// here. It must name an absolute path: anything else is a host, which a
	// Unix socket does not have.
	authority, path, hasPath := strings.Cut(rest, "/")
	socket, err := url.PathUnescape(authority)
	if err != nil {
		return target{}, fmt.Errorf("%w: %w", ErrInvalidLDAPIURL, err)
	}
	if socket != "" && !strings.HasPrefix(socket, "/") {
		return target{}, fmt.Errorf("%w: a host is not allowed, encode the socket path or give it as the path", ErrInvalidLDAPIURL)
	}
	// The path is unescaped by net/url, which refuses a malformed escape. It
	// names the socket when the authority does not; after an encoded socket
	// path it is the base DN and is ignored.
	if hasPath {
		u, err := url.Parse("ldapi:///" + path)
		if err != nil {
			return target{}, fmt.Errorf("%w: %w", ErrInvalidLDAPIURL, err)
		}
		if socket == "" && u.Path != "/" {
			socket = u.Path
		}
	}
	if socket == "" {
		socket = defaultLDAPISocket
	}
	return target{network: "unix", address: socket}, nil
}

// boundConn is a go-ldap connection that lives no longer than a context.
type boundConn struct {
	*ldap.Conn
	stop func() bool
}

// bindToContext closes raw, the network connection under conn, when ctx ends.
// It leaves conn alone: go-ldap replaces its connection during StartTLS
// without a lock, so closing conn from another goroutine would race with
// that. Closing raw fails the read or write in progress, and go-ldap then
// shuts itself down.
func bindToContext(ctx context.Context, conn *ldap.Conn, raw net.Conn) *boundConn {
	return &boundConn{Conn: conn, stop: context.AfterFunc(ctx, func() { _ = raw.Close() })}
}

// Close closes the connection. The context still applies while it runs.
func (c *boundConn) Close() error {
	defer c.stop()
	return c.Conn.Close()
}

func (a *Authenticator) dial(ctx context.Context) (ldapConn, error) {
	if a.dialContext != nil {
		return a.dialContext(ctx)
	}
	conn, err := a.connect(ctx)
	if err != nil {
		return nil, stepError(ctx, "dial", ldap.NewError(ldap.ErrorNetwork, err))
	}
	return conn, nil
}

func (a *Authenticator) connect(ctx context.Context) (*boundConn, error) {
	if a.targetErr != nil {
		return nil, a.targetErr
	}
	t := a.target
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, t.network, t.address)
	if err != nil {
		return nil, err
	}
	stream := raw
	if t.tls {
		tlsConn := tls.Client(raw, a.tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		stream = tlsConn
	}
	conn := ldap.NewConn(stream, t.tls)
	conn.Start()
	return bindToContext(ctx, conn, raw), nil
}

// clientTLSConfig returns the configuration for connections to host: a copy
// of cfg, or the default when cfg is nil, that verifies host unless cfg names
// another server.
func clientTLSConfig(cfg *tls.Config, host string) *tls.Config {
	if cfg == nil {
		cfg = defaultTLSConfig()
	}
	cfg = isolatedTLSConfig(cfg)
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	return cfg
}

// isolatedTLSConfig is cfg.Clone with its own certificate pools, certificate
// chains and lists, so that changing the caller's values after construction
// does not reach the copy. Callbacks, Rand, KeyLogWriter and
// ClientSessionCache stay shared, and so do private keys and parsed leaves.
func isolatedTLSConfig(cfg *tls.Config) *tls.Config {
	c := cfg.Clone()
	if c.RootCAs != nil {
		c.RootCAs = c.RootCAs.Clone()
	}
	if c.ClientCAs != nil {
		c.ClientCAs = c.ClientCAs.Clone()
	}
	if c.Certificates != nil {
		certs := make([]tls.Certificate, len(c.Certificates))
		for i, crt := range c.Certificates {
			crt.Certificate = cloneByteSlices(crt.Certificate)
			crt.SignedCertificateTimestamps = cloneByteSlices(crt.SignedCertificateTimestamps)
			crt.OCSPStaple = slices.Clone(crt.OCSPStaple)
			crt.SupportedSignatureAlgorithms = slices.Clone(crt.SupportedSignatureAlgorithms)
			certs[i] = crt
		}
		c.Certificates = certs
	}
	c.NextProtos = slices.Clone(c.NextProtos)
	c.CipherSuites = slices.Clone(c.CipherSuites)
	c.CurvePreferences = slices.Clone(c.CurvePreferences)
	c.EncryptedClientHelloConfigList = slices.Clone(c.EncryptedClientHelloConfigList)
	return c
}

func cloneByteSlices(in [][]byte) [][]byte {
	if in == nil {
		return nil
	}
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = slices.Clone(b)
	}
	return out
}

func defaultTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// stepError names the step that failed. When ctx has ended the error matches
// ctx.Err() too, unless the directory had already answered: a refusal stays a
// refusal and is not reported as a login that ran out of time.
func stepError(ctx context.Context, step string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && !isDirectoryAnswer(err) && !errors.Is(err, ctxErr) {
		return fmt.Errorf("ldap: %s failed: %w: %w", step, ctxErr, err)
	}
	return fmt.Errorf("ldap: %s failed: %w", step, err)
}

// isDirectoryAnswer reports whether err carries a result code the server sent,
// as opposed to one of the codes go-ldap uses for its own failures.
func isDirectoryAnswer(err error) bool {
	var ldapErr *ldap.Error
	return errors.As(err, &ldapErr) &&
		(ldapErr.ResultCode < ldap.ErrorNetwork || ldapErr.ResultCode > ldap.ErrorEmptyPassword)
}
