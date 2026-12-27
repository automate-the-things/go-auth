package ldapauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

// parseTarget selects what go-ldap's DialURL dials for rawURL, by the same
// rules, and reports the URLs it refuses.
func parseTarget(rawURL string) (target, error) {
	u, err := parseLDAPURL(rawURL)
	if err != nil {
		return target{}, err
	}
	if u.Scheme == "ldapi" {
		// As go-ldap: the host is the socket, or else the path; neither, or
		// the path "/", selects the default socket.
		socket := u.Host
		if socket == "" {
			socket = u.Path
		}
		if socket == "" || socket == "/" {
			socket = defaultLDAPISocket
		}
		return target{network: "unix", address: socket}, nil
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

// parseLDAPURL is go-ldap's: a URL that starts with "ldapi://" carries its
// socket path percent-encoded as its host, which net/url refuses. Up to the
// first "/" is unescaped and is the host; the rest is the path, as written.
// Any other URL, including another spelling of the ldapi scheme, is parsed by
// net/url.
func parseLDAPURL(rawURL string) (*url.URL, error) {
	rest, ok := strings.CutPrefix(rawURL, "ldapi://")
	if !ok {
		return url.Parse(rawURL)
	}
	host, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	host, err := url.PathUnescape(host)
	if err != nil {
		return nil, err
	}
	return &url.URL{Scheme: "ldapi", Host: host, Path: path}, nil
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

// isolatedTLSConfig is cfg.Clone with its own certificate pools, certificates,
// leaves, lists and maps, so that changing the caller's values after
// construction does not reach the copy. Shared, not copied: callbacks, Rand,
// KeyLogWriter, ClientSessionCache, private keys, the *x509.Certificate values
// already in RootCAs and ClientCAs (x509.CertPool.Clone copies the pool, not
// them), and the session ticket keys tls.Config.Clone keeps for a server.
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
			certs[i] = cloneCertificate(crt)
		}
		c.Certificates = certs
	}
	// NameToCertificate is deprecated and unused by a client, but Clone keeps
	// the caller's map and the certificates it points to, so it is copied too.
	if names := c.NameToCertificate; names != nil { //nolint:staticcheck // SA1019: copied, not used
		byName := make(map[string]*tls.Certificate, len(names))
		for name, crt := range names {
			if crt != nil {
				copied := cloneCertificate(*crt)
				crt = &copied
			}
			byName[name] = crt
		}
		c.NameToCertificate = byName //nolint:staticcheck // SA1019: copied, not used
	}
	c.NextProtos = slices.Clone(c.NextProtos)
	c.CipherSuites = slices.Clone(c.CipherSuites)
	c.CurvePreferences = slices.Clone(c.CurvePreferences)
	c.EncryptedClientHelloConfigList = slices.Clone(c.EncryptedClientHelloConfigList)
	if c.EncryptedClientHelloKeys != nil {
		keys := make([]tls.EncryptedClientHelloKey, len(c.EncryptedClientHelloKeys))
		for i, key := range c.EncryptedClientHelloKeys {
			key.Config = slices.Clone(key.Config)
			key.PrivateKey = slices.Clone(key.PrivateKey)
			keys[i] = key
		}
		c.EncryptedClientHelloKeys = keys
	}
	return c
}

// cloneCertificate copies crt's chain and lists. A leaf is parsed again from
// the copied chain, so that changing the caller's parsed leaf does not reach
// the copy; when the chain does not parse, the copy has no leaf and crypto/tls
// reports the chain when it is used. The private key stays shared.
func cloneCertificate(crt tls.Certificate) tls.Certificate {
	crt.Certificate = cloneByteSlices(crt.Certificate)
	crt.SignedCertificateTimestamps = cloneByteSlices(crt.SignedCertificateTimestamps)
	crt.OCSPStaple = slices.Clone(crt.OCSPStaple)
	crt.SupportedSignatureAlgorithms = slices.Clone(crt.SupportedSignatureAlgorithms)
	if crt.Leaf != nil {
		crt.Leaf = nil
		if len(crt.Certificate) > 0 {
			if leaf, err := x509.ParseCertificate(crt.Certificate[0]); err == nil {
				crt.Leaf = leaf
			}
		}
	}
	return crt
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
