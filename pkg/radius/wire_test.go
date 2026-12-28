package radius

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	radiuslib "layeh.com/radius"
)

// startUDPServer listens on a loopback UDP port until the test ends and
// returns its address. handler gets the raw bytes of each datagram, which it
// may keep, and returns the datagram to answer with, or nil to stay silent.
//
// handler runs on the server's goroutine, one datagram at a time: it must
// report failures with t.Errorf, never t.Fatalf. The server has stopped before
// the test completes.
func startUDPServer(t *testing.T, handler func(request []byte) []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on UDP: %v", err)
	}

	done := make(chan struct{})
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close the UDP server: %v", err)
		}
		<-done
	})

	go func() {
		defer close(done)
		buf := make([]byte, radiuslib.MaxPacketLength)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("UDP server read: %v", err)
				}
				return
			}
			response := handler(append([]byte(nil), buf[:n]...))
			if response == nil {
				continue
			}
			if _, err := conn.WriteTo(response, peer); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("UDP server write: %v", err)
			}
		}
	}()

	return conn.LocalAddr().String()
}

// radSecConnTimeout bounds each connection of startRadSecServer, so a client
// that never closes its connection fails the test instead of hanging it.
const radSecConnTimeout = 10 * time.Second

// startRadSecServer serves RADIUS over TLS on a loopback TCP port until the
// test ends and returns its address. handler gets the raw bytes of each packet,
// which it may keep, and returns the packet to answer with, or nil to stay
// silent. It is never called on a connection whose TLS handshake failed; such a
// failure is logged only, because a client may refuse the server on purpose.
//
// handler runs on the server's goroutine, one connection and one packet at a
// time: it must report failures with t.Errorf, never t.Fatalf. The server has
// read everything the client sent and stopped before the test completes, so a
// cleanup registered before this call sees the final state of handler.
func startRadSecServer(t *testing.T, tlsConfig *tls.Config, handler func(request []byte) []byte) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on TCP: %v", err)
	}

	done := make(chan struct{})
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close the RadSec server: %v", err)
		}
		<-done
	})

	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("RadSec server accept: %v", err)
				}
				return
			}
			serveRadSecConn(t, tls.Server(conn, tlsConfig), handler)
		}
	}()

	return listener.Addr().String()
}

// serveRadSecConn answers the packets of one connection until the client closes
// it. Each answer is one Write, because the client takes each Read for a packet.
func serveRadSecConn(t *testing.T, conn *tls.Conn, handler func(request []byte) []byte) {
	// The client usually closes first, so the close_notify may find no peer.
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(radSecConnTimeout)); err != nil {
		t.Errorf("RadSec server deadline: %v", err)
		return
	}
	if err := conn.Handshake(); err != nil {
		t.Logf("RadSec server handshake: %v", err)
		return
	}
	for {
		request, err := readRADIUSPacket(conn)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Errorf("RadSec server read: %v", err)
			return
		}
		response := handler(request)
		if response == nil {
			continue
		}
		if _, err := conn.Write(response); err != nil {
			t.Errorf("RadSec server write: %v", err)
			return
		}
	}
}

// readRADIUSPacket reads one packet from a stream by its length field
// (RFC 2865 section 3). It returns io.EOF only when the stream ends between
// packets.
func readRADIUSPacket(r io.Reader) ([]byte, error) {
	const (
		prefixLength    = 4 // code, identifier and length
		minPacketLength = 20
	)
	prefix := make([]byte, prefixLength)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(prefix[2:]))
	if length < minPacketLength || length > radiuslib.MaxPacketLength {
		return nil, fmt.Errorf("invalid RADIUS packet length %d", length)
	}
	packet := make([]byte, length)
	copy(packet, prefix)
	if _, err := io.ReadFull(r, packet[prefixLength:]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return packet, nil
}

// serveEAPTLS puts srv behind a socket. handler is for startUDPServer or
// startRadSecServer; it only hands each request over to serve and waits for the
// answer. serve runs srv, whose failures are t.Fatalf calls, so the test
// goroutine must call it, once, with the login running on another goroutine. It
// answers requests until login delivers the login's result, and returns that.
// ctx is the login's: when it ends, or login delivers, every wait of srv ends
// and fails the test. Once serve has ended, by a failure too, handler answers
// nothing.
func serveEAPTLS(srv *fakeEAPTLSServer) (handler func(request []byte) []byte, serve func(ctx context.Context, login <-chan error) error) {
	type exchange struct {
		request []byte
		answer  chan<- []byte
	}
	exchanges := make(chan exchange)
	stopped := make(chan struct{})

	handler = func(request []byte) []byte {
		answer := make(chan []byte, 1)
		select {
		case exchanges <- exchange{request: request, answer: answer}:
		case <-stopped:
			return nil
		}
		select {
		case response := <-answer:
			return response
		case <-stopped:
			return nil
		}
	}

	serve = func(ctx context.Context, login <-chan error) error {
		srv.t.Helper()
		defer close(stopped)
		ctx, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)

		// The login may end while srv waits, so its result is received here
		// and ends srv's waits through ctx.
		result := make(chan error, 1)
		go func() {
			select {
			case err := <-login:
				result <- err
				cancel(fmt.Errorf("the login returned %v", err))
			case <-stopped:
			}
		}()

		for {
			select {
			case e := <-exchanges:
				if ctx.Err() != nil {
					e.answer <- nil
					continue
				}
				e.answer <- answerEAPTLS(ctx, srv, e.request)
			case err := <-result:
				return err
			}
		}
	}

	return handler, serve
}

// answerEAPTLS returns srv's answer to one encoded request, waiting for srv's
// TLS server no longer than ctx lasts. It fails the test with t.Fatalf, so it
// must run on the test goroutine.
func answerEAPTLS(ctx context.Context, srv *fakeEAPTLSServer, request []byte) []byte {
	srv.t.Helper()
	packet, err := radiuslib.Parse(request, srv.secret)
	if err != nil {
		srv.t.Fatalf("parse the request: %v", err)
	}
	response, err := srv.exchange(ctx, packet, "")
	if err != nil {
		srv.t.Fatalf("answer the request: %v", err)
	}
	// Encode derives the Response Authenticator from the request's.
	response.Authenticator = packet.Authenticator
	encoded, err := response.Encode()
	if err != nil {
		srv.t.Fatalf("encode the answer: %v", err)
	}
	return encoded
}
