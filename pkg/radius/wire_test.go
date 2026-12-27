package radius

import (
	"errors"
	"net"
	"testing"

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
