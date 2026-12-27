package radius

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	radiuslib "layeh.com/radius"
)

// TestUDPRetryResendsIdenticalRequest proves WithRetry over UDP: the server
// ignores the first datagram and answers only a second one equal to it byte
// for byte, so the login cannot succeed unless the request is resent.
func TestUDPRetryResendsIdenticalRequest(t *testing.T) {
	skipUnderFIPSActivation(t)
	const secret = "shared"

	// first belongs to the server's goroutine; received is shared.
	var first []byte
	var received atomic.Int32
	address := startUDPServer(t, func(request []byte) []byte {
		if received.Add(1) == 1 {
			first = request
			return nil
		}
		if !bytes.Equal(request, first) {
			t.Errorf("resent request differs from the first:\nfirst:  %x\nresent: %x", first, request)
			return nil
		}
		packet, err := radiuslib.Parse(request, []byte(secret))
		if err != nil {
			t.Errorf("parse the resent request: %v", err)
			return nil
		}
		response, err := packet.Response(radiuslib.CodeAccessAccept).Encode()
		if err != nil {
			t.Errorf("encode the Access-Accept: %v", err)
			return nil
		}
		return response
	})

	auth, err := NewAuthenticator(address, sealed(t, secret), WithRetry(20*time.Millisecond))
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
	if err := auth.Authenticate(ctx, "user", sealed(t, "password")); err != nil {
		t.Fatalf("login after %d request(s): %v", received.Load(), err)
	}
	if got := received.Load(); got < 2 {
		t.Fatalf("server received %d request(s), want the first and a resent one", got)
	}
}
