package signalbox

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func waitDone(t *testing.T, c *Client, what string) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: the client was not told it had been removed", what)
	}
}

// UDP has no disconnect signal, so a revoked or expired device must be told
// explicitly, or it believes it is still connected until its pings time out.
func TestRevokedUDPClientLearnsImmediately(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	auth := newAuth(a, b)
	hub := NewHub(Config{Auth: auth})
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&UDPServer{Hub: hub, PC: pc}).Serve(ctx)

	ca, err := DialUDP(ctx, pc.LocalAddr().String(), a.sign, a.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cb, err := DialUDP(ctx, pc.LocalAddr().String(), b.sign, b.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()

	auth.mu.Lock()
	auth.revoked[a.wg] = true
	auth.mu.Unlock()
	hub.Recheck()

	waitDone(t, ca, "revoked UDP client")
	if cb.Err() != nil {
		t.Fatal("an unrelated client was disconnected")
	}
	select {
	case <-cb.Done():
		t.Fatal("an unrelated client was disconnected")
	default:
	}
}

func TestRevokedWebSocketClientLearnsImmediately(t *testing.T) {
	a := newDev(t, "u1")
	auth := newAuth(a)
	hub := NewHub(Config{Auth: auth})
	srv := httptest.NewServer(&WSServer{Hub: hub})
	defer srv.Close()
	ca, err := DialWS(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil, a.sign, a.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	auth.mu.Lock()
	auth.revoked[a.wg] = true
	auth.mu.Unlock()
	hub.Recheck()
	waitDone(t, ca, "revoked WebSocket client")
}

// A device that merely reconnects must not be kicked by its own old session.
func TestReconnectDoesNotKickTheNewSession(t *testing.T) {
	a := newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a)})
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&UDPServer{Hub: hub, PC: pc}).Serve(ctx)

	first, err := DialUDP(ctx, pc.LocalAddr().String(), a.sign, a.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := DialUDP(ctx, pc.LocalAddr().String(), a.sign, a.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	select {
	case <-second.Done():
		t.Fatalf("the new session was killed: %v", second.Err())
	case <-time.After(500 * time.Millisecond):
	}
	if !hub.Online(a.wg) {
		t.Fatal("device should be online")
	}
}
