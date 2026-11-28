package signalbox

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// lossyProxy sits between a client and the hub and mangles hub->client HelloOK
// frames: the first is delayed by `delay`, the second is dropped, the rest pass.
func lossyProxy(t *testing.T, hub string, delay time.Duration) string {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	back, err := net.Dial("udp", hub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })

	var client atomic.Pointer[net.UDPAddr]
	go func() { // client -> hub
		buf := make([]byte, 4096)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			client.Store(from.(*net.UDPAddr))
			back.Write(buf[:n])
		}
	}()
	var helloOKs atomic.Int32
	go func() { // hub -> client
		buf := make([]byte, 4096)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			to := client.Load()
			if to == nil {
				continue
			}
			if pkt[0] == TypeHelloOK {
				switch helloOKs.Add(1) {
				case 1:
					go func() { time.Sleep(delay); front.WriteTo(pkt, to) }()
					continue
				case 2:
					continue
				}
			}
			front.WriteTo(pkt, to)
		}
	}()
	return front.LocalAddr().String()
}

// Every Hello the hub accepts replaces the previous session and its cookie. If a
// reply to an earlier Hello arrives after a retry, the client must not adopt its
// (now unknown) cookie: it would look connected but carry nothing until the
// silent-path timeout 50 seconds later.
func TestUDPHandshakeSurvivesALateReplyToAnEarlierHello(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a, b)})
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&UDPServer{Hub: hub, PC: pc}).Serve(ctx)

	// a's first HelloOK arrives after its retry timer; its second never does.
	proxy := lossyProxy(t, pc.LocalAddr().String(), helloWait+400*time.Millisecond)
	ca, err := DialUDP(ctx, proxy, a.sign, a.wg)
	if err != nil {
		t.Fatalf("dial through a lossy path: %v", err)
	}
	defer ca.Close()
	cb, err := DialUDP(ctx, pc.LocalAddr().String(), b.sign, b.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()

	// The connection must actually carry traffic, in both directions.
	if err := ca.Send(cb.ID(), []byte("a to b")); err != nil {
		t.Fatal(err)
	}
	if p := recvOne(t, cb); string(p.Payload) != "a to b" {
		t.Fatal("a's packet was lost: it adopted a stale cookie")
	}
	cb.Send(ca.ID(), []byte("b to a"))
	if p := recvOne(t, ca); string(p.Payload) != "b to a" {
		t.Fatal("a never received: the hub does not know its cookie")
	}
}
