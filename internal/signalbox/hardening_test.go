package signalbox

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

// Even if a table somewhere lists the Station's key as a device (a bug, or a
// hostile enrolment that slipped through), a socket Hello can never replace the
// Station's in-process session.
func TestPinnedSessionCannotBeReplacedByHello(t *testing.T) {
	station := newDev(t, "u1") // pretend the device table wrongly contains the Station's key
	hub := NewHub(Config{Auth: newAuth(station)})
	local, err := hub.AttachLocal(station.wg)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := hello(station, time.Now())
	if s, reply := hub.Hello(f, newSink()); s != nil || reply[1] != RejectID {
		t.Fatalf("a socket Hello replaced the Station's session: %v", reply)
	}
	select {
	case <-local.Done():
		t.Fatal("the Station's session was closed")
	default:
	}
	if !hub.Online(station.wg) {
		t.Fatal("the Station fell off the relay")
	}
	// ...and it survives a Recheck and the idle sweep, which unpinned sessions do not.
	hub.Recheck()
	hub.Expire()
	if !hub.Online(station.wg) {
		t.Fatal("the Station's session was swept")
	}
}

// One enrolled device cannot hammer Hello to burn signature checks or fill the
// shared replay table, however many addresses it comes from.
func TestHelloIsRateLimitedPerDevice(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a, b)})
	ok, limited := 0, 0
	for i := 0; i < 40; i++ {
		f, _ := hello(a, time.Now())
		if s, reply := hub.Hello(f, newSink()); s != nil {
			ok++
		} else if reply[1] == RejectRate {
			limited++
		}
	}
	if ok < 5 || ok > 8 || limited < 30 {
		t.Fatalf("per-device Hello limit not applied: ok=%d limited=%d", ok, limited)
	}
	// Another device is unaffected.
	f, _ := hello(b, time.Now())
	if s, _ := hub.Hello(f, newSink()); s == nil {
		t.Fatal("one device's flood blocked another device from joining")
	}
	hub.nmu.Lock()
	n := len(hub.nonces)
	hub.nmu.Unlock()
	if n > 10 {
		t.Fatalf("a flood from one device stored %d nonces", n)
	}
}

// A device's WireGuard key is sent in clear in its Hello, so anyone who has seen
// one can send forged Hellos for it. Those must not use up the budget the real
// device needs to log in.
func TestForgedHellosCannotLockTheRealDeviceOut(t *testing.T) {
	victim, attacker := newDev(t, "u1"), newDev(t, "u2")
	hub := NewHub(Config{Auth: newAuth(victim, attacker)})

	for i := 0; i < 100; i++ { // garbage signed with the wrong key, claiming the victim's key
		var n [16]byte
		n[0], n[1] = byte(i), 1
		forged := EncodeHello(attacker.sign, victim.wg, n, time.Now())
		if s, reply := hub.Hello(forged, newSink()); s != nil || reply[1] != RejectBadSig {
			t.Fatalf("forged hello %d: session=%v reply=%v", i, s, reply)
		}
	}
	f, _ := hello(victim, time.Now())
	if s, reply := hub.Hello(f, newSink()); s == nil {
		t.Fatalf("100 forged Hellos locked the real device out: %v", reply)
	}
	hub.nmu.Lock()
	n := len(hub.nonces)
	hub.nmu.Unlock()
	if n != 1 {
		t.Fatalf("forged Hellos left %d nonces behind; only the verified one should be stored", n)
	}
}

// Unknown keys are answered with two bytes and never touch the per-address table,
// so a spoofed flood of them cannot fill it.
func TestUnknownKeyHellosDoNotTouchTheAddressTable(t *testing.T) {
	a, stranger := newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a)})
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &UDPServer{Hub: hub, PC: pc}
	go srv.Serve(ctx)

	raw, _ := net.Dial("udp", pc.LocalAddr().String())
	defer raw.Close()
	for i := 0; i < 200; i++ {
		f, _ := hello(stranger, time.Now())
		raw.Write(f)
	}
	time.Sleep(300 * time.Millisecond)
	srv.lim.mu.Lock()
	n := len(srv.lim.m)
	srv.lim.mu.Unlock()
	if n != 0 {
		t.Fatalf("unknown-key Hellos created %d limiter entries", n)
	}
}

// A full table must not turn each new packet into a scan of every entry.
func TestFullLimiterTableIsSweptAtMostOncePerSecond(t *testing.T) {
	now := time.Now()
	l := newIPLimiter(func() time.Time { return now }, 1, 1)
	for i := 0; i < maxLimiterEntries; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if !l.allow(a) {
			t.Fatalf("filling failed at %d", i)
		}
	}
	// Entries are all spent (burst 1), so none can be evicted yet.
	start := time.Now()
	for i := 0; i < 5000; i++ {
		if l.allow(netip.AddrFrom4([4]byte{192, 168, byte(i >> 8), byte(i)})) {
			t.Fatal("a new address was admitted into a full table")
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("5000 refusals took %v: the full table is being scanned per packet", d)
	}
	// After a second the refilled entries are reclaimed and new addresses fit again.
	now = now.Add(2 * time.Second)
	if !l.allow(netip.MustParseAddr("203.0.113.7")) {
		t.Fatal("the table never recovered")
	}
}

// STUN replies are limited per source, so the relay port is a poor reflector.
func TestSTUNRepliesAreRateLimitedPerSource(t *testing.T) {
	hub := NewHub(Config{Auth: newAuth()})
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&UDPServer{Hub: hub, PC: pc, Other: STUNReply}).Serve(ctx)

	c, _ := net.Dial("udp", pc.LocalAddr().String())
	defer c.Close()
	for i := 0; i < 100; i++ {
		req, _ := stun.Build(stun.TransactionID, stun.BindingRequest)
		c.Write(req.Raw)
	}
	replies := 0
	buf := make([]byte, 1500)
	for {
		c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		if _, err := c.Read(buf); err != nil {
			break
		}
		replies++
	}
	if replies == 0 || replies > 20 {
		t.Fatalf("%d STUN replies to a burst of 100 requests; want a limited trickle (about 10)", replies)
	}
}

// The reply address of a session moves at most once every few seconds, so an
// observer who has seen the cookie cannot keep steering the device's stream.
func TestSessionAddressCannotBeSteeredRepeatedly(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a, b)})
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

	x, _ := net.Dial("udp", pc.LocalAddr().String()) // an observer who saw A's cookie
	defer x.Close()
	y, _ := net.Dial("udp", pc.LocalAddr().String())
	defer y.Close()
	x.Write(EncodePing(ca.cookie))
	time.Sleep(100 * time.Millisecond)
	y.Write(EncodePing(ca.cookie)) // a second move right away must be ignored
	time.Sleep(100 * time.Millisecond)

	cb.Send(ca.ID(), []byte("for a"))
	buf := make([]byte, 1500)
	x.SetReadDeadline(time.Now().Add(time.Second))
	// x first receives the ping echo, then the data frame.
	got := false
	for i := 0; i < 3 && !got; i++ {
		n, err := x.Read(buf)
		if err != nil {
			break
		}
		if n > 0 && buf[0] == TypeRecv {
			got = true
		}
	}
	if !got {
		t.Fatal("the first rebind should have been honoured")
	}
	y.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		n, err := y.Read(buf)
		if err != nil {
			break
		}
		if n > 0 && buf[0] == TypeRecv {
			t.Fatal("the session moved a second time within the rebind window")
		}
	}
}
