package signalbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type dev struct {
	wg   [32]byte
	sign ed25519.PrivateKey
	user string
}

func newDev(t *testing.T, user string) *dev {
	t.Helper()
	d := &dev{user: user}
	rand.Read(d.wg[:])
	_, d.sign, _ = ed25519.GenerateKey(rand.Reader)
	return d
}

// fakeAuth models the Station: same-user devices may relay to each other.
type fakeAuth struct {
	mu      sync.Mutex
	devs    map[[32]byte]*dev
	revoked map[[32]byte]bool
}

func newAuth(ds ...*dev) *fakeAuth {
	a := &fakeAuth{devs: map[[32]byte]*dev{}, revoked: map[[32]byte]bool{}}
	for _, d := range ds {
		a.devs[d.wg] = d
	}
	return a
}

func (a *fakeAuth) Identify(wg [32]byte) (ed25519.PublicKey, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.devs[wg]
	if d == nil || a.revoked[wg] {
		return nil, false
	}
	return d.sign.Public().(ed25519.PublicKey), true
}

func (a *fakeAuth) MayRelay(src, dst [32]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, d := a.devs[src], a.devs[dst]
	return s != nil && d != nil && s.user == d.user
}

type nopSink struct {
	got    chan []byte
	closed chan struct{}
}

func newSink() *nopSink { return &nopSink{got: make(chan []byte, 64), closed: make(chan struct{})} }
func (s *nopSink) Deliver(f []byte) bool {
	select {
	case s.got <- f:
		return true
	default:
		return false
	}
}
func (s *nopSink) Close() {
	select {
	case <-s.closed:
	default:
		close(s.closed)
	}
}

func hello(d *dev, now time.Time) ([]byte, [16]byte) {
	var n [16]byte
	rand.Read(n[:])
	return EncodeHello(d.sign, d.wg, n, now), n
}

func TestHelloAcceptsEnrolledDevice(t *testing.T) {
	a := newDev(t, "u1")
	h := NewHub(Config{Auth: newAuth(a)})
	f, _ := hello(a, time.Now())
	s, reply := h.Hello(f, newSink())
	if s == nil || reply[0] != TypeHelloOK {
		t.Fatalf("want HelloOK, got session=%v reply=%v", s, reply)
	}
	cookie, id, err := DecodeHelloOK(reply)
	if err != nil || cookie != s.Cookie || id != IDFor(a.wg) {
		t.Fatalf("bad HelloOK: %v %v %v", cookie, id, err)
	}
	if !h.Online(a.wg) {
		t.Fatal("device should be online")
	}
}

func TestHelloRejections(t *testing.T) {
	a, stranger := newDev(t, "u1"), newDev(t, "u1")
	auth := newAuth(a)
	h := NewHub(Config{Auth: auth})
	now := time.Now()

	// unknown device
	f, _ := hello(stranger, now)
	if s, r := h.Hello(f, newSink()); s != nil || r[1] != RejectUnknown {
		t.Fatalf("unknown device accepted: %v", r)
	}
	// someone else's key signing as a
	forged := EncodeHello(stranger.sign, a.wg, [16]byte{1}, now)
	if s, r := h.Hello(forged, newSink()); s != nil || r[1] != RejectBadSig {
		t.Fatalf("forged hello accepted: %v", r)
	}
	// stale timestamp
	f, _ = hello(a, now.Add(-ClockSkew-time.Second))
	if s, r := h.Hello(f, newSink()); s != nil || r[1] != RejectStale {
		t.Fatalf("stale hello accepted: %v", r)
	}
	f, _ = hello(a, now.Add(ClockSkew+time.Second))
	if s, r := h.Hello(f, newSink()); s != nil || r[1] != RejectStale {
		t.Fatalf("future hello accepted: %v", r)
	}
	// replay
	f, _ = hello(a, now)
	if s, _ := h.Hello(f, newSink()); s == nil {
		t.Fatal("first hello should work")
	}
	if s, r := h.Hello(f, newSink()); s != nil || r[1] != RejectStale {
		t.Fatalf("replayed hello accepted: %v", r)
	}
	// garbage
	if s, _ := h.Hello([]byte{TypeHello, 1, 2, 3}, newSink()); s != nil {
		t.Fatal("garbage accepted")
	}
	if h.Stats().BadHello == 0 {
		t.Fatal("bad hellos should be counted")
	}
}

func join(t *testing.T, h *Hub, d *dev) (*Session, *nopSink) {
	t.Helper()
	sk := newSink()
	f, _ := hello(d, time.Now())
	s, _ := h.Hello(f, sk)
	if s == nil {
		t.Fatal("join failed")
	}
	return s, sk
}

func TestRelayDeliversAndEnforcesACL(t *testing.T) {
	a, b, other := newDev(t, "u1"), newDev(t, "u1"), newDev(t, "u2")
	h := NewHub(Config{Auth: newAuth(a, b, other)})
	sa, _ := join(t, h, a)
	_, skb := join(t, h, b)
	_, sko := join(t, h, other)

	if !h.Send(sa, IDFor(b.wg), []byte("wg-packet")) {
		t.Fatal("same-user relay refused")
	}
	src, payload, err := DecodeRecv(<-skb.got)
	if err != nil || src != sa.ID || string(payload) != "wg-packet" {
		t.Fatalf("bad delivery: %v %v %q", err, src, payload)
	}

	// ACL-1: u1 may not reach u2
	if h.Send(sa, IDFor(other.wg), []byte("nope")) {
		t.Fatal("cross-user relay allowed")
	}
	select {
	case <-sko.got:
		t.Fatal("cross-user packet delivered")
	default:
	}
	// unknown / offline destination, and sending to yourself
	if h.Send(sa, ID{9, 9, 9}, []byte("x")) || h.Send(sa, sa.ID, []byte("x")) {
		t.Fatal("offline or self relay allowed")
	}
	if h.Stats().Denied < 3 {
		t.Fatalf("denials not counted: %+v", h.Stats())
	}
}

func TestRateLimitPerDevice(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	h := NewHub(Config{Auth: newAuth(a, b), BytesPerSec: 1000, BurstBytes: 3000})
	sa, _ := join(t, h, a)
	join(t, h, b)
	ok, dropped := 0, 0
	for i := 0; i < 50; i++ {
		if h.Send(sa, IDFor(b.wg), make([]byte, 1000)) {
			ok++
		} else {
			dropped++
		}
	}
	if ok == 0 || dropped == 0 || ok > 10 {
		t.Fatalf("limiter not working: ok=%d dropped=%d", ok, dropped)
	}
	if h.Stats().RateLimited == 0 {
		t.Fatal("rate limiting not counted")
	}
}

func TestRevokedDeviceLosesRelay(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	auth := newAuth(a, b)
	h := NewHub(Config{Auth: auth})
	_, ska := join(t, h, a)
	join(t, h, b)

	auth.mu.Lock()
	auth.revoked[a.wg] = true
	auth.mu.Unlock()
	h.Recheck()

	select {
	case <-ska.closed:
	default:
		t.Fatal("revoked session not closed")
	}
	if h.Online(a.wg) {
		t.Fatal("revoked device still online")
	}
	f, _ := hello(a, time.Now())
	if s, _ := h.Hello(f, newSink()); s != nil {
		t.Fatal("revoked device could reconnect")
	}
}

func TestReconnectReplacesSession(t *testing.T) {
	a := newDev(t, "u1")
	h := NewHub(Config{Auth: newAuth(a)})
	s1, sk1 := join(t, h, a)
	s2, _ := join(t, h, a)
	if s1.Cookie == s2.Cookie {
		t.Fatal("cookies should differ")
	}
	select {
	case <-sk1.closed:
	default:
		t.Fatal("old session should be closed")
	}
	if h.Sessions() != 1 || h.Lookup(s1.Cookie) != nil || h.Lookup(s2.Cookie) == nil {
		t.Fatal("old cookie must stop working")
	}
	h.Leave(s1) // the stale handler cleaning up must not evict the new session
	if !h.Online(a.wg) {
		t.Fatal("stale Leave removed the live session")
	}
}

func TestIdleSessionsExpire(t *testing.T) {
	a := newDev(t, "u1")
	now := time.Now()
	var mu sync.Mutex
	h := NewHub(Config{Auth: newAuth(a), IdleTimeout: time.Minute, Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }})
	f, _ := hello(a, now)
	if s, _ := h.Hello(f, newSink()); s == nil {
		t.Fatal("join")
	}
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	h.Expire()
	if h.Sessions() != 0 {
		t.Fatal("idle session kept")
	}
}

func TestMaxSessions(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	h := NewHub(Config{Auth: newAuth(a, b), MaxSessions: 1})
	join(t, h, a)
	f, _ := hello(b, time.Now())
	if s, r := h.Hello(f, newSink()); s != nil || r[1] != RejectBusy {
		t.Fatal("hub accepted more than MaxSessions")
	}
}

func TestFrameCodec(t *testing.T) {
	var c [CookieLen]byte
	rand.Read(c[:])
	dst := ID{1, 2, 3, 4, 5, 6, 7, 8}
	ck, d, p, err := DecodeSend(EncodeSend(c, dst, []byte("hi")))
	if err != nil || ck != c || d != dst || string(p) != "hi" {
		t.Fatal("send round trip")
	}
	if _, _, _, err := DecodeSend(EncodeSend(c, dst, nil)); err == nil {
		t.Fatal("empty payload accepted")
	}
	if _, _, _, err := DecodeSend(EncodeSend(c, dst, make([]byte, MaxPayload+1))); err == nil {
		t.Fatal("oversize payload accepted")
	}
	if _, _, err := DecodeRecv([]byte{TypeRecv, 1}); err == nil {
		t.Fatal("short recv accepted")
	}
	if _, err := DecodeHello(make([]byte, helloLen-1)); err == nil {
		t.Fatal("short hello accepted")
	}
}

func FuzzDecoders(f *testing.F) {
	f.Add([]byte{TypeSend, 1, 2, 3})
	f.Add(EncodeRecv(ID{1}, []byte("x")))
	f.Add(make([]byte, helloLen))
	f.Fuzz(func(t *testing.T, b []byte) {
		DecodeHello(b)
		DecodeSend(b)
		DecodeRecv(b)
		DecodeHelloOK(b)
	})
}

// ---- transports ----

func recvOne(t *testing.T, c *Client) Packet {
	t.Helper()
	select {
	case p := <-c.Packets():
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a relayed packet")
		return Packet{}
	}
}

func TestUDPEndToEnd(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a, b)})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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

	payload := bytes.Repeat([]byte{0xAB}, 1452) // a full-size WireGuard packet
	if err := ca.Send(cb.ID(), payload); err != nil {
		t.Fatal(err)
	}
	p := recvOne(t, cb)
	if p.Src != ca.ID() || !bytes.Equal(p.Payload, payload) {
		t.Fatal("payload corrupted in relay")
	}
	if err := cb.Send(ca.ID(), []byte("reply")); err != nil {
		t.Fatal(err)
	}
	if p := recvOne(t, ca); string(p.Payload) != "reply" {
		t.Fatal("reply lost")
	}
}

func TestUDPRejectsWrongCookieAndUnenrolled(t *testing.T) {
	a, b, stranger := newDev(t, "u1"), newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a, b)})
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&UDPServer{Hub: hub, PC: pc}).Serve(ctx)

	cb, err := DialUDP(ctx, pc.LocalAddr().String(), b.sign, b.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()

	if _, err := DialUDP(ctx, pc.LocalAddr().String(), stranger.sign, stranger.wg); !errors.Is(err, ErrRejected) {
		t.Fatalf("stranger should be rejected, got %v", err)
	}

	// A datagram with a guessed cookie goes nowhere.
	raw, _ := net.Dial("udp", pc.LocalAddr().String())
	defer raw.Close()
	raw.Write(EncodeSend([CookieLen]byte{1, 2, 3}, cb.ID(), []byte("spoof")))
	select {
	case <-cb.Packets():
		t.Fatal("spoofed packet delivered")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestWebSocketEndToEnd(t *testing.T) {
	a, b := newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a, b)})
	srv := httptest.NewServer(&WSServer{Hub: hub})
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx := context.Background()

	ca, err := DialWS(ctx, url, nil, a.sign, a.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cb, err := DialWS(ctx, url, nil, b.sign, b.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()

	if err := ca.Send(cb.ID(), []byte("over websocket")); err != nil {
		t.Fatal(err)
	}
	if p := recvOne(t, cb); string(p.Payload) != "over websocket" || p.Src != ca.ID() {
		t.Fatal("websocket relay failed")
	}
}

func TestWebSocketMixedWithUDP(t *testing.T) {
	// One device behind a Cloudflare Tunnel (WebSocket), one with a UDP path.
	a, b := newDev(t, "u1"), newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a, b)})
	srv := httptest.NewServer(&WSServer{Hub: hub})
	defer srv.Close()
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&UDPServer{Hub: hub, PC: pc}).Serve(ctx)

	ca, err := DialWS(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil, a.sign, a.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cb, err := DialUDP(ctx, pc.LocalAddr().String(), b.sign, b.wg)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	ca.Send(cb.ID(), []byte("ws->udp"))
	if string(recvOne(t, cb).Payload) != "ws->udp" {
		t.Fatal("ws to udp")
	}
	cb.Send(ca.ID(), []byte("udp->ws"))
	if string(recvOne(t, ca).Payload) != "udp->ws" {
		t.Fatal("udp to ws")
	}
}

func TestWebSocketRejectsNonHelloFirst(t *testing.T) {
	a := newDev(t, "u1")
	hub := NewHub(Config{Auth: newAuth(a)})
	srv := httptest.NewServer(&WSServer{Hub: hub})
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL, nil) // not an upgrade
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("plain GET must not succeed")
	}
}

func TestHelloLimiter(t *testing.T) {
	l := newHelloLimiter(time.Now)
	addr := net.ParseIP("203.0.113.9")
	_ = addr
	ok := 0
	for i := 0; i < 100; i++ {
		if l.allow(mustAddr("203.0.113.9")) {
			ok++
		}
	}
	if ok < 10 || ok > 15 {
		t.Fatalf("expected about the burst (10) to pass, got %d", ok)
	}
	if !l.allow(mustAddr("203.0.113.10")) {
		t.Fatal("limiter must be per address")
	}
}
