package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/nookarin/waystation/internal/signalbox"
)

type node struct {
	st   *Station
	pub  [32]byte
	priv [32]byte
	sign ed25519.PrivateKey
	ip   netip.Addr
}

type testAuth struct {
	mu   sync.Mutex
	devs map[[32]byte]ed25519.PublicKey
}

func (a *testAuth) Identify(wg [32]byte) (ed25519.PublicKey, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, ok := a.devs[wg]
	return k, ok
}
func (a *testAuth) MayRelay(src, dst [32]byte) bool { return true }

func newNode(t *testing.T, ip string, auth *testAuth) *node {
	t.Helper()
	n := &node{ip: netip.MustParseAddr(ip)}
	rand.Read(n.priv[:])
	n.priv[0] &= 248
	n.priv[31] = (n.priv[31] & 127) | 64
	pub, err := curve25519.X25519(n.priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(n.pub[:], pub)
	var spub ed25519.PublicKey
	spub, n.sign, _ = ed25519.GenerateKey(rand.Reader)
	auth.mu.Lock()
	auth.devs[n.pub] = spub
	auth.mu.Unlock()
	n.st, err = NewStation(n.priv, n.ip, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.st.Close)
	return n
}

type lab struct {
	hub  *signalbox.Hub
	addr string
	auth *testAuth
}

func newLab(t *testing.T) *lab {
	t.Helper()
	auth := &testAuth{devs: map[[32]byte]ed25519.PublicKey{}}
	hub := signalbox.NewHub(signalbox.Config{Auth: auth})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go (&signalbox.UDPServer{Hub: hub, PC: pc, Other: signalbox.STUNReply}).Serve(ctx)
	return &lab{hub: hub, addr: pc.LocalAddr().String(), auth: auth}
}

func (l *lab) attach(t *testing.T, n *node) *signalbox.Client {
	t.Helper()
	c, err := signalbox.DialUDP(context.Background(), l.addr, n.sign, n.pub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	n.st.AttachRelay(c)
	return c
}

func pair(t *testing.T, a, b *node, ca, cb []netip.AddrPort) {
	t.Helper()
	if err := a.st.SetPeers([]StationPeer{{PublicKey: b.pub, MeshIP: b.ip, Candidates: ca}}); err != nil {
		t.Fatal(err)
	}
	if err := b.st.SetPeers([]StationPeer{{PublicKey: a.pub, MeshIP: a.ip, Candidates: cb}}); err != nil {
		t.Fatal(err)
	}
}

// echoOver dials from a to b's mesh address and checks a round trip.
func echoOver(t *testing.T, a, b *node, port int) {
	t.Helper()
	ln, err := b.st.ListenTCP(port)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	c, err := a.st.DialContext(ctx, "tcp", net.JoinHostPort(b.ip.String(), itoa(port)))
	if err != nil {
		t.Fatalf("dial across the mesh: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	msg := []byte("hello through the mesh")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
		t.Fatalf("echo failed: %v %q", err, got)
	}
}

func itoa(n int) string {
	return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(n)).String()[len("0.0.0.0:"):]
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func relayed(n *node, peer *node) bool { return n.st.Paths()[peer.pub].Relayed() }

// REL-1: with no direct path at all, the tunnel works through the Signal Box.
func TestTunnelWorksThroughTheRelayAlone(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	l.attach(t, a)
	l.attach(t, b)
	pair(t, a, b, nil, nil)
	echoOver(t, a, b, 7001)
	if !relayed(a, b) || !relayed(b, a) {
		t.Fatalf("expected a relayed path, got a=%q b=%q", a.st.Paths()[b.pub].Endpoint, b.st.Paths()[a.pub].Endpoint)
	}
	if l.hub.Stats().Packets == 0 {
		t.Fatal("no packets went through the hub")
	}
}

// NET-6: a relayed peer is upgraded to a direct path once probes get through.
func TestRelayedPeersUpgradeToDirect(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	l.attach(t, a)
	l.attach(t, b)
	pair(t, a, b, nil, nil)
	echoOver(t, a, b, 7002)
	if !relayed(a, b) {
		t.Fatal("should start relayed")
	}

	ca := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(b.st.WGPort()))}
	cb := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(a.st.WGPort()))}
	pair(t, a, b, ca, cb)
	eventually(t, 15*time.Second, "both ends to move to the direct path", func() bool { return !relayed(a, b) && !relayed(b, a) })

	before := l.hub.Stats().Packets
	echoOver(t, a, b, 7003)
	if after := l.hub.Stats().Packets; after > before+4 {
		t.Fatalf("traffic still crossing the relay (%d -> %d packets)", before, after)
	}
}

// A candidate that never answers must not strand the tunnel on the relay.
func TestUnreachableCandidateStaysOnRelay(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	l.attach(t, a)
	l.attach(t, b)
	dead := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}
	pair(t, a, b, dead, dead)
	echoOver(t, a, b, 7004)
	time.Sleep(2500 * time.Millisecond) // several probe rounds
	if !relayed(a, b) {
		t.Fatal("a probe nobody answered must not move the peer off the relay")
	}
}

// A direct endpoint that never handshakes falls back to the relay.
func TestDeadDirectEndpointFallsBackToRelay(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	a.st.pm.DirectGrace = 700 * time.Millisecond
	dead := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}
	pair(t, a, b, dead, nil) // a has no relay yet, so it starts direct on a dead address
	l.attach(t, a)
	l.attach(t, b)
	eventually(t, 10*time.Second, "a to fall back to the relay", func() bool { return relayed(a, b) })
	echoOver(t, a, b, 7005)
}

// NET-5: the Station tells a device its public address from WireGuard's own socket.
func TestReflexiveAddressViaStationSTUN(t *testing.T) {
	l := newLab(t)
	a := newNode(t, "10.77.0.1", l.auth)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := a.st.core.bind.Reflexive(ctx, netip.MustParseAddrPort(l.addr))
	if err != nil {
		t.Fatal(err)
	}
	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(a.st.WGPort()))
	if got != want {
		t.Fatalf("reflexive address = %v, want %v (the WireGuard socket)", got, want)
	}
}

func TestRelayEndpointParsing(t *testing.T) {
	b := NewBind()
	id := signalbox.IDFor([32]byte{1})
	ep, err := b.ParseEndpoint(RelayEndpoint(id))
	if err != nil || ep.DstToString() != RelayEndpoint(id) {
		t.Fatalf("round trip: %v %v", ep, err)
	}
	for _, bad := range []string{"relay:", "relay:zz", "relay:00ff", "relay:" + "00112233445566778899"} {
		if _, err := b.ParseEndpoint(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if ep2, _ := b.ParseEndpoint(RelayEndpoint(signalbox.IDFor([32]byte{2}))); ep.DstIP() == ep2.DstIP() {
		t.Fatal("relayed peers must have distinct synthetic addresses")
	}
	if _, err := b.ParseEndpoint("203.0.113.5:51820"); err != nil {
		t.Fatalf("plain endpoints must still parse: %v", err)
	}
}
