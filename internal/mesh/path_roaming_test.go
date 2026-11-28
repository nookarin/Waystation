package mesh

import (
	"net/netip"
	"testing"
	"time"
)

// A new STUN address, a renewed lease or a relay reconnect changes a peer's
// endpoint list. That must not throw away a direct tunnel that works.
func TestDirectPathSurvivesACandidateListChange(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	l.attach(t, a)
	l.attach(t, b)
	lo := netip.MustParseAddr("127.0.0.1")
	ca := []netip.AddrPort{netip.AddrPortFrom(lo, uint16(b.st.WGPort()))}
	cb := []netip.AddrPort{netip.AddrPortFrom(lo, uint16(a.st.WGPort()))}
	pair(t, a, b, ca, cb)
	eventually(t, 15*time.Second, "direct path", func() bool { return !relayed(a, b) && !relayed(b, a) })

	// The device reports an extra address (as when STUN learns a public one).
	extra := netip.MustParseAddrPort("203.0.113.9:51821")
	pair(t, a, b, append([]netip.AddrPort{extra}, ca...), append([]netip.AddrPort{extra}, cb...))
	if relayed(a, b) || relayed(b, a) {
		t.Fatal("a changed candidate list moved a working direct tunnel back onto the relay")
	}
	time.Sleep(2 * time.Second)
	if relayed(a, b) || relayed(b, a) {
		t.Fatal("the direct tunnel fell back to the relay after the candidate list changed")
	}
	echoOver(t, a, b, 7010)
}

// WireGuard moves a peer's endpoint when an authenticated packet arrives from a
// new address, so a direct path can exist that the PathManager never set. It
// must be judged by what WireGuard reports, not by our own record, or an idle
// roamed path is wrongly thrown back onto the relay.
func TestRoamedDirectPathIsNotDroppedWhileIdle(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	a.st.pm.DirectGrace, b.st.pm.DirectGrace = 1500*time.Millisecond, 1500*time.Millisecond
	l.attach(t, a)
	l.attach(t, b)
	lo := netip.MustParseAddr("127.0.0.1")
	// Only b knows how to reach a directly; a has no candidates for b at all.
	pair(t, a, b, nil, []netip.AddrPort{netip.AddrPortFrom(lo, uint16(a.st.WGPort()))})
	echoOver(t, a, b, 7011) // traffic starts on the relay
	eventually(t, 15*time.Second, "b to find the direct path and a to roam onto it", func() bool {
		return !relayed(b, a) && !relayed(a, b)
	})

	time.Sleep(5 * time.Second) // idle, well past DirectGrace
	if relayed(a, b) {
		t.Fatal("a roamed direct path was dropped to the relay while idle (judged by stale bookkeeping)")
	}
	echoOver(t, a, b, 7012)
}
