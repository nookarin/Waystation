package mesh

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// udpForwarder relays datagrams to target and back, and can be cut to simulate
// a direct path that dies.
func udpForwarder(t *testing.T, target string) (addr netip.AddrPort, cut func()) {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	outs := map[string]net.Conn{}
	cutCh := make(chan struct{})
	isCut := func() bool {
		select {
		case <-cutCh:
			return true
		default:
			return false
		}
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := l.ReadFrom(buf)
			if err != nil {
				return
			}
			if isCut() {
				continue
			}
			mu.Lock()
			o := outs[from.String()]
			if o == nil {
				o, err = net.Dial("udp", target)
				if err != nil {
					mu.Unlock()
					continue
				}
				outs[from.String()] = o
				go func(o net.Conn, from net.Addr) {
					b := make([]byte, 4096)
					for {
						n, err := o.Read(b)
						if err != nil {
							return
						}
						if !isCut() {
							l.WriteTo(b[:n], from)
						}
					}
				}(o, from)
			}
			mu.Unlock()
			o.Write(buf[:n])
		}
	}()
	var once sync.Once
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		for _, o := range outs {
			o.Close()
		}
		mu.Unlock()
	})
	return l.LocalAddr().(*net.UDPAddr).AddrPort(), func() { once.Do(func() { close(cutCh) }) }
}

// An idle direct path must stay direct: liveness probes keep it honest without traffic.
func TestIdleDirectPathDoesNotFlap(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	a.st.pm.DirectGrace, b.st.pm.DirectGrace = 1500*time.Millisecond, 1500*time.Millisecond
	l.attach(t, a)
	l.attach(t, b)
	lo := netip.MustParseAddr("127.0.0.1")
	pair(t, a, b,
		[]netip.AddrPort{netip.AddrPortFrom(lo, uint16(b.st.WGPort()))},
		[]netip.AddrPort{netip.AddrPortFrom(lo, uint16(a.st.WGPort()))})
	eventually(t, 15*time.Second, "direct path", func() bool {
		s := a.st.Paths()[b.pub]
		return s.Endpoint != "" && !s.Relayed()
	})
	time.Sleep(5 * time.Second) // well past DirectGrace, with no traffic at all
	if relayed(a, b) || relayed(b, a) {
		t.Fatal("an idle but healthy direct path fell back to the relay")
	}
	echoOver(t, a, b, 7006)
}

// REL-1: when the direct path dies mid-session, traffic moves to the relay by itself.
func TestDirectPathFailsOverToRelay(t *testing.T) {
	l := newLab(t)
	a, b := newNode(t, "10.77.0.1", l.auth), newNode(t, "10.77.0.2", l.auth)
	a.st.pm.DirectGrace, b.st.pm.DirectGrace = 1500*time.Millisecond, 1500*time.Millisecond
	l.attach(t, a)
	l.attach(t, b)
	toB, cutB := udpForwarder(t, net.JoinHostPort("127.0.0.1", itoa(b.st.WGPort())))
	toA, cutA := udpForwarder(t, net.JoinHostPort("127.0.0.1", itoa(a.st.WGPort())))
	pair(t, a, b, []netip.AddrPort{toB}, []netip.AddrPort{toA})
	eventually(t, 15*time.Second, "direct path through the forwarders", func() bool { return !relayed(a, b) && !relayed(b, a) })
	echoOver(t, a, b, 7007)

	cutA()
	cutB() // the "network" between the two devices goes away
	eventually(t, 20*time.Second, "both ends to fail over to the relay", func() bool { return relayed(a, b) && relayed(b, a) })
	echoOver(t, a, b, 7008)
}
