package mesh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun/v3"
	"golang.zx2c4.com/wireguard/conn"

	"github.com/nookarin/waystation/internal/signalbox"
)

// Relayer is a connection to the Signal Box (NET-7: it only ever carries
// WireGuard ciphertext).
type Relayer interface {
	ID() signalbox.ID
	Send(dst signalbox.ID, payload []byte) error
	Packets() <-chan signalbox.Packet
	Done() <-chan struct{}
}

const (
	relayPrefix = "relay:"

	// Path probes share WireGuard's UDP socket (so they open the very NAT
	// mapping WireGuard will use) and are told apart from WireGuard messages,
	// whose first byte is 1-4, by their first byte.
	probeByte byte = 0xF0
	ackByte   byte = 0xF1
	probeLen       = 1 + 8
)

// Bind is the WireGuard transport for the mesh. It wraps the standard UDP bind
// and adds what NAT traversal needs, all on one socket so NAT mappings line up:
//
//   - a relay "endpoint" (relay:<id>) for peers reachable only through the Signal Box (REL-1);
//   - probe/ack datagrams that test whether a direct path works and punch holes (NET-6);
//   - STUN binding requests that discover this socket's public address (NET-5).
type Bind struct {
	inner conn.Bind

	mu      sync.Mutex
	relay   Relayer
	relayAt time.Time // when the current relay attached
	rx      chan signalbox.Packet
	done    chan struct{}

	onAck func(token [8]byte, from netip.AddrPort)

	stunMu  sync.Mutex
	stunPnd map[[12]byte]chan netip.AddrPort
}

// NewBind wraps the standard bind.
func NewBind() *Bind { return newBindOver(conn.NewDefaultBind()) }

func newBindOver(inner conn.Bind) *Bind {
	return &Bind{inner: inner, rx: make(chan signalbox.Packet, 1024), stunPnd: map[[12]byte]chan netip.AddrPort{}}
}

// relayEndpoint is a peer reached through the Signal Box.
type relayEndpoint struct{ id signalbox.ID }

func (relayEndpoint) ClearSrc()             {}
func (relayEndpoint) SrcToString() string   { return "" }
func (e relayEndpoint) DstToString() string { return relayPrefix + hex.EncodeToString(e.id[:]) }
func (e relayEndpoint) DstToBytes() []byte  { return e.id[:] }
func (relayEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }

// DstIP is a synthetic address unique to the relay id, so WireGuard's
// per-address handshake rate limiter keeps relayed peers apart.
func (e relayEndpoint) DstIP() netip.Addr {
	var a [16]byte
	a[0], a[1] = 0xfd, 0x77
	copy(a[8:], e.id[:])
	return netip.AddrFrom16(a)
}

// RelayEndpoint formats the endpoint string for a relay id, as accepted by
// WireGuard's "endpoint=" setting.
func RelayEndpoint(id signalbox.ID) string { return relayPrefix + hex.EncodeToString(id[:]) }

// ParseEndpoint implements conn.Bind.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if rest, ok := strings.CutPrefix(s, relayPrefix); ok {
		raw, err := hex.DecodeString(rest)
		if err != nil || len(raw) != signalbox.IDLen {
			return nil, fmt.Errorf("bad relay endpoint %q", s)
		}
		var id signalbox.ID
		copy(id[:], raw)
		return relayEndpoint{id}, nil
	}
	return b.inner.ParseEndpoint(s)
}

// AttachRelay starts using r for relayed peers until it goes away.
func (b *Bind) AttachRelay(r Relayer) {
	b.mu.Lock()
	b.relay = r
	b.relayAt = time.Now()
	b.mu.Unlock()
	go func() {
		for {
			select {
			case p := <-r.Packets():
				select {
				case b.rx <- p:
				default: // WireGuard is behind: drop like a congested link
				}
			case <-r.Done():
				b.mu.Lock()
				if b.relay == r {
					b.relay = nil
				}
				b.mu.Unlock()
				return
			}
		}
	}()
}

// relayAttachedAt says when the current relay connection was attached.
func (b *Bind) relayAttachedAt() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.relayAt
}

// RelayID returns the attached relay's id for this device, if connected.
func (b *Bind) RelayID() (signalbox.ID, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.relay == nil {
		return signalbox.ID{}, false
	}
	return b.relay.ID(), true
}

// Open implements conn.Bind.
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	done := make(chan struct{})
	b.mu.Lock()
	b.done = done
	b.mu.Unlock()
	out := make([]conn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		out = append(out, b.filter(fn))
	}
	out = append(out, b.recvRelay(done))
	return out, actual, nil
}

// Close implements conn.Bind.
func (b *Bind) Close() error {
	b.mu.Lock()
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	b.mu.Unlock()
	return b.inner.Close()
}

// SetMark implements conn.Bind.
func (b *Bind) SetMark(m uint32) error { return b.inner.SetMark(m) }

// BatchSize implements conn.Bind.
func (b *Bind) BatchSize() int { return b.inner.BatchSize() }

var errNoRelay = errors.New("no relay connection")

// Send implements conn.Bind.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	re, ok := ep.(relayEndpoint)
	if !ok {
		return b.inner.Send(bufs, ep)
	}
	b.mu.Lock()
	r := b.relay
	b.mu.Unlock()
	if r == nil {
		return errNoRelay
	}
	for _, buf := range bufs {
		if err := r.Send(re.id, buf); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bind) recvRelay(done chan struct{}) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var first signalbox.Packet
		select {
		case first = <-b.rx:
		case <-done:
			return 0, net.ErrClosed
		}
		n := 0
		put := func(p signalbox.Packet) {
			if len(p.Payload) > len(packets[n]) {
				return
			}
			sizes[n] = copy(packets[n], p.Payload)
			eps[n] = relayEndpoint{p.Src}
			n++
		}
		put(first)
		for n < len(packets) {
			select {
			case p := <-b.rx:
				put(p)
			default:
				return n, nil
			}
		}
		return n, nil
	}
}

// filter strips probe, ack and STUN datagrams out of the batch before
// WireGuard sees it, answering probes on the way.
func (b *Bind) filter(fn conn.ReceiveFunc) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := fn(packets, sizes, eps)
		kept := 0
		for i := 0; i < n; i++ {
			if b.intercept(packets[i][:sizes[i]], eps[i]) {
				continue
			}
			if kept != i {
				// Move the bytes, not the slice headers. wireguard-go reads packet
				// i from its own buffer array (bufsArrs[i]), not from the slices it
				// passed us, and hands those buffers to its decrypt workers; swapping
				// headers would leave it parsing the intercepted datagram and make a
				// later receive overwrite a buffer another goroutine is decrypting.
				sizes[kept] = copy(packets[kept], packets[i][:sizes[i]])
				eps[kept] = eps[i]
			}
			kept++
		}
		return kept, err
	}
}

// isWireGuardMessage reports whether p starts with a WireGuard message type
// (1-4, followed by three zero bytes). stun.IsMessage only looks at length and
// the magic cookie at bytes 4-8, which in a WireGuard data packet is a random
// receiver index; without this a session whose index happened to equal the
// cookie would lose all its packets.
func isWireGuardMessage(p []byte) bool {
	return len(p) >= 4 && p[0] >= 1 && p[0] <= 4 && p[1] == 0 && p[2] == 0 && p[3] == 0
}

func (b *Bind) intercept(p []byte, ep conn.Endpoint) bool {
	if len(p) == 0 {
		return false
	}
	switch {
	case p[0] == probeByte && len(p) == probeLen:
		// Answer from the socket the probe arrived on; the sender learns the
		// path works in both directions. Nothing is stored, so probes cost us
		// one tiny reply.
		ack := make([]byte, probeLen)
		ack[0] = ackByte
		copy(ack[1:], p[1:])
		b.inner.Send([][]byte{ack}, ep)
		return true
	case p[0] == ackByte && len(p) == probeLen:
		b.mu.Lock()
		fn := b.onAck
		b.mu.Unlock()
		if fn != nil {
			var tok [8]byte
			copy(tok[:], p[1:])
			if ap, err := netip.ParseAddrPort(ep.DstToString()); err == nil {
				fn(tok, ap)
			}
		}
		return true
	case !isWireGuardMessage(p) && stun.IsMessage(p):
		var m stun.Message
		m.Raw = append([]byte(nil), p...)
		if m.Decode() != nil {
			return true
		}
		var xa stun.XORMappedAddress
		if xa.GetFrom(&m) != nil {
			return true
		}
		ip, ok := netip.AddrFromSlice(xa.IP)
		if !ok {
			return true
		}
		b.stunMu.Lock()
		ch := b.stunPnd[m.TransactionID]
		b.stunMu.Unlock()
		if ch != nil {
			select {
			case ch <- netip.AddrPortFrom(ip.Unmap(), uint16(xa.Port)): // #nosec G115 -- ports are 0-65535
			default:
			}
		}
		return true
	}
	return false
}

// SetAckHandler registers who hears about probe acknowledgements.
func (b *Bind) SetAckHandler(fn func(token [8]byte, from netip.AddrPort)) {
	b.mu.Lock()
	b.onAck = fn
	b.mu.Unlock()
}

// Probe sends a path probe to addr from WireGuard's own socket.
func (b *Bind) Probe(addr netip.AddrPort, token [8]byte) error {
	ep, err := b.inner.ParseEndpoint(addr.String())
	if err != nil {
		return err
	}
	p := make([]byte, probeLen)
	p[0] = probeByte
	copy(p[1:], token[:])
	return b.inner.Send([][]byte{p}, ep)
}

// Reflexive asks a STUN server for this socket's public address (NET-5). The
// request leaves from WireGuard's UDP port, so the answer describes the NAT
// mapping peers will actually reach.
func (b *Bind) Reflexive(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	ep, err := b.inner.ParseEndpoint(server.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	req, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ch := make(chan netip.AddrPort, 1)
	b.stunMu.Lock()
	b.stunPnd[req.TransactionID] = ch
	b.stunMu.Unlock()
	defer func() {
		b.stunMu.Lock()
		delete(b.stunPnd, req.TransactionID)
		b.stunMu.Unlock()
	}()
	for i := 0; i < 3; i++ {
		if err := b.inner.Send([][]byte{req.Raw}, ep); err != nil {
			return netip.AddrPort{}, err
		}
		select {
		case ap := <-ch:
			return ap, nil
		case <-time.After(800 * time.Millisecond):
		case <-ctx.Done():
			return netip.AddrPort{}, ctx.Err()
		}
	}
	return netip.AddrPort{}, errors.New("no STUN reply")
}

// NewToken returns a random probe token.
func NewToken() (t [8]byte) {
	rand.Read(t[:])
	return t
}
