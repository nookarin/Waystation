package signalbox

import (
	"errors"
	"sync/atomic"

	"golang.org/x/time/rate"
)

// Local is an in-process client: the Station's own WireGuard endpoint joins
// its Signal Box without a socket or a Hello. Relay rules (ACL-1, rate limits)
// still apply to everything it sends.
type Local struct {
	hub  *Hub
	sess *Session
	rx   chan Packet
	done chan struct{}
	shut atomic.Bool
}

type localSink struct{ l *Local }

func (s localSink) Deliver(frame []byte) bool {
	src, payload, err := DecodeRecv(frame)
	if err != nil {
		return false
	}
	select {
	case s.l.rx <- Packet{Src: src, Payload: payload}:
		return true
	default:
		return false
	}
}

func (s localSink) Close() {
	if s.l.shut.CompareAndSwap(false, true) {
		close(s.l.done)
	}
}

// AttachLocal registers an in-process device with the hub. The caller vouches
// for the identity, so no signature is checked.
func (h *Hub) AttachLocal(wg [32]byte) (*Local, error) {
	l := &Local{hub: h, rx: make(chan Packet, 1024), done: make(chan struct{})}
	id := IDFor(wg)
	s := &Session{WG: wg, ID: id, sink: localSink{l}, pinned: true}
	s.lim = rate.NewLimiter(rate.Inf, 0) // the Station is not rationed
	s.last.Store(h.cfg.Now().UnixNano())

	h.mu.Lock()
	if old := h.byID[id]; old != nil {
		if old.WG != wg {
			h.mu.Unlock()
			return nil, errors.New("signalbox: relay id collision")
		}
		h.removeLocked(old)
		defer old.close()
	}
	// Deliberately not in byCookie: a zero cookie must never authenticate a UDP
	// datagram as the Station.
	h.byID[id] = s
	h.mu.Unlock()
	l.sess = s
	return l, nil
}

// ID is this endpoint's relay id.
func (l *Local) ID() ID { return l.sess.ID }

// Send relays a packet to another device.
func (l *Local) Send(dst ID, payload []byte) error {
	if l.shut.Load() {
		return errors.New("signalbox: closed")
	}
	l.sess.last.Store(l.hub.cfg.Now().UnixNano())
	l.hub.Send(l.sess, dst, payload)
	return nil
}

// Packets delivers relayed packets.
func (l *Local) Packets() <-chan Packet { return l.rx }

// Done is closed when the endpoint leaves the hub.
func (l *Local) Done() <-chan struct{} { return l.done }

// Close leaves the hub.
func (l *Local) Close() { l.hub.Leave(l.sess) }
