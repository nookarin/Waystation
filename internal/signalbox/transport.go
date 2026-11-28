package signalbox

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/time/rate"
)

// ---- per-address Hello limiter ----

// helloLimiter caps requests per source address: Hello attempts (so a flood
// cannot make the hub verify signatures for free) and STUN replies (so the
// relay port is a poor reflector). UDP source addresses can be forged, so it
// is only a first line of defence: spoofed sources can fill it, which is why
// full tables are swept at most once a second (never scanned per packet) and
// why Hellos reach it only after a cheap check that the key is enrolled.
type helloLimiter struct {
	mu        sync.Mutex
	m         map[netip.Addr]*rate.Limiter
	now       func() time.Time
	every     rate.Limit
	burst     int
	lastSweep time.Time
}

const maxLimiterEntries = 10_000

func newHelloLimiter(now func() time.Time) *helloLimiter {
	return newIPLimiter(now, 2, 10) // 2 Hellos/s sustained, burst 10
}

func newIPLimiter(now func() time.Time, every rate.Limit, burst int) *helloLimiter {
	return &helloLimiter{m: map[netip.Addr]*rate.Limiter{}, now: now, every: every, burst: burst}
}

func (l *helloLimiter) allow(a netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	lim := l.m[a]
	if lim == nil {
		if len(l.m) >= maxLimiterEntries {
			// Forget entries that have refilled completely, but scan at most once
			// a second: an attacker filling the table must not turn every new
			// packet into a 10,000-entry walk under this lock.
			if now.Sub(l.lastSweep) < time.Second {
				return false
			}
			l.lastSweep = now
			for k, v := range l.m {
				if v.TokensAt(now) >= float64(v.Burst()) {
					delete(l.m, k)
				}
			}
			if len(l.m) >= maxLimiterEntries {
				return false
			}
		}
		lim = rate.NewLimiter(l.every, l.burst)
		l.m[a] = lim
	}
	return lim.AllowN(now, 1)
}

// ---- UDP ----

// UDPServer serves the relay over a UDP socket. Frames that are not relay
// frames are offered to Other, which is how the Station answers STUN binding
// requests on the same port.
type UDPServer struct {
	Hub *Hub
	PC  net.PacketConn
	// Other handles a datagram that is not a relay frame (for example STUN).
	// It returns the reply to send, or nil.
	Other func(pkt []byte, from netip.AddrPort) []byte

	lim     *helloLimiter
	otherLm *helloLimiter // STUN replies per source (reflection is limited to a trickle)
}

type udpSink struct {
	pc         net.PacketConn
	addr       atomic.Pointer[net.UDPAddr]
	lastRebind atomic.Int64 // unix nanoseconds
}

func (s *udpSink) Deliver(frame []byte) bool {
	a := s.addr.Load()
	if a == nil {
		return false
	}
	_, err := s.pc.WriteTo(frame, a)
	return err == nil
}

func (s *udpSink) Close() {}

// Serve reads datagrams until ctx is cancelled or the socket is closed.
func (u *UDPServer) Serve(ctx context.Context) error {
	u.lim = newHelloLimiter(u.Hub.cfg.Now)
	u.otherLm = newIPLimiter(u.Hub.cfg.Now, 5, 10) // 5 STUN replies/s per source, burst 10
	go func() {
		<-ctx.Done()
		u.PC.Close()
	}()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				u.Hub.Expire()
			}
		}
	}()
	buf := make([]byte, MaxPayload+64)
	for {
		n, from, err := u.PC.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		u.handle(buf[:n], from)
	}
}

func (u *UDPServer) handle(pkt []byte, from net.Addr) {
	if len(pkt) == 0 {
		return
	}
	ua, _ := from.(*net.UDPAddr)
	switch pkt[0] {
	case TypeHello:
		if ua == nil {
			return
		}
		// Cheap, signature-free check first: a Hello for a key the Station does
		// not know costs nothing and touches no table.
		if _, err := DecodeHello(pkt); err != nil {
			return // malformed: say nothing
		}
		if !u.Hub.Precheck(pkt) {
			u.Hub.badHello.Add(1)
			u.PC.WriteTo([]byte{TypeReject, RejectUnknown}, from) // 2 bytes back for 122 in: no amplification
			return
		}
		ap := ua.AddrPort()
		if !u.lim.allow(ap.Addr().Unmap()) {
			return
		}
		sink := &udpSink{pc: u.PC}
		sink.addr.Store(ua)
		sess, reply := u.Hub.Hello(pkt, sink)
		_ = sess
		u.PC.WriteTo(reply, from)
	case TypeSend:
		cookie, dst, payload, err := DecodeSend(pkt)
		if err != nil {
			return
		}
		sess := u.Hub.Lookup(cookie)
		if sess == nil {
			return
		}
		u.rebind(sess, ua)
		u.Hub.Send(sess, dst, payload)
	case TypePing:
		if len(pkt) != 1+CookieLen {
			return
		}
		var cookie [CookieLen]byte
		copy(cookie[:], pkt[1:])
		if sess := u.Hub.Lookup(cookie); sess != nil {
			u.rebind(sess, ua)
			u.PC.WriteTo(EncodePing(cookie), from)
		}
	default:
		if u.Other != nil && ua != nil && u.otherLm.allow(ua.AddrPort().Addr().Unmap()) {
			if reply := u.Other(pkt, ua.AddrPort()); reply != nil {
				u.PC.WriteTo(reply, from)
			}
		}
	}
}

// minRebind is the shortest time between moves of a session's reply address.
// The cookie travels in clear, so anyone who can see it could otherwise keep
// steering a device's inbound stream at a third party; a genuine NAT rebinding
// happens rarely, so this costs honest clients nothing.
const minRebind = 5 * time.Second

// rebind follows a client whose NAT mapping changed: the cookie is the
// credential, the source address is only where to reply.
func (u *UDPServer) rebind(s *Session, a *net.UDPAddr) {
	if a == nil {
		return
	}
	if sk, ok := s.sink.(*udpSink); ok {
		cur := sk.addr.Load()
		if cur != nil && cur.IP.Equal(a.IP) && cur.Port == a.Port {
			return
		}
		now := u.Hub.cfg.Now().UnixNano()
		if last := sk.lastRebind.Load(); last != 0 && now-last < int64(minRebind) {
			return
		}
		sk.lastRebind.Store(now)
		sk.addr.Store(a)
	}
}

// ---- WebSocket ----

// WSServer serves the relay over WebSocket for fronts that only carry HTTP,
// such as a Cloudflare Tunnel (REL-2, REL-3c).
type WSServer struct {
	Hub *Hub
	// ClientAddr resolves the caller's address for rate limiting, honouring
	// trusted proxy headers. Nil uses the socket peer.
	ClientAddr func(*http.Request) netip.Addr

	once sync.Once
	lim  *helloLimiter
}

type wsSink struct {
	out    chan []byte
	cancel context.CancelFunc
}

func (s *wsSink) Deliver(frame []byte) bool {
	select {
	case s.out <- frame:
		return true
	default:
		return false // slow reader: drop, like a congested link
	}
}

func (s *wsSink) Close() { s.cancel() }

const wsHelloTimeout = 10 * time.Second

// ServeHTTP upgrades the request and relays until the client leaves.
func (w *WSServer) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.once.Do(func() { w.lim = newHelloLimiter(w.Hub.cfg.Now) })
	var peer netip.Addr
	if w.ClientAddr != nil {
		peer = w.ClientAddr(r)
	} else if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		peer = ap.Addr()
	}
	if !w.lim.allow(peer.Unmap()) {
		http.Error(rw, "too many requests", http.StatusTooManyRequests)
		return
	}
	c, err := websocket.Accept(rw, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(MaxPayload + 64)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	hctx, hcancel := context.WithTimeout(ctx, wsHelloTimeout)
	typ, first, err := c.Read(hctx)
	hcancel()
	if err != nil || typ != websocket.MessageBinary {
		c.Close(websocket.StatusPolicyViolation, "hello required")
		return
	}
	sink := &wsSink{out: make(chan []byte, 256), cancel: cancel}
	sess, reply := w.Hub.Hello(first, sink)
	if err := c.Write(ctx, websocket.MessageBinary, reply); err != nil || sess == nil {
		c.Close(websocket.StatusPolicyViolation, "rejected")
		return
	}
	defer w.Hub.Leave(sess)

	go func() { // writer
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case f := <-sink.out:
				wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
				err := c.Write(wctx, websocket.MessageBinary, f)
				wcancel()
				if err != nil {
					return
				}
			}
		}
	}()

	for ctx.Err() == nil {
		typ, msg, err := c.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary || len(msg) == 0 {
			c.Close(websocket.StatusUnsupportedData, "binary frames only")
			return
		}
		switch msg[0] {
		case TypeSend:
			if _, dst, payload, err := DecodeSend(msg); err == nil {
				w.Hub.Send(sess, dst, payload)
			}
		case TypePing:
			sess.last.Store(w.Hub.cfg.Now().UnixNano())
			sink.Deliver(EncodePing(sess.Cookie))
		default:
			c.Close(websocket.StatusUnsupportedData, "unexpected frame")
			return
		}
	}
}
