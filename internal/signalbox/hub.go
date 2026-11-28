package signalbox

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// Authorizer is the Station's say over who may use the relay.
type Authorizer interface {
	// Identify returns the signing key of an enrolled device that is not revoked
	// or expired (DEV-4, DEV-5), or false.
	Identify(wg [32]byte) (ed25519.PublicKey, bool)
	// MayRelay reports whether src may send packets to dst. The Station answers
	// the same question as for the netmap: a device may reach its own user's
	// devices and the Station, nothing else (ACL-1).
	MayRelay(src, dst [32]byte) bool
}

// Sink delivers frames to one connected client. Deliver must not block: a
// slow client loses packets, which WireGuard tolerates.
type Sink interface {
	Deliver(frame []byte) bool
	Close()
}

// Config tunes a Hub. Zero values pick safe defaults.
type Config struct {
	Auth Authorizer
	// MaxSessions bounds connected devices.
	MaxSessions int
	// BytesPerSec and BurstBytes are the per-device relay budget (REL-4).
	BytesPerSec int
	BurstBytes  int
	// IdleTimeout drops sessions that sent nothing (UDP has no disconnect).
	IdleTimeout time.Duration
	// Now is injectable for tests.
	Now func() time.Time
}

func (c *Config) defaults() {
	if c.MaxSessions <= 0 {
		c.MaxSessions = 4096
	}
	if c.BytesPerSec <= 0 {
		c.BytesPerSec = 4 << 20 // 32 Mbit/s per device
	}
	if c.BurstBytes <= 0 {
		c.BurstBytes = 1 << 20
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 2 * time.Minute
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// Stats are monotonic counters for the dashboard and tests.
type Stats struct {
	Packets, Bytes uint64
	RateLimited    uint64
	Denied         uint64 // ACL refused or destination offline
	BadHello       uint64
}

// Session is one connected device.
type Session struct {
	WG     [32]byte
	ID     ID
	Cookie [CookieLen]byte
	sink   Sink
	lim    *rate.Limiter
	pinned bool         // in-process session: never idles out, never rechecked by Identify
	last   atomic.Int64 // unix nanoseconds of the last frame from the client
	closed atomic.Bool
}

// Sink returns the transport handle for this session.
func (s *Session) Sink() Sink { return s.sink }

// Hub routes frames between sessions.
type Hub struct {
	cfg Config

	mu       sync.RWMutex
	byID     map[ID]*Session
	byCookie map[[CookieLen]byte]*Session

	nmu    sync.Mutex
	nonces map[[16]byte]time.Time

	hmu      sync.Mutex
	helloLim map[[32]byte]*helloBudget

	packets, bytes, limited, denied, badHello atomic.Uint64
}

// maxNonces bounds replay memory. A full map refuses new Hellos (fail closed)
// instead of forgetting nonces an attacker could replay.
const maxNonces = 100_000

// NewHub creates a hub.
func NewHub(cfg Config) *Hub {
	cfg.defaults()
	return &Hub{
		cfg:      cfg,
		byID:     map[ID]*Session{},
		byCookie: map[[CookieLen]byte]*Session{},
		nonces:   map[[16]byte]time.Time{},
		helloLim: map[[32]byte]*helloBudget{},
	}
}

// Stats returns a snapshot of the counters.
func (h *Hub) Stats() Stats {
	return Stats{Packets: h.packets.Load(), Bytes: h.bytes.Load(), RateLimited: h.limited.Load(), Denied: h.denied.Load(), BadHello: h.badHello.Load()}
}

// Sessions returns the number of connected devices.
func (h *Hub) Sessions() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.byID)
}

// Online reports whether a device currently has a relay session.
func (h *Hub) Online(wg [32]byte) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	s := h.byID[IDFor(wg)]
	return s != nil && s.WG == wg
}

// Precheck is the cheap, signature-free test transports run before spending a
// per-address rate-limit slot: is this a well-formed Hello from a device the
// Station knows? Spoofed floods of unknown keys then never touch any table.
func (h *Hub) Precheck(frame []byte) bool {
	hello, err := DecodeHello(frame)
	if err != nil {
		return false
	}
	_, ok := h.cfg.Auth.Identify(hello.WG)
	return ok
}

// helloBudget is a device's two Hello limiters. Only identified keys get one,
// so the table is bounded by the number of enrolled devices.
type helloBudget struct {
	verify  *rate.Limiter // signature checks, charged before verifying
	session *rate.Limiter // accepted Hellos, charged after verifying
}

func (h *Hub) budget(wg [32]byte) *helloBudget {
	b := h.helloLim[wg]
	if b == nil {
		b = &helloBudget{
			verify:  rate.NewLimiter(200, 400), // ~10 ms of CPU a second at most
			session: rate.NewLimiter(1, 5),     // a genuine device reconnects rarely
		}
		h.helloLim[wg] = b
	}
	return b
}

func (h *Hub) allowVerify(wg [32]byte, now time.Time) bool {
	h.hmu.Lock()
	defer h.hmu.Unlock()
	return h.budget(wg).verify.AllowN(now, 1)
}

func (h *Hub) allowSession(wg [32]byte, now time.Time) bool {
	h.hmu.Lock()
	defer h.hmu.Unlock()
	return h.budget(wg).session.AllowN(now, 1)
}

var errReplay = errors.New("signalbox: stale or replayed hello")

func (h *Hub) checkNonce(n [16]byte, ts, now time.Time) error {
	if d := now.Sub(ts); d > ClockSkew || d < -ClockSkew {
		return errReplay
	}
	h.nmu.Lock()
	defer h.nmu.Unlock()
	if _, seen := h.nonces[n]; seen {
		return errReplay
	}
	if len(h.nonces) >= maxNonces {
		for k, t := range h.nonces {
			if now.Sub(t) > 2*ClockSkew {
				delete(h.nonces, k)
			}
		}
		if len(h.nonces) >= maxNonces {
			return errors.New("signalbox: nonce table full")
		}
	}
	h.nonces[n] = ts
	return nil
}

// Hello authenticates a client and registers its session. The returned frame
// (HelloOK or Reject) is for the transport to send back; the Session is nil on
// rejection. A device that reconnects replaces its previous session.
func (h *Hub) Hello(frame []byte, sink Sink) (*Session, []byte) {
	reject := func(why byte) (*Session, []byte) {
		h.badHello.Add(1)
		return nil, []byte{TypeReject, why}
	}
	hello, err := DecodeHello(frame)
	if err != nil {
		return reject(RejectBadSig)
	}
	pub, ok := h.cfg.Auth.Identify(hello.WG)
	if !ok {
		return reject(RejectUnknown)
	}
	now := h.cfg.Now()
	// Two budgets per device, because a Hello cannot be told from a forgery until
	// its signature is checked, and a device's WireGuard key is not secret (it
	// is sent in clear in every Hello). A generous cap bounds the CPU spent on
	// verification; the tight success limit below is charged only after a
	// signature verifies, so forged Hellos cannot use it up and lock the real
	// device out.
	if !h.allowVerify(hello.WG, now) {
		return reject(RejectRate)
	}
	if !hello.Verify(pub) {
		return reject(RejectBadSig)
	}
	// Only a verified Hello counts here: one enrolled device cannot fill the
	// shared replay table (nor churn sessions) however fast it tries.
	if !h.allowSession(hello.WG, now) {
		return reject(RejectRate)
	}
	// The signature is checked before the nonce is stored, so only enrolled
	// devices can fill the replay table.
	if err := h.checkNonce(hello.Nonce, hello.Time, now); err != nil {
		return reject(RejectStale)
	}

	id := IDFor(hello.WG)
	s := &Session{WG: hello.WG, ID: id, sink: sink}
	if _, err := rand.Read(s.Cookie[:]); err != nil {
		return reject(RejectBusy)
	}
	s.lim = rate.NewLimiter(rate.Limit(h.cfg.BytesPerSec), h.cfg.BurstBytes)
	s.last.Store(now.UnixNano())

	h.mu.Lock()
	if old := h.byID[id]; old != nil {
		// A pinned (in-process) session is the Station itself: nothing that
		// arrives over a socket may replace it, whatever key it presents.
		if old.WG != hello.WG || old.pinned {
			h.mu.Unlock()
			return reject(RejectID)
		}
		h.removeLocked(old)
		defer old.close()
	} else if len(h.byID) >= h.cfg.MaxSessions {
		h.mu.Unlock()
		return reject(RejectBusy)
	}
	h.byID[id] = s
	h.byCookie[s.Cookie] = s
	h.mu.Unlock()
	return s, EncodeHelloOK(s.Cookie, id)
}

func (s *Session) close() {
	if s.closed.CompareAndSwap(false, true) && s.sink != nil {
		s.sink.Close()
	}
}

func (h *Hub) removeLocked(s *Session) {
	if h.byID[s.ID] == s {
		delete(h.byID, s.ID)
	}
	if h.byCookie[s.Cookie] == s {
		delete(h.byCookie, s.Cookie)
	}
}

// Leave removes a session (its transport went away).
func (h *Hub) Leave(s *Session) {
	if s == nil {
		return
	}
	h.mu.Lock()
	h.removeLocked(s)
	h.mu.Unlock()
	s.close()
}

// Drop disconnects a device, for example when it is revoked (DEV-4).
func (h *Hub) Drop(wg [32]byte) {
	h.mu.Lock()
	s := h.byID[IDFor(wg)]
	if s != nil && s.WG == wg {
		h.removeLocked(s)
	} else {
		s = nil
	}
	h.mu.Unlock()
	if s != nil {
		if s.sink != nil {
			s.sink.Deliver([]byte{TypeReject, RejectUnknown})
		}
		s.close()
	}
}

// Recheck drops every session whose device is no longer authorised. The
// Station calls it after any device change so a revoked or expired device
// loses its relay access immediately.
func (h *Hub) Recheck() {
	h.mu.RLock()
	var gone []*Session
	for _, s := range h.byID {
		if _, ok := h.cfg.Auth.Identify(s.WG); !ok && !s.pinned {
			gone = append(gone, s)
		}
	}
	h.mu.RUnlock()
	for _, s := range gone {
		h.kick(s)
	}
	// Forget Hello limiters of devices that no longer exist.
	h.hmu.Lock()
	for wg := range h.helloLim {
		if _, ok := h.cfg.Auth.Identify(wg); !ok {
			delete(h.helloLim, wg)
		}
	}
	h.hmu.Unlock()
}

// kick removes a session the device is no longer entitled to, and says so, so
// a UDP client (which has no disconnect signal) learns at once instead of
// noticing a silent path half a minute later. It is not used when a device
// merely reconnects: the old session may share the new one's address.
func (h *Hub) kick(s *Session) {
	if s.sink != nil && !s.closed.Load() {
		s.sink.Deliver([]byte{TypeReject, RejectUnknown})
	}
	h.Leave(s)
}

// Lookup finds a UDP session by its cookie, and notes that it is alive.
func (h *Hub) Lookup(cookie [CookieLen]byte) *Session {
	h.mu.RLock()
	s := h.byCookie[cookie]
	h.mu.RUnlock()
	if s != nil {
		s.last.Store(h.cfg.Now().UnixNano())
	}
	return s
}

// Send relays one WireGuard packet from src to the device with id dst.
func (h *Hub) Send(src *Session, dst ID, payload []byte) bool {
	src.last.Store(h.cfg.Now().UnixNano())
	if !src.lim.AllowN(h.cfg.Now(), len(payload)+1+IDLen) {
		h.limited.Add(1)
		return false
	}
	h.mu.RLock()
	d := h.byID[dst]
	h.mu.RUnlock()
	if d == nil || d == src || !h.cfg.Auth.MayRelay(src.WG, d.WG) {
		h.denied.Add(1)
		return false
	}
	if !d.sink.Deliver(EncodeRecv(src.ID, payload)) {
		return false
	}
	h.packets.Add(1)
	h.bytes.Add(uint64(len(payload)))
	return true
}

// Expire drops sessions that have been silent longer than IdleTimeout.
func (h *Hub) Expire() {
	cutoff := h.cfg.Now().Add(-h.cfg.IdleTimeout).UnixNano()
	h.mu.RLock()
	var idle []*Session
	for _, s := range h.byID {
		if !s.pinned && s.last.Load() < cutoff {
			idle = append(idle, s)
		}
	}
	h.mu.RUnlock()
	for _, s := range idle {
		h.Leave(s)
	}
}
