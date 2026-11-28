package mesh

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/nookarin/waystation/internal/signalbox"
)

// PathManager chooses, per peer, between a direct UDP path and the Signal Box
// relay (NET-4, NET-6, REL-1). WireGuard sends to a single endpoint, so the
// manager's job is to keep that endpoint pointing at the best path that works:
//
//   - With a relay attached, a new peer starts on the relay so the tunnel works
//     at once, and direct candidates are probed in the background. A probe
//     answered from the candidate's own address proves a two-way path and
//     moves the peer to direct. Both ends probe at the same moment (the
//     Station sends everyone the new addresses together), which is what opens
//     the NAT mappings (hole punching).
//   - A direct path is kept honest with a probe every few seconds. A path that
//     shows no sign of life (no traffic received, no newer handshake, no probe
//     answered) for DirectGrace falls back to the relay.
//   - Probing a relayed peer backs off from ProbeMin to ProbeMax, so a path
//     that can never work costs almost nothing.
//
// Whatever authenticated packet WireGuard receives also moves its endpoint
// (roaming), so the manager reads the real endpoint from WireGuard each tick
// instead of trusting its own bookkeeping.
type PathManager struct {
	core *core
	bind *Bind
	log  *slog.Logger
	now  func() time.Time

	// DirectGrace is how long a direct path may show no sign of life.
	DirectGrace time.Duration
	// ProbeMin and ProbeMax bound the probe interval while relayed.
	ProbeMin, ProbeMax time.Duration

	mu      sync.Mutex
	peers   map[[32]byte]*pathPeer
	pending map[[8]byte]pendingProbe
}

type pathPeer struct {
	cands      []netip.AddrPort
	relayID    signalbox.ID
	since      time.Time // when the current endpoint was chosen
	lastAlive  time.Time // last sign of life on a direct path
	rxSeen     uint64
	lastCheck  time.Time // last liveness probe on a direct path
	nextProbe  time.Time // next upgrade probe while relayed
	probeEvery time.Duration
	rotate     int

	// What WireGuard itself reports, refreshed every tick. WireGuard moves a
	// peer's endpoint when it receives an authenticated packet from a new
	// address (roaming), so this can differ from what we last set.
	sawStats    bool
	liveRelayed bool
	liveEP      netip.AddrPort
}

type pendingProbe struct {
	key  [32]byte
	cand netip.AddrPort
	at   time.Time
}

func newPathManager(c *core, log *slog.Logger) *PathManager {
	if log == nil {
		log = slog.Default()
	}
	pm := &PathManager{
		core: c, bind: c.bind, log: log, now: time.Now,
		DirectGrace: 12 * time.Second,
		ProbeMin:    time.Second, ProbeMax: time.Minute,
		peers: map[[32]byte]*pathPeer{}, pending: map[[8]byte]pendingProbe{},
	}
	c.bind.SetAckHandler(pm.onAck)
	return pm
}

func sameAddrs(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (m *PathManager) newPeer(p Peer, now time.Time) *pathPeer {
	return &pathPeer{cands: p.Candidates, relayID: p.RelayID, since: now, lastAlive: now, nextProbe: now, probeEvery: m.ProbeMin}
}

// SetPeers replaces the peer set. Peers whose addresses did not change keep
// their current path.
func (m *PathManager) SetPeers(peers []Peer) error {
	_, haveRelay := m.bind.RelayID()
	now := m.now()
	m.mu.Lock()
	next := make(map[[32]byte]*pathPeer, len(peers))
	out := make([]Peer, 0, len(peers))
	for _, p := range peers {
		pp := m.peers[p.PublicKey]
		cur, known := m.core.currentPeer(p.PublicKey)
		if pp != nil && known && pp.relayID == p.RelayID && (cur.ViaRelay || cur.Endpoint.IsValid()) {
			// Already running: keep whatever path is live. A changed address list
			// (a new STUN address, a renewed DHCP lease, the relay reconnecting)
			// must not throw away a working direct tunnel; the new candidates
			// are probed soon, and a live path that is no longer valid fails its
			// own liveness check and falls back to the relay.
			p.Endpoint, p.ViaRelay = cur.Endpoint, cur.ViaRelay
			if !sameAddrs(pp.cands, p.Candidates) {
				pp.cands = p.Candidates
				pp.nextProbe, pp.probeEvery = now, m.ProbeMin
			}
		} else {
			pp = m.newPeer(p, now)
			switch {
			case haveRelay && p.RelayID != (signalbox.ID{}):
				p.ViaRelay = true
			case len(p.Candidates) > 0:
				p.Endpoint = p.Candidates[0]
			}
		}
		if p.ViaRelay && p.RelayID == (signalbox.ID{}) {
			p.ViaRelay = false
		}
		next[p.PublicKey] = pp
		out = append(out, p)
	}
	m.peers = next
	m.mu.Unlock()
	return m.core.apply(out)
}

// Run drives path decisions until ctx ends.
func (m *PathManager) Run(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.tick()
		}
	}
}

type pathAction struct {
	key   [32]byte
	set   *Peer            // change the endpoint
	probe []netip.AddrPort // send probes
}

func (m *PathManager) tick() {
	stats, err := m.core.stats()
	if err != nil {
		return
	}
	_, haveRelay := m.bind.RelayID()
	relayAt := m.bind.relayAttachedAt()
	now := m.now()
	checkEvery := m.DirectGrace / 3
	if checkEvery < 250*time.Millisecond {
		checkEvery = 250 * time.Millisecond
	}

	m.mu.Lock()
	for tok, p := range m.pending {
		if now.Sub(p.at) > 10*time.Second {
			delete(m.pending, tok)
		}
	}
	var acts []pathAction
	for key, pp := range m.peers {
		st := stats[key]
		cur, _ := m.core.currentPeer(key)

		// Trust what WireGuard reports over our own record: it follows roaming.
		pp.sawStats, pp.liveRelayed, pp.liveEP = true, st.Relayed(), netip.AddrPort{}
		if !st.Relayed() {
			if ap, err := netip.ParseAddrPort(st.Endpoint); err == nil {
				pp.liveEP = ap
			}
		}

		if st.Relayed() {
			if len(pp.cands) > 0 && !now.Before(pp.nextProbe) {
				acts = append(acts, pathAction{key: key, probe: pp.cands})
				pp.nextProbe = now.Add(pp.probeEvery)
				if pp.probeEvery *= 2; pp.probeEvery > m.ProbeMax {
					pp.probeEvery = m.ProbeMax
				}
			}
			continue
		}

		// Direct (or no endpoint yet). Signs of life: traffic received, a
		// handshake newer than this endpoint, or an answered probe (onAck).
		if st.RxBytes > pp.rxSeen {
			pp.rxSeen, pp.lastAlive = st.RxBytes, now
		}
		if st.LastHandshake.After(pp.lastAlive) {
			pp.lastAlive = st.LastHandshake
		}
		neverAlive := !pp.lastAlive.After(pp.since)
		failing := now.Sub(pp.lastAlive) > m.DirectGrace ||
			(neverAlive && haveRelay && relayAt.After(pp.since)) // the relay came up after this endpoint was chosen
		if !failing {
			if pp.liveEP.IsValid() && now.Sub(pp.lastCheck) >= checkEvery {
				pp.lastCheck = now
				acts = append(acts, pathAction{key: key, probe: []netip.AddrPort{pp.liveEP}})
			}
			continue
		}
		switch {
		case haveRelay && pp.relayID != (signalbox.ID{}):
			cur.ViaRelay, cur.RelayID = true, pp.relayID
			pp.since, pp.lastAlive, pp.probeEvery, pp.nextProbe = now, now, m.ProbeMin, now
			acts = append(acts, pathAction{key: key, set: &cur})
		case len(pp.cands) > 1:
			pp.rotate = (pp.rotate + 1) % len(pp.cands) // no relay: try the next address
			cur.Endpoint, cur.ViaRelay = pp.cands[pp.rotate], false
			pp.since, pp.lastAlive = now, now
			acts = append(acts, pathAction{key: key, set: &cur})
		}
	}
	m.mu.Unlock()

	for _, a := range acts {
		if a.set != nil {
			if err := m.core.setEndpoint(a.key, *a.set); err != nil {
				m.log.Debug("path: set endpoint", "err", err)
				continue
			}
			if a.set.ViaRelay {
				m.log.Info("path: no direct path; using the Signal Box", "peer", a.key[:4])
				m.sendProbes(a.key, m.candidates(a.key))
			}
			continue
		}
		m.sendProbes(a.key, a.probe)
	}
}

func (m *PathManager) candidates(key [32]byte) []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pp := m.peers[key]; pp != nil {
		return pp.cands
	}
	return nil
}

func (m *PathManager) sendProbes(key [32]byte, cands []netip.AddrPort) {
	now := m.now()
	for _, c := range cands {
		tok := NewToken()
		m.mu.Lock()
		if len(m.pending) < 4096 {
			m.pending[tok] = pendingProbe{key: key, cand: c, at: now}
		}
		m.mu.Unlock()
		m.bind.Probe(c, tok)
	}
}

// onAck runs when a probe came back: a two-way path to cand exists.
func (m *PathManager) onAck(tok [8]byte, from netip.AddrPort) {
	m.mu.Lock()
	p, ok := m.pending[tok]
	if ok {
		delete(m.pending, tok)
	}
	m.mu.Unlock()
	if !ok || p.cand.Addr().Unmap() != from.Addr().Unmap() || p.cand.Port() != from.Port() {
		return // not an answer to something we asked, or from somewhere else
	}
	cur, known := m.core.currentPeer(p.key)
	if !known {
		return
	}
	now := m.now()

	// Which path is the peer on right now? Prefer what WireGuard reported at the
	// last tick (it follows roaming) to our own record of what we set.
	m.mu.Lock()
	pp := m.peers[p.key]
	relayedNow, liveEP := cur.ViaRelay, cur.Endpoint
	if pp != nil && pp.sawStats {
		relayedNow, liveEP = pp.liveRelayed, pp.liveEP
	}
	if !relayedNow {
		// A liveness probe on the current direct path.
		if pp != nil && liveEP == p.cand {
			pp.lastAlive = now
		}
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	cur.ViaRelay, cur.Endpoint = false, p.cand
	if err := m.core.setEndpoint(p.key, cur); err != nil {
		return
	}
	m.mu.Lock()
	if pp := m.peers[p.key]; pp != nil {
		pp.since, pp.lastAlive, pp.probeEvery = now, now, m.ProbeMin
	}
	m.mu.Unlock()
	m.log.Info("path: direct tunnel established", "peer", p.key[:4], "via", p.cand)
}

// Path reports each peer's current path for the dashboard (UI-3).
func (m *PathManager) Path() map[[32]byte]PeerStat {
	s, err := m.core.stats()
	if err != nil {
		return nil
	}
	return s
}
