package rider

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/mesh"
	"github.com/nookarin/waystation/internal/signalbox"
)

// RelayTarget is the tunnel the Signal Box connection serves.
type RelayTarget interface {
	AttachRelay(mesh.Relayer)
	Reflexive(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error)
}

// RelayManager keeps a connection to the Station's Signal Box alive (REL-1,
// REL-2) and, over UDP, learns this device's public address with STUN (NET-5).
//
// It prefers UDP, which is faster and carries the STUN exchange, and falls back
// to WebSocket, which works through HTTP-only fronts such as a Cloudflare
// Tunnel. A transport that fails is not retried until the Station's relay
// advertisement changes, so a UDP port that is simply not reachable does not
// add a timeout to every reconnect.
type RelayManager struct {
	C   *Client
	Tun RelayTarget

	mu      sync.Mutex
	info    control.RelayInfo
	haveInf bool
	udpBad  bool
	wake    chan struct{}
	reflex  string
}

// NewRelayManager creates a manager for c's tunnel.
func NewRelayManager(c *Client, tun RelayTarget) *RelayManager {
	return &RelayManager{C: c, Tun: tun, wake: make(chan struct{}, 1)}
}

// SetInfo records the Station's relay advertisement (from each netmap).
func (m *RelayManager) SetInfo(info *control.RelayInfo) {
	m.mu.Lock()
	changed := false
	switch {
	case info == nil:
		changed = m.haveInf
		m.haveInf = false
	case !m.haveInf || *info != m.info:
		m.info, m.haveInf, m.udpBad = *info, true, false
		changed = true
	}
	m.mu.Unlock()
	if changed {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

// ExtraEndpoints returns this device's STUN-discovered public address, to be
// reported to the Station next to its local addresses.
func (m *RelayManager) ExtraEndpoints() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reflex == "" {
		return nil
	}
	return []string{m.reflex}
}

func (m *RelayManager) udpAddr() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.udpBad {
		return "", false
	}
	switch {
	case m.info.UDP != "":
		return m.info.UDP, true
	case m.info.UDPPort > 0:
		if host := StationHost(m.C.State.StationURL); host != "" {
			return net.JoinHostPort(host, strconv.Itoa(m.info.UDPPort)), true
		}
	}
	return "", false
}

func (m *RelayManager) wsURL() (string, bool) {
	m.mu.Lock()
	ok := m.info.WS
	m.mu.Unlock()
	if !ok {
		return "", false
	}
	u, err := url.Parse(m.C.State.StationURL)
	if err != nil {
		return "", false
	}
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/control/v1/relay"
	u.RawPath, u.RawQuery = "", ""
	return u.String(), true
}

// connect makes one attempt, UDP first.
func (m *RelayManager) connect(ctx context.Context) (*signalbox.Client, string) {
	keys := m.C.Keys
	if addr, ok := m.udpAddr(); ok {
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		cl, err := signalbox.DialUDP(dctx, addr, keys.SignPrivate, keys.WGPublic)
		cancel()
		if err == nil {
			return cl, "udp " + addr
		}
		m.C.logf("Signal Box over UDP (%s) unavailable: %v", addr, err)
		m.mu.Lock()
		m.udpBad = true
		m.mu.Unlock()
	}
	if u, ok := m.wsURL(); ok {
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		cl, err := signalbox.DialWS(dctx, u, http.Header{}, keys.SignPrivate, keys.WGPublic)
		cancel()
		if err == nil {
			return cl, "websocket"
		}
		m.C.logf("Signal Box over WebSocket unavailable: %v", err)
	}
	return nil, ""
}

// Run connects and reconnects until ctx ends.
func (m *RelayManager) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		m.mu.Lock()
		have := m.haveInf
		m.mu.Unlock()
		if !have {
			select {
			case <-ctx.Done():
				return
			case <-m.wake:
			}
			continue
		}
		cl, via := m.connect(ctx)
		if cl == nil {
			select {
			case <-ctx.Done():
				return
			case <-m.wake:
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		m.C.logf("connected to the Signal Box (%s)", via)
		m.Tun.AttachRelay(cl)

		sctx, stop := context.WithCancel(ctx)
		if strings.HasPrefix(via, "udp ") {
			go m.watchReflexive(sctx, strings.TrimPrefix(via, "udp "))
		}
		select {
		case <-ctx.Done():
		case <-cl.Done():
			m.C.logf("lost the Signal Box connection: %v", cl.Err())
		case <-m.wake:
		}
		stop()
		cl.Close()
		m.mu.Lock()
		m.reflex = ""
		m.mu.Unlock()
	}
}

// watchReflexive asks the Station's STUN responder for this device's public
// address from WireGuard's own socket, and refreshes it while connected.
func (m *RelayManager) watchReflexive(ctx context.Context, addr string) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return
	}
	server := ua.AddrPort()
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ap, err := m.Tun.Reflexive(qctx, server)
		cancel()
		next := 30 * time.Second
		if err != nil {
			next = 10 * time.Second
		} else {
			m.mu.Lock()
			if s := ap.String(); s != m.reflex {
				m.reflex = s
				m.C.logf("public address (STUN): %s", s)
			}
			m.mu.Unlock()
		}
		t.Reset(next)
	}
}
