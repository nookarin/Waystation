package station

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/netutil"
	"github.com/nookarin/waystation/internal/signalbox"
)

// relayAuth answers the Signal Box's two questions from a snapshot of the
// active devices, refreshed on every device change, so a revoked device loses
// relay access immediately (DEV-4) and the hot path takes no database round trip.
//
// MayRelay is the relay-side twin of routes.VisiblePeers (ACL-1): a device may
// reach its own user's devices and the Station, nothing else.
type relayAuth struct {
	station [32]byte

	mu   sync.RWMutex
	devs map[[32]byte]relayDev
}

type relayDev struct {
	user string
	sign ed25519.PublicKey
}

func newRelayAuth(station [32]byte) *relayAuth {
	return &relayAuth{station: station, devs: map[[32]byte]relayDev{}}
}

func (a *relayAuth) refresh(all []*devices.Device) {
	next := make(map[[32]byte]relayDev, len(all))
	for _, d := range all {
		if d.Revoked() {
			continue
		}
		wg, err := identity.DecodeKey32(d.WGPublic)
		if err != nil || wg == a.station {
			continue // the Station's identity is never a device's, whatever the table says
		}
		sign, err := base64.StdEncoding.DecodeString(d.SignPublic)
		if err != nil || len(sign) != ed25519.PublicKeySize {
			continue
		}
		next[wg] = relayDev{user: d.UserID, sign: sign}
	}
	a.mu.Lock()
	a.devs = next
	a.mu.Unlock()
}

// Identify implements signalbox.Authorizer. The Station's own key is not
// listed: it joins in-process and can never be claimed over a socket.
func (a *relayAuth) Identify(wg [32]byte) (ed25519.PublicKey, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	d, ok := a.devs[wg]
	return d.sign, ok
}

// MayRelay implements signalbox.Authorizer.
func (a *relayAuth) MayRelay(src, dst [32]byte) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	switch {
	case src == a.station:
		_, ok := a.devs[dst]
		return ok
	case dst == a.station:
		_, ok := a.devs[src]
		return ok
	}
	s, ok1 := a.devs[src]
	d, ok2 := a.devs[dst]
	return ok1 && ok2 && s.user == d.user
}

// candidates turns a device's reported endpoints into addresses the Station
// may probe. Reported endpoints are chosen by the device, so anything that
// would point the Station at itself or at link-local/multicast space is
// dropped: a device must not be able to aim the Station's probes at arbitrary
// local services.
func candidates(eps []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, e := range eps {
		ap, err := netip.ParseAddrPort(e)
		if err != nil {
			continue
		}
		a := ap.Addr().Unmap()
		if !a.Is4() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || ap.Port() == 0 {
			continue
		}
		out = append(out, netip.AddrPortFrom(a, ap.Port()))
	}
	return out
}

// startRelay builds the Signal Box. The hub exists before the control server
// so the WebSocket transport can be mounted on it; the UDP socket is bound
// here too so the advertised port is the real one.
func (s *Station) startRelay(ctx context.Context) (http.Handler, *control.RelayInfo, error) {
	cfg := s.cfg
	udpOn := cfg.RelayAddr != "" && cfg.RelayAddr != "off"
	if !udpOn && !cfg.RelayWS {
		return nil, nil, nil
	}
	s.relayAuth = newRelayAuth(s.keys.WGPublic)
	s.hub = signalbox.NewHub(signalbox.Config{Auth: s.relayAuth, BytesPerSec: cfg.RelayBytesPerSec})
	info := &control.RelayInfo{WS: cfg.RelayWS}

	if udpOn {
		pc, err := net.ListenPacket("udp", cfg.RelayAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("relay UDP listener: %w", err)
		}
		s.relayPC = pc
		port := pc.LocalAddr().(*net.UDPAddr).Port
		adv := cfg.RelayUDPAdvertise
		switch adv {
		case "off":
		case "":
			info.UDPPort = port
		default:
			info.UDP = adv
		}
		srv := &signalbox.UDPServer{Hub: s.hub, PC: pc, Other: signalbox.STUNReply}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := srv.Serve(ctx); err != nil {
				s.log.Error("relay UDP stopped", "err", err)
			}
		}()
		s.log.Info("Signal Box listening (UDP, also answers STUN)", "addr", pc.LocalAddr().String(), "advertised", adv)
	}

	var ws http.Handler
	if cfg.RelayWS {
		ws = &signalbox.WSServer{Hub: s.hub, ClientAddr: func(r *http.Request) netip.Addr {
			return netutil.ClientAddr(r, cfg.ClientIPHeader, cfg.TrustedProxies)
		}}
	}
	return ws, info, nil
}

// relayedDevices lists the devices whose path from the Station is the Signal
// Box, keyed by base64 WireGuard public key (UI-3).
func (s *Station) relayedDevices() map[string]bool {
	out := map[string]bool{}
	m := s.mesh
	if m == nil {
		return out
	}
	for k, st := range m.Paths() {
		if st.Relayed() {
			out[identity.B64(k[:])] = true
		}
	}
	return out
}

// RelayAddr is the bound Signal Box UDP address ("" if off).
func (s *Station) RelayAddr() string {
	if s.relayPC == nil {
		return ""
	}
	return s.relayPC.LocalAddr().String()
}

// Relay exposes the hub's counters for the dashboard and tests.
func (s *Station) Relay() *signalbox.Hub { return s.hub }
