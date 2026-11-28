package mesh

import (
	"context"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/nookarin/waystation/internal/signalbox"
)

// Station is the Station's own mesh endpoint: a userspace WireGuard device
// whose network stack lives inside the process. Services (the Departures
// Board, later Lockers) listen on it with ListenTCP and are therefore
// reachable only by enrolled devices (4.1.4).
type Station struct {
	core   *core
	pm     *PathManager
	tnet   *netstack.Net
	ip     netip.Addr
	cancel context.CancelFunc
}

// NewStation starts the Station's WireGuard device.
func NewStation(priv [32]byte, meshIP netip.Addr, listenPort int) (*Station, error) {
	t, tnet, err := netstack.CreateNetTUN([]netip.Addr{meshIP}, nil, MTU)
	if err != nil {
		return nil, err
	}
	c, err := newCore(t, priv, listenPort, "(station-wg) ")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Station{core: c, pm: newPathManager(c, nil), tnet: tnet, ip: meshIP, cancel: cancel}
	go s.pm.Run(ctx)
	return s, nil
}

// StationPeer is a device the Station accepts traffic from.
type StationPeer struct {
	PublicKey [32]byte
	MeshIP    netip.Addr
	// Candidates are addresses the device may be reached at directly.
	Candidates []netip.AddrPort
}

// SetPeers replaces the set of enrolled devices. Each peer may only source
// traffic from its own /32, so one device cannot impersonate another.
func (s *Station) SetPeers(devs []StationPeer) error {
	peers := make([]Peer, 0, len(devs))
	for _, d := range devs {
		peers = append(peers, Peer{
			PublicKey:  d.PublicKey,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(d.MeshIP, 32)},
			RelayID:    signalbox.IDFor(d.PublicKey),
			Candidates: d.Candidates,
		})
	}
	return s.pm.SetPeers(peers)
}

// AttachRelay lets the Station reach devices through the Signal Box. Devices
// behind NAT that cannot be reached directly are served this way.
func (s *Station) AttachRelay(r Relayer) { s.core.bind.AttachRelay(r) }

// Paths reports each peer's current connection (direct or relayed).
func (s *Station) Paths() map[[32]byte]PeerStat { return s.pm.Path() }

// WGPort is the UDP port WireGuard is bound to.
func (s *Station) WGPort() int { return s.core.listenPort() }

// ListenTCP listens on the Station's mesh address.
func (s *Station) ListenTCP(port int) (net.Listener, error) {
	return s.tnet.ListenTCP(&net.TCPAddr{Port: port})
}

// DialContext opens a connection from the Station's mesh address.
func (s *Station) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return s.tnet.DialContext(ctx, network, addr)
}

// Close shuts the device down.
func (s *Station) Close() {
	s.cancel()
	s.core.close()
}
