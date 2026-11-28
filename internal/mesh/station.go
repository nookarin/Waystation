package mesh

import (
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Station is the Station's own mesh endpoint: a userspace WireGuard device
// whose network stack lives inside the process. Services (the Departures
// Board, later Lockers) listen on it with ListenTCP and are therefore
// reachable only by enrolled devices (4.1.4).
type Station struct {
	core *core
	tnet *netstack.Net
	ip   netip.Addr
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
	return &Station{core: c, tnet: tnet, ip: meshIP}, nil
}

// StationPeer is a device the Station accepts traffic from.
type StationPeer struct {
	PublicKey [32]byte
	MeshIP    netip.Addr
}

// SetPeers replaces the set of enrolled devices. Each peer may only source
// traffic from its own /32, so one device cannot impersonate another.
func (s *Station) SetPeers(devs []StationPeer) error {
	peers := make([]Peer, 0, len(devs))
	for _, d := range devs {
		peers = append(peers, Peer{
			PublicKey:  d.PublicKey,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(d.MeshIP, 32)},
		})
	}
	return s.core.apply(peers)
}

// ListenTCP listens on the Station's mesh address.
func (s *Station) ListenTCP(port int) (net.Listener, error) {
	return s.tnet.ListenTCP(&net.TCPAddr{Port: port})
}

// Close shuts the device down.
func (s *Station) Close() { s.core.close() }
