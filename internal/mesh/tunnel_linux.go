//go:build linux

package mesh

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"

	"golang.zx2c4.com/wireguard/tun"
)

// Tunnel is a Rider's WireGuard interface backed by a kernel TUN device.
// Creating it needs root (or CAP_NET_ADMIN).
type Tunnel struct {
	core   *core
	pm     *PathManager
	name   string
	cancel context.CancelFunc
}

// NewTunnel creates the TUN device and starts WireGuard on it.
func NewTunnel(ifName string, priv [32]byte, listenPort int) (*Tunnel, error) {
	t, err := tun.CreateTUN(ifName, MTU)
	if err != nil {
		return nil, fmt.Errorf("create tun device %q (are you root?): %w", ifName, err)
	}
	name, err := t.Name()
	if err != nil {
		name = ifName
	}
	c, err := newCore(t, priv, listenPort, "(rider-wg) ")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	pm := newPathManager(c, nil)
	go pm.Run(ctx)
	return &Tunnel{core: c, pm: pm, name: name, cancel: cancel}, nil
}

// NewTunnelFromFD runs WireGuard on an already-open TUN device. Android's
// VpnService hands the app such a descriptor: the app creates the interface,
// assigns the address and routes, and needs no root. The tunnel owns fd.
func NewTunnelFromFD(fd int, priv [32]byte, listenPort int) (*Tunnel, error) {
	// The tunnel owns fd even when this fails, so the caller never has to close it.
	f := os.NewFile(uintptr(fd), "/dev/tun")
	if err := unixSetNonblock(fd); err != nil {
		f.Close()
		return nil, err
	}
	t, err := tun.CreateTUNFromFile(f, MTU)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("use tun descriptor: %w", err)
	}
	c, err := newCore(t, priv, listenPort, "(rider-wg) ")
	if err != nil {
		t.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	pm := newPathManager(c, nil)
	go pm.Run(ctx)
	return &Tunnel{core: c, pm: pm, name: "tun-fd", cancel: cancel}, nil
}

// Name returns the interface name.
func (t *Tunnel) Name() string { return t.name }

// Configure assigns the mesh address and brings the link up. Because the
// address carries the mesh prefix, the kernel routes the whole mesh range into
// the interface; WireGuard then drops anything for which it has no peer.
func (t *Tunnel) Configure(ip netip.Addr, mesh netip.Prefix) error {
	addr := netip.PrefixFrom(ip, mesh.Bits())
	// `replace` makes this idempotent across restarts.
	if out, err := exec.Command("ip", "addr", "replace", addr.String(), "dev", t.name).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr: %v: %s", err, out)
	}
	if out, err := exec.Command("ip", "link", "set", "dev", t.name, "mtu", fmt.Sprint(MTU), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link: %v: %s", err, out)
	}
	return nil
}

// SetPeers replaces the peer set. Each peer's Candidates are probed and the
// best working path is chosen (direct, else the Signal Box).
func (t *Tunnel) SetPeers(peers []Peer) error { return t.pm.SetPeers(peers) }

// AttachRelay lets this device reach peers through the Signal Box.
func (t *Tunnel) AttachRelay(r Relayer) { t.core.bind.AttachRelay(r) }

// Reflexive discovers this device's public UDP address with a STUN request
// sent from WireGuard's own socket (NET-5).
func (t *Tunnel) Reflexive(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	return t.core.bind.Reflexive(ctx, server)
}

// Paths reports each peer's current connection (direct or relayed).
func (t *Tunnel) Paths() map[[32]byte]PeerStat { return t.pm.Path() }

// WGPort is the UDP port WireGuard is bound to.
func (t *Tunnel) WGPort() int { return t.core.listenPort() }

// Close tears the interface down.
func (t *Tunnel) Close() {
	t.cancel()
	t.core.close()
}
