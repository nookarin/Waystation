//go:build linux

package mesh

import (
	"fmt"
	"net/netip"
	"os/exec"

	"golang.zx2c4.com/wireguard/tun"
)

// Tunnel is a Rider's WireGuard interface backed by a kernel TUN device.
// Creating it needs root (or CAP_NET_ADMIN).
type Tunnel struct {
	core *core
	name string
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
	return &Tunnel{core: c, name: name}, nil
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

// SetPeers replaces the peer set.
func (t *Tunnel) SetPeers(peers []Peer) error { return t.core.apply(peers) }

// Close tears the interface down.
func (t *Tunnel) Close() { t.core.close() }
