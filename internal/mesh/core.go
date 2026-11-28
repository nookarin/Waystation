// Package mesh wraps wireguard-go: the Station runs it in userspace on a
// gVisor netstack (no kernel module, no /dev/net/tun, no NET_ADMIN), Riders
// run it on a TUN device. No custom cryptography lives here (4.1.1).
package mesh

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/nookarin/waystation/internal/identity"
)

// MTU used inside the mesh.
const MTU = 1420

// Peer is one WireGuard peer.
type Peer struct {
	PublicKey  [32]byte
	AllowedIPs []netip.Prefix
	Endpoint   netip.AddrPort // zero value: learn by roaming
	Keepalive  int            // seconds, 0 = off
}

// core owns a wireguard-go device and applies peer-set changes incrementally,
// so unchanged peers keep their handshakes.
type core struct {
	dev   *device.Device
	mu    sync.Mutex
	peers map[[32]byte]Peer
}

func newCore(t tun.Device, priv [32]byte, listenPort int, logPrefix string) (*core, error) {
	logger := device.NewLogger(device.LogLevelError, logPrefix)
	dev := device.NewDevice(t, conn.NewDefaultBind(), logger)
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", identity.Hex(priv[:]), listenPort)
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure wireguard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring wireguard up: %w", err)
	}
	return &core{dev: dev, peers: map[[32]byte]Peer{}}, nil
}

func samePeer(a, b Peer) bool {
	if a.Endpoint != b.Endpoint || a.Keepalive != b.Keepalive || len(a.AllowedIPs) != len(b.AllowedIPs) {
		return false
	}
	for i := range a.AllowedIPs {
		if a.AllowedIPs[i] != b.AllowedIPs[i] {
			return false
		}
	}
	return true
}

// apply makes the device's peer set equal to peers.
func (c *core) apply(peers []Peer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := make(map[[32]byte]Peer, len(peers))
	for _, p := range peers {
		next[p.PublicKey] = p
	}
	var b strings.Builder
	for key := range c.peers {
		if _, keep := next[key]; !keep {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", identity.Hex(key[:]))
		}
	}
	for key, p := range next {
		if old, ok := c.peers[key]; ok && samePeer(old, p) {
			continue
		}
		fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\n", identity.Hex(key[:]))
		for _, ip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
		}
		if p.Endpoint.IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
	}
	if b.Len() == 0 {
		return nil
	}
	if err := c.dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("apply peers: %w", err)
	}
	c.peers = next
	return nil
}

func (c *core) close() { c.dev.Close() }
