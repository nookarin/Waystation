// Package mesh wraps wireguard-go: the Station runs it in userspace on a
// gVisor netstack (no kernel module, no /dev/net/tun, no NET_ADMIN), Riders
// run it on a TUN device. No custom cryptography lives here (4.1.1).
package mesh

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/signalbox"
)

// MTU used inside the mesh.
const MTU = 1420

// Peer is one WireGuard peer.
type Peer struct {
	PublicKey  [32]byte
	AllowedIPs []netip.Prefix
	Endpoint   netip.AddrPort // zero value: learn by roaming
	Keepalive  int            // seconds, 0 = off

	// ViaRelay sends this peer's traffic through the Signal Box as RelayID
	// instead of to Endpoint (REL-1).
	ViaRelay bool
	RelayID  signalbox.ID

	// Candidates are the direct addresses worth trying, best first. The core
	// ignores them; the PathManager uses them to probe and to choose a path.
	Candidates []netip.AddrPort
}

// endpointString is the value for WireGuard's "endpoint=" setting.
func (p Peer) endpointString() string {
	if p.ViaRelay {
		return RelayEndpoint(p.RelayID)
	}
	if p.Endpoint.IsValid() {
		return p.Endpoint.String()
	}
	return ""
}

// core owns a wireguard-go device and applies peer-set changes incrementally,
// so unchanged peers keep their handshakes.
type core struct {
	dev   *device.Device
	bind  *Bind
	mu    sync.Mutex
	peers map[[32]byte]Peer
}

func newCore(t tun.Device, priv [32]byte, listenPort int, logPrefix string) (*core, error) {
	logger := device.NewLogger(device.LogLevelError, logPrefix)
	bind := NewBind()
	dev := device.NewDevice(t, bind, logger)
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", identity.Hex(priv[:]), listenPort)
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure wireguard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring wireguard up: %w", err)
	}
	return &core{dev: dev, bind: bind, peers: map[[32]byte]Peer{}}, nil
}

func samePeer(a, b Peer) bool {
	if a.endpointString() != b.endpointString() || a.Keepalive != b.Keepalive || len(a.AllowedIPs) != len(b.AllowedIPs) {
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
		if ep := p.endpointString(); ep != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", ep)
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

// currentPeer returns the peer as last applied to the device.
func (c *core) currentPeer(key [32]byte) (Peer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.peers[key]
	return p, ok
}

// listenPort reads the UDP port WireGuard actually bound.
func (c *core) listenPort() int {
	text, err := c.dev.IpcGet()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	return 0
}

// setEndpoint changes where one peer's traffic goes without touching its other
// settings (and so without disturbing its handshake state).
func (c *core) setEndpoint(key [32]byte, p Peer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.peers[key]
	if !ok {
		return fmt.Errorf("unknown peer")
	}
	ep := p.endpointString()
	if ep == "" {
		return fmt.Errorf("no endpoint")
	}
	if err := c.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\n", identity.Hex(key[:]), ep)); err != nil {
		return err
	}
	cur.Endpoint, cur.ViaRelay, cur.RelayID = p.Endpoint, p.ViaRelay, p.RelayID
	c.peers[key] = cur
	return nil
}

// PeerStat is what WireGuard reports about one peer.
type PeerStat struct {
	Endpoint      string    // "ip:port" or "relay:<id>"
	LastHandshake time.Time // zero if none yet
	RxBytes       uint64
	TxBytes       uint64
}

// Relayed reports whether the peer's current path is the Signal Box.
func (s PeerStat) Relayed() bool { return strings.HasPrefix(s.Endpoint, relayPrefix) }

// stats reads every peer's state from WireGuard.
func (c *core) stats() (map[[32]byte]PeerStat, error) {
	text, err := c.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	out := map[[32]byte]PeerStat{}
	var cur [32]byte
	have := false
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if k == "public_key" {
			// The UAPI reports keys as hex (identity.DecodeKey32 reads base64).
			raw, err := hex.DecodeString(v)
			have = err == nil && len(raw) == 32
			if have {
				copy(cur[:], raw)
				out[cur] = PeerStat{}
			}
			continue
		}
		if !have {
			continue
		}
		st := out[cur]
		switch k {
		case "endpoint":
			st.Endpoint = v
		case "last_handshake_time_sec":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				st.LastHandshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			st.RxBytes, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			st.TxBytes, _ = strconv.ParseUint(v, 10, 64)
		}
		out[cur] = st
	}
	return out, nil
}
