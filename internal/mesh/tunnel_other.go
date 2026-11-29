//go:build !linux

package mesh

import (
	"context"
	"errors"
	"net/netip"
)

// ErrUnsupported is returned where the Rider tunnel is not implemented yet.
var ErrUnsupported = errors.New("the Rider tunnel is only implemented on Linux so far (Windows/macOS are planned)")

// Tunnel is a placeholder on platforms without a Rider tunnel yet.
type Tunnel struct{}

// NewTunnel is unsupported on this platform.
func NewTunnel(string, [32]byte, int) (*Tunnel, error) { return nil, ErrUnsupported }

// NewTunnelFromFD is unsupported on this platform.
func NewTunnelFromFD(int, [32]byte, int) (*Tunnel, error) { return nil, ErrUnsupported }

// Name returns "".
func (t *Tunnel) Name() string { return "" }

// Configure is unsupported.
func (t *Tunnel) Configure(netip.Addr, netip.Prefix) error { return ErrUnsupported }

// SetPeers is unsupported.
func (t *Tunnel) SetPeers([]Peer) error { return ErrUnsupported }

// AttachRelay is unsupported.
func (t *Tunnel) AttachRelay(Relayer) {}

// Reflexive is unsupported.
func (t *Tunnel) Reflexive(context.Context, netip.AddrPort) (netip.AddrPort, error) {
	return netip.AddrPort{}, ErrUnsupported
}

// Paths is empty.
func (t *Tunnel) Paths() map[[32]byte]PeerStat { return nil }

// WGPort is 0.
func (t *Tunnel) WGPort() int { return 0 }

// Close is a no-op.
func (t *Tunnel) Close() {}
