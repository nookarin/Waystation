//go:build !linux

package mesh

import (
	"errors"
	"net/netip"
)

// ErrUnsupported is returned where the Rider tunnel is not implemented yet.
var ErrUnsupported = errors.New("the Rider tunnel is only implemented on Linux so far (Windows/macOS are planned)")

// Tunnel is a placeholder on platforms without a Rider tunnel yet.
type Tunnel struct{}

// NewTunnel is unsupported on this platform.
func NewTunnel(string, [32]byte, int) (*Tunnel, error) { return nil, ErrUnsupported }

// Name returns "".
func (t *Tunnel) Name() string { return "" }

// Configure is unsupported.
func (t *Tunnel) Configure(netip.Addr, netip.Prefix) error { return ErrUnsupported }

// SetPeers is unsupported.
func (t *Tunnel) SetPeers([]Peer) error { return ErrUnsupported }

// Close is a no-op.
func (t *Tunnel) Close() {}
