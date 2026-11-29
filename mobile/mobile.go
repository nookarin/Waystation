// Package mobile is the Rider's networking core packaged for the Android app
// (AND-2). It is built with `gomobile bind`, which restricts the API to simple
// types, so everything crosses the boundary as strings (JSON), ints and errors.
//
// The app owns the VPN interface: Android's VpnService creates the TUN device,
// assigns the mesh address and routes only the mesh range into it. This package
// runs WireGuard, the Signal Box connection and path selection on that device.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/mesh"
	"github.com/nookarin/waystation/internal/rider"
	"github.com/nookarin/waystation/internal/tickets"
)

// Logger receives log lines from the engine.
type Logger interface {
	Log(line string)
}

// SetLocalAddresses tells the engine which addresses this phone has, as a
// comma-separated list of CIDRs such as "192.168.1.20/24,10.0.0.5/8". Go cannot
// list interfaces on recent Android versions, so the app reports them (from
// ConnectivityManager) at start and whenever the network changes.
func SetLocalAddresses(cidrs string) {
	var addrs []net.Addr
	for _, f := range strings.Split(cidrs, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(f))
		if err != nil {
			continue
		}
		addrs = append(addrs, &net.IPNet{
			IP:   net.IP(p.Addr().AsSlice()),
			Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
		})
	}
	localMu.Lock()
	local = addrs
	localMu.Unlock()
}

var (
	localMu sync.Mutex
	local   []net.Addr
)

func init() {
	rider.LocalAddrs = func() ([]net.Addr, error) {
		localMu.Lock()
		defer localMu.Unlock()
		return append([]net.Addr(nil), local...), nil
	}
}

// Enrollment is what the app needs to know about this device, as JSON.
type enrollment struct {
	Name     string `json:"name"`
	Station  string `json:"station"`
	MeshIP   string `json:"mesh_ip"`
	MeshCIDR string `json:"mesh_cidr"`
	MTU      int    `json:"mtu"`
	// Board and CA come from the ticket: the Board's HTTPS address on the mesh
	// and the SHA-256 fingerprint of the Station's CA, which the app pins.
	Board string `json:"board,omitempty"`
	CA    string `json:"ca,omitempty"`
}

const extraFile = "android.json"

// Join redeems a ticket (scanned from a QR code or pasted) and stores the
// enrollment under dir. It returns the enrollment as JSON.
func Join(dir, ticket, deviceName string) (string, error) {
	p, err := tickets.Decode(ticket)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, _, err := rider.Join(ctx, ticket, rider.JoinOptions{Dir: dir, Name: deviceName})
	if err != nil {
		return "", err
	}
	e := enrollment{
		Name: st.Name, Station: st.StationURL, MeshIP: st.MeshIP, MeshCIDR: st.MeshCIDR,
		MTU: mesh.MTU, Board: p.Board, CA: p.CA,
	}
	if err := writeExtra(dir, e); err != nil {
		return "", err
	}
	return toJSON(e), nil
}

// Info returns the stored enrollment as JSON, or an error if the device has not
// joined a station.
func Info(dir string) (string, error) {
	st, _, err := rider.Load(dir)
	if err != nil {
		return "", err
	}
	e := enrollment{Name: st.Name, Station: st.StationURL, MeshIP: st.MeshIP, MeshCIDR: st.MeshCIDR, MTU: mesh.MTU}
	if x, err := readExtra(dir); err == nil {
		e.Board, e.CA = x.Board, x.CA
	}
	return toJSON(e), nil
}

// Leave forgets the enrollment.
func Leave(dir string) error { return rider.Leave(dir) }

// Engine runs the mesh connection on a TUN descriptor from VpnService.
type Engine struct {
	cancel context.CancelFunc
	tun    *mesh.Tunnel
	done   chan struct{}
	log    Logger

	mu     sync.Mutex
	peers  []peerStatus
	state  string
	detail string
}

type peerStatus struct {
	Name   string `json:"name"`
	MeshIP string `json:"mesh_ip"`
}

// Start runs WireGuard on tunFD (which it takes ownership of) and keeps the
// device connected to its Station until Stop. It returns once the tunnel is up;
// connection progress is reported through Status.
func Start(dir string, tunFD int, logger Logger) (*Engine, error) {
	st, keys, err := rider.Load(dir)
	if err != nil {
		return nil, err
	}
	tun, err := mesh.NewTunnelFromFD(tunFD, keys.WGPrivate, st.ListenPort)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{cancel: cancel, tun: tun, done: make(chan struct{}), log: logger, state: "connecting"}

	host := rider.StationHost(st.StationURL)
	c := &rider.Client{State: st, Keys: keys, Dir: dir, Log: func(f string, a ...any) { e.logf(f, a...) }}
	relay := rider.NewRelayManager(c, tun)
	c.ExtraEndpoints = relay.ExtraEndpoints
	go relay.Run(ctx)

	apply := func(nm *control.Netmap) error {
		relay.SetInfo(nm.Relay)
		peers, err := rider.PeersFromNetmap(nm, host, rider.LocalPrefixes())
		if err != nil {
			return err
		}
		if err := tun.SetPeers(peers); err != nil {
			return err
		}
		ps := make([]peerStatus, 0, len(nm.Peers))
		for _, p := range nm.Peers {
			ps = append(ps, peerStatus{Name: p.Name, MeshIP: p.MeshIP})
		}
		e.mu.Lock()
		e.peers, e.state, e.detail = ps, "connected", ""
		e.mu.Unlock()
		e.logf("network map: %d peer(s)", len(nm.Peers))
		return nil
	}
	go func() {
		defer close(e.done)
		err := c.Run(ctx, apply)
		e.mu.Lock()
		switch {
		case errors.Is(err, context.Canceled), err == nil:
			e.state = "stopped"
		default:
			e.state, e.detail = "error", err.Error()
		}
		e.mu.Unlock()
	}()
	return e, nil
}

// Stop disconnects and releases the TUN descriptor.
func (e *Engine) Stop() {
	e.cancel()
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
	}
	e.tun.Close()
}

// Status reports the connection as JSON: {"state", "detail", "peers":[...]}.
// state is "connecting", "connected", "error" or "stopped".
func (e *Engine) Status() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return toJSON(map[string]any{"state": e.state, "detail": e.detail, "peers": e.peers})
}

func (e *Engine) logf(f string, a ...any) {
	if e.log != nil {
		e.log.Log(fmt.Sprintf(f, a...))
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func writeExtra(dir string, e enrollment) error {
	b, _ := json.Marshal(e)
	return os.WriteFile(filepath.Join(dir, extraFile), b, 0o600)
}

func readExtra(dir string) (enrollment, error) {
	var e enrollment
	b, err := os.ReadFile(filepath.Join(dir, extraFile))
	if err != nil {
		return e, err
	}
	return e, json.Unmarshal(b, &e)
}
