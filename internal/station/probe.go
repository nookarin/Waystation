package station

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/nookarin/waystation/internal/board"
	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/identity"
)

const (
	probePort     = 9 // the discard port; nothing listens, so a live device refuses at once
	probeAttempts = 4
	probeTimeout  = 2 * time.Second
)

// probeDevice tests the mesh path to one device for the dashboard. It sends a
// few TCP connection attempts to a closed port on the device's mesh address:
// a refusal or an accepted connection proves the packet crossed the mesh and
// came back, and the time it took is the round trip. It returns nil when the
// mesh is off.
func (s *Station) probeDevice(ctx context.Context, d *devices.Device) *board.ProbeResult {
	m := s.mesh
	if m == nil {
		return nil
	}
	res := &board.ProbeResult{Path: "none"}
	if key, err := identity.DecodeKey32(d.WGPublic); err == nil {
		if st, ok := m.Paths()[key]; ok {
			res.Endpoint = st.Endpoint
			if !st.LastHandshake.IsZero() {
				t := st.LastHandshake
				res.LastHandshake = &t
				res.Path = "direct"
				if st.Relayed() {
					res.Path = "relayed"
				}
			}
		}
	}
	ip, err := netip.ParseAddr(d.MeshIP)
	if err != nil {
		return res
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(probePort))
	var total time.Duration
	for i := 0; i < probeAttempts && ctx.Err() == nil; i++ {
		res.Sent++
		actx, cancel := context.WithTimeout(ctx, probeTimeout)
		start := time.Now()
		c, err := m.DialContext(actx, "tcp", addr)
		rtt := time.Since(start)
		cancel()
		if err == nil {
			c.Close()
		}
		if err == nil || strings.Contains(err.Error(), "refused") {
			res.Replies++
			total += rtt
		}
	}
	if res.Replies > 0 {
		res.RTTMillis = float64(total.Microseconds()) / float64(res.Replies) / 1000
		if res.Path == "none" {
			res.Path = "direct" // it answered, so a path exists even before the first handshake is reported
		}
	}
	return res
}
