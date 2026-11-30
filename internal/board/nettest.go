package board

import (
	"context"
	"net/http"
	"time"

	"github.com/nookarin/waystation/internal/devices"
)

// ProbeResult is what the Station learned by testing one device's mesh path.
type ProbeResult struct {
	// Path is "direct", "relayed" (through the Signal Box) or "none".
	Path string `json:"path"`
	// Endpoint is the address WireGuard currently sends to ("" if none).
	Endpoint string `json:"endpoint,omitempty"`
	// LastHandshake is the last WireGuard handshake; nil if there has been none.
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	// Replies and Sent count the probe packets answered out of those sent.
	Sent    int `json:"sent"`
	Replies int `json:"replies"`
	// RTTMillis is the average round trip over the replies (0 when none).
	RTTMillis float64 `json:"rtt_ms"`
}

// Verdict summarises a probe for the UI: "ok", "slow", "degraded" or "unreachable".
func (p *ProbeResult) Verdict() string {
	switch {
	case p.Sent > 0 && p.Replies == 0:
		return "unreachable"
	case p.Replies < p.Sent:
		return "degraded"
	case p.RTTMillis > 300:
		return "slow"
	default:
		return "ok"
	}
}

type nettestView struct {
	*ProbeResult
	Verdict string `json:"verdict"`
	// ControlOnline is whether the device holds its control connection.
	ControlOnline bool `json:"control_online"`
	// Note explains the result in plain words.
	Note string `json:"note"`
}

// handleDeviceTest probes a device's mesh path (the dashboard's "Test network").
func (b *Board) handleDeviceTest(w http.ResponseWriter, r *http.Request, a *authCtx) {
	d := b.ownDevice(w, r, a)
	if d == nil {
		return
	}
	if b.cfg.Probe == nil {
		writeErr(w, http.StatusServiceUnavailable, "network testing is unavailable: the mesh is off on this Station")
		return
	}
	if !b.testLimiter.Allow(a.User.ID) {
		writeErr(w, http.StatusTooManyRequests, "too many network tests; wait a moment")
		return
	}
	online := b.cfg.Control.Online()[d.ID]
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res := b.cfg.Probe(ctx, d)
	if res == nil {
		writeErr(w, http.StatusServiceUnavailable, "network testing is unavailable: the mesh is off on this Station")
		return
	}
	writeJSON(w, http.StatusOK, describeProbe(d, res, online))
}

func describeProbe(d *devices.Device, res *ProbeResult, online bool) nettestView {
	v := nettestView{ProbeResult: res, Verdict: res.Verdict(), ControlOnline: online}
	switch {
	case !online && res.Replies == 0:
		v.Note = "The device is offline: it has no control connection and did not answer. Check that it is on and running Waystation."
	case v.Verdict == "unreachable":
		v.Note = "The device is connected to the Station but did not answer over the mesh. A firewall on the device or on its network may be blocking mesh traffic."
	case v.Verdict == "degraded":
		v.Note = "Some test packets were lost. The connection works but is unreliable."
	case v.Verdict == "slow":
		v.Note = "The connection works but is slow."
	case res.Path == "relayed":
		v.Note = "The connection works, through the Signal Box relay. Direct connections are faster; this happens behind strict NATs."
	default:
		v.Note = "The connection works."
	}
	return v
}
