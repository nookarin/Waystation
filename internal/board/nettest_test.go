package board

import (
	"strings"
	"testing"

	"github.com/nookarin/waystation/internal/devices"
)

func TestProbeVerdict(t *testing.T) {
	for name, tc := range map[string]struct {
		res  ProbeResult
		want string
	}{
		"all answered":  {ProbeResult{Sent: 4, Replies: 4, RTTMillis: 20}, "ok"},
		"none answered": {ProbeResult{Sent: 4, Replies: 0}, "unreachable"},
		"some lost":     {ProbeResult{Sent: 4, Replies: 2, RTTMillis: 20}, "degraded"},
		"slow":          {ProbeResult{Sent: 4, Replies: 4, RTTMillis: 450}, "slow"},
	} {
		if got := tc.res.Verdict(); got != tc.want {
			t.Errorf("%s: verdict %q, want %q", name, got, tc.want)
		}
	}
}

func TestDescribeProbe(t *testing.T) {
	d := &devices.Device{}
	off := describeProbe(d, &ProbeResult{Path: "none", Sent: 4}, false)
	if off.Verdict != "unreachable" || !strings.Contains(off.Note, "offline") {
		t.Fatalf("offline device: %+v", off)
	}
	blocked := describeProbe(d, &ProbeResult{Path: "direct", Sent: 4}, true)
	if !strings.Contains(blocked.Note, "firewall") {
		t.Fatalf("online but silent device should point at a firewall: %q", blocked.Note)
	}
	relayed := describeProbe(d, &ProbeResult{Path: "relayed", Sent: 4, Replies: 4, RTTMillis: 30}, true)
	if relayed.Verdict != "ok" || !strings.Contains(relayed.Note, "relay") {
		t.Fatalf("relayed device: %+v", relayed)
	}
}
