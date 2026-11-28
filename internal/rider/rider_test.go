package rider

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/identity"
)

func TestPickEndpointPrefersSameLAN(t *testing.T) {
	local := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	got := PickEndpoint(local, []string{"203.0.113.9:51821", "192.168.1.50:51821", "10.0.0.5:51821"})
	if got.String() != "192.168.1.50:51821" {
		t.Fatalf("picked %s, want the same-LAN endpoint", got)
	}
	// no shared subnet: fall back to the first valid one
	got = PickEndpoint(local, []string{"garbage", "203.0.113.9:51821", "10.0.0.5:51821"})
	if got.String() != "203.0.113.9:51821" {
		t.Fatalf("fallback picked %s", got)
	}
	if PickEndpoint(local, nil).IsValid() || PickEndpoint(local, []string{"nope"}).IsValid() {
		t.Fatal("must return the zero value when nothing is usable")
	}
}

func TestPeersFromNetmap(t *testing.T) {
	_, stationPub, _ := identity.GenerateWG()
	_, peerPub, _ := identity.GenerateWG()
	nm := &control.Netmap{
		DeviceID: "me", MeshIP: "10.77.0.2", MeshCIDR: "10.77.0.0/16",
		Station: control.StationInfo{WGPublic: identity.B64(stationPub[:]), MeshIP: "10.77.0.1", WGPort: 51820},
		Peers: []control.PeerInfo{
			{Name: "ok", WGPublic: identity.B64(peerPub[:]), MeshIP: "10.77.0.3", Endpoints: []string{"192.168.1.9:51821"}},
			{Name: "badkey", WGPublic: "xx", MeshIP: "10.77.0.4"},
			{Name: "badip", WGPublic: identity.B64(peerPub[:]), MeshIP: "nope"},
		},
	}
	peers, err := PeersFromNetmap(nm, "192.168.1.10", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 {
		t.Fatalf("want station + 1 valid peer, got %d", len(peers))
	}
	st := peers[0]
	if st.AllowedIPs[0].String() != "10.77.0.1/32" || st.Endpoint.String() != "192.168.1.10:51820" || st.Keepalive == 0 {
		t.Fatalf("station peer: %+v", st)
	}
	p := peers[1]
	// A peer may only ever source traffic from its own /32.
	if len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != "10.77.0.3/32" || p.Endpoint.String() != "192.168.1.9:51821" {
		t.Fatalf("peer: %+v", p)
	}

	nm.Station.WGPublic = "bad"
	if _, err := PeersFromNetmap(nm, "192.168.1.10", nil); err == nil {
		t.Fatal("invalid station key accepted")
	}
}

func TestLocalEndpointsExcludesMeshAndLoopback(t *testing.T) {
	for _, ep := range LocalEndpoints(51821, netip.Prefix{}) {
		ap := netip.MustParseAddrPort(ep)
		if ap.Addr().IsLoopback() || ap.Addr().IsLinkLocalUnicast() || ap.Port() != 51821 {
			t.Errorf("unexpected endpoint %s", ep)
		}
	}
	all := LocalEndpoints(1, netip.Prefix{})
	if len(all) > 0 {
		first := netip.MustParseAddrPort(all[0]).Addr()
		for _, ep := range LocalEndpoints(1, netip.PrefixFrom(first, 32)) {
			if netip.MustParseAddrPort(ep).Addr() == first {
				t.Errorf("excluded prefix still reported: %s", ep)
			}
		}
	}
}

func TestDefaultName(t *testing.T) {
	n := DefaultName()
	if len(n) == 0 || len(n) > 63 {
		t.Fatalf("bad default name %q", n)
	}
}

func TestLeaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Load(dir); err == nil {
		t.Fatal("Load must fail before joining")
	}
	keys, _ := identity.New()
	if err := keys.Save(filepath.Join(dir, keysFile)); err != nil {
		t.Fatal(err)
	}
	if err := saveJSON(filepath.Join(dir, stateFile), State{DeviceID: "d", MeshIP: "10.77.0.2"}); err != nil {
		t.Fatal(err)
	}
	st, k2, err := Load(dir)
	if err != nil || st.DeviceID != "d" || string(k2.SignPublic) != string(keys.SignPublic) {
		t.Fatalf("load: %v %+v", err, st)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(dir, keysFile))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("keys file mode %v, want 0600", fi.Mode().Perm())
		}
	}
	if err := Leave(dir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(dir); err == nil {
		t.Fatal("Load must fail after Leave")
	}
}
