package mobile

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/nookarin/waystation/internal/rider"
)

func TestSetLocalAddressesFeedsTheRider(t *testing.T) {
	SetLocalAddresses("192.168.1.20/24, 10.0.0.5/8, not-an-address, fe80::1/64")
	got := rider.LocalPrefixes()
	want := map[netip.Prefix]bool{
		netip.MustParsePrefix("192.168.1.0/24"): true,
		netip.MustParsePrefix("10.0.0.0/8"):     true,
	}
	if len(got) != len(want) {
		t.Fatalf("prefixes = %v, want the two IPv4 ones", got)
	}
	for _, p := range got {
		if !want[p] {
			t.Fatalf("unexpected prefix %v", p)
		}
	}
	eps := rider.LocalEndpoints(51821, netip.MustParsePrefix("10.0.0.0/8"))
	if len(eps) != 1 || eps[0] != "192.168.1.20:51821" {
		t.Fatalf("endpoints = %v, want only the 192.168.1.20 address (mesh range excluded)", eps)
	}
	SetLocalAddresses("")
	if got := rider.LocalPrefixes(); len(got) != 0 {
		t.Fatalf("after clearing, prefixes = %v", got)
	}
}

func TestInfoWithoutEnrollmentFails(t *testing.T) {
	if _, err := Info(t.TempDir()); err == nil {
		t.Fatal("Info on an empty directory should say the device has not joined")
	}
}

func TestStatusIsValidJSONBeforeConnecting(t *testing.T) {
	e := &Engine{state: "connecting"}
	var v struct {
		State string `json:"state"`
		Peers []any  `json:"peers"`
	}
	if err := json.Unmarshal([]byte(e.Status()), &v); err != nil || v.State != "connecting" {
		t.Fatalf("status = %q (%v)", e.Status(), err)
	}
}
