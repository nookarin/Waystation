package devices_test

import (
	"net/netip"
	"testing"

	"github.com/nookarin/waystation/internal/devices"
)

// Endpoints and names come straight from Rider requests.
func FuzzValidateEndpoints(f *testing.F) {
	f.Add("192.168.1.5:51821")
	f.Add("")
	f.Add("[::1]:80")
	f.Add("0.0.0.0:1")
	f.Add("224.0.0.1:1")
	f.Add("a:b:c")
	f.Fuzz(func(t *testing.T, s string) {
		out, err := devices.ValidateEndpoints([]string{s})
		if err != nil {
			return
		}
		ap, perr := netip.ParseAddrPort(out[0])
		if perr != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			t.Fatalf("accepted unusable endpoint %q -> %q", s, out[0])
		}
	})
}

func FuzzNormalizeName(f *testing.F) {
	for _, s := range []string{"laptop", "My PC", "", "../../etc", "a-b", "-a", "a\x00b", "ünï"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := devices.NormalizeName(s)
		if err != nil {
			return
		}
		if len(n) == 0 || len(n) > 63 {
			t.Fatalf("bad length for %q", n)
		}
		for _, r := range n {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				t.Fatalf("name %q contains %q", n, r)
			}
		}
		if n[0] == '-' || n[len(n)-1] == '-' {
			t.Fatalf("name %q starts or ends with a dash", n)
		}
	})
}
