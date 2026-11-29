package station

import "testing"

func TestBoardTLSURL(t *testing.T) {
	cases := []struct {
		on        bool
		addr, ip  string
		want, why string
	}{
		{true, ":8443", "100.64.0.1", "https://100.64.0.1:8443", "port only"},
		{true, "0.0.0.0:9443", "100.64.0.1", "https://100.64.0.1:9443", "host is replaced by the mesh address"},
		{false, ":8443", "100.64.0.1", "", "HTTPS off"},
		{true, ":8443", "", "", "no station address"},
		{true, "garbage", "100.64.0.1", "", "unparseable address"},
	}
	for _, c := range cases {
		if got := boardTLSURL(c.on, c.addr, c.ip); got != c.want {
			t.Errorf("%s: got %q, want %q", c.why, got, c.want)
		}
	}
}

func TestTLSPort(t *testing.T) {
	for in, want := range map[string]int{":8443": 8443, "0.0.0.0:9443": 9443, ":0": 0, "": 0, "x": 0, ":99999": 0} {
		if got := tlsPort(in); got != want {
			t.Errorf("tlsPort(%q) = %d, want %d", in, got, want)
		}
	}
}
