package tickets

import (
	"strings"
	"testing"
)

// Decode parses text typed or pasted by users and carried over the network.
// It must never panic and must only accept well-formed tickets.
func FuzzDecode(f *testing.F) {
	f.Add(Encode(Payload{Station: "http://192.168.1.10:8081", StationKey: "k", ID: "i", Secret: "s"}))
	f.Add("")
	f.Add("wst1.")
	f.Add("wst1.e30")
	f.Add("wst1.!!!!")
	f.Add("wst1." + strings.Repeat("A", 10000))
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Decode(s)
		if err != nil {
			return
		}
		if p.ID == "" || p.Secret == "" || p.StationKey == "" || p.Station == "" {
			t.Fatalf("accepted an incomplete ticket: %+v", p)
		}
		if !strings.HasPrefix(p.Station, "http://") && !strings.HasPrefix(p.Station, "https://") {
			t.Fatalf("accepted a non-http station: %q", p.Station)
		}
	})
}
