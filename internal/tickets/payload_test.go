package tickets

import (
	"strings"
	"testing"
)

const goodFP = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

func base() Payload {
	return Payload{Station: "http://192.168.1.5:18081", StationKey: "a2V5", ID: "id", Secret: "secret"}
}

func TestDecodeAcceptsATicketWithAndWithoutTheBoardPin(t *testing.T) {
	if _, err := Decode(Encode(base())); err != nil {
		t.Fatalf("plain ticket: %v", err)
	}
	p := base()
	p.CA, p.Board = goodFP, "https://10.77.0.1:8443"
	got, err := Decode(Encode(p))
	if err != nil || got.CA != goodFP || got.Board != "https://10.77.0.1:8443" {
		t.Fatalf("pinned ticket: %+v, %v", got, err)
	}
}

// The Android app opens the Board address and trusts the CA fingerprint from the
// ticket, so a ticket may not smuggle in anything else.
func TestDecodeRejectsBadBoardPins(t *testing.T) {
	cases := map[string]func(*Payload){
		"ca without board":       func(p *Payload) { p.CA = goodFP },
		"board without ca":       func(p *Payload) { p.Board = "https://10.77.0.1:8443" },
		"plain http board":       func(p *Payload) { p.CA, p.Board = goodFP, "http://10.77.0.1:8443" },
		"hostname board":         func(p *Payload) { p.CA, p.Board = goodFP, "https://evil.example:8443" },
		"credentials in board":   func(p *Payload) { p.CA, p.Board = goodFP, "https://u:p@10.77.0.1:8443" },
		"short fingerprint":      func(p *Payload) { p.CA, p.Board = "AA:BB", "https://10.77.0.1:8443" },
		"lower-case fingerprint": func(p *Payload) { p.CA, p.Board = strings.ToLower(goodFP), "https://10.77.0.1:8443" },
	}
	for name, mod := range cases {
		p := base()
		mod(&p)
		if _, err := Decode(Encode(p)); err == nil {
			t.Errorf("%s: ticket was accepted", name)
		}
	}
}
