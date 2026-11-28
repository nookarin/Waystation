package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

// Rider -> Station messages arrive from the network, possibly from attackers.
// Whatever bytes arrive, parsing and verification must not panic, and nothing
// that is not signed by the device's key may verify.
func FuzzEnvelope(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good, _ := SignEnvelope(priv, "dev", TypeEndpoints, EndpointsReport{Endpoints: []string{"10.0.0.1:1"}}, time.Now())
	seed, _ := json.Marshal(good)
	f.Add(seed)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"device":"x","ts":1,"nonce":"n","type":"ping","payload":null,"sig":""}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var e Envelope
		if json.Unmarshal(data, &e) != nil {
			return
		}
		err := NewVerifier().Check(&e, pub)
		if err == nil {
			// Only the genuine, untouched message may ever verify.
			if e.Device != good.Device || e.Nonce != good.Nonce || e.Type != good.Type || e.Sig != good.Sig {
				t.Fatalf("a forged envelope verified: %+v", e)
			}
		}
		// Payload decoders must tolerate garbage.
		var rep EndpointsReport
		_ = json.Unmarshal(e.Payload, &rep)
		var req EnrollRequest
		_ = json.Unmarshal(e.Payload, &req)
	})
}

func FuzzStationMessage(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good, _ := SignStation(priv, TypeNetmap, "c", 1, Netmap{DeviceID: "d"}, time.Now())
	seed, _ := json.Marshal(good)
	f.Add(seed)
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var m Signed
		if json.Unmarshal(data, &m) != nil {
			return
		}
		if m.Verify(pub) == nil && (m.Seq != good.Seq || m.ConnNonce != good.ConnNonce || m.Type != good.Type) {
			t.Fatalf("a forged station message verified: %+v", m)
		}
	})
}
