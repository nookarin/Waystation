package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestEnvelopeSignVerify(t *testing.T) {
	pub, priv := keypair(t)
	v := NewVerifier()
	e, err := SignEnvelope(priv, "dev1", TypePing, map[string]int{"a": 1}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Check(e, pub); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
}

func TestEnvelopeRejectsUnsignedAndWrongKey(t *testing.T) {
	pub, priv := keypair(t)
	otherPub, _ := keypair(t)
	v := NewVerifier()

	e, _ := SignEnvelope(priv, "dev1", TypePing, struct{}{}, time.Now())
	if err := v.Check(e, otherPub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	unsigned := *e
	unsigned.Sig = ""
	if err := v.Check(&unsigned, pub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("unsigned: %v", err)
	}
	garbage := *e
	garbage.Sig = "!!!not base64!!!"
	if err := v.Check(&garbage, pub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("garbage sig: %v", err)
	}
	if err := v.Check(e, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("nil key: %v", err)
	}
}

func TestEnvelopeTamperingBreaksSignature(t *testing.T) {
	pub, priv := keypair(t)
	base, _ := SignEnvelope(priv, "dev1", TypeEndpoints, EndpointsReport{Endpoints: []string{"10.0.0.1:1"}}, time.Now())
	mut := map[string]func(e *Envelope){
		"device":  func(e *Envelope) { e.Device = "dev2" },
		"type":    func(e *Envelope) { e.Type = TypePing },
		"payload": func(e *Envelope) { e.Payload = json.RawMessage(`{"endpoints":["6.6.6.6:1"]}`) },
		"ts":      func(e *Envelope) { e.TS++ },
		"nonce":   func(e *Envelope) { e.Nonce = "other" },
	}
	for name, f := range mut {
		e := *base
		f(&e)
		if err := NewVerifier().Check(&e, pub); !errors.Is(err, ErrBadSignature) {
			t.Errorf("tampered %s accepted: %v", name, err)
		}
	}
}

func TestEnvelopeReplayAndStale(t *testing.T) {
	pub, priv := keypair(t)
	v := NewVerifier()
	e, _ := SignEnvelope(priv, "dev1", TypePing, struct{}{}, time.Now())
	if err := v.Check(e, pub); err != nil {
		t.Fatal(err)
	}
	if err := v.Check(e, pub); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	old, _ := SignEnvelope(priv, "dev1", TypePing, struct{}{}, time.Now().Add(-MaxSkew-time.Minute))
	if err := v.Check(old, pub); !errors.Is(err, ErrStale) {
		t.Fatalf("stale: %v", err)
	}
	future, _ := SignEnvelope(priv, "dev1", TypePing, struct{}{}, time.Now().Add(MaxSkew+time.Minute))
	if err := v.Check(future, pub); !errors.Is(err, ErrStale) {
		t.Fatalf("future: %v", err)
	}
}

func TestFailedVerificationDoesNotBurnNonce(t *testing.T) {
	pub, priv := keypair(t)
	v := NewVerifier()
	good, _ := SignEnvelope(priv, "dev1", TypePing, struct{}{}, time.Now())
	forged := *good
	forged.Sig = ""
	// An attacker who sees the nonce in flight cannot pre-burn it with a forgery.
	if err := v.Check(&forged, pub); err == nil {
		t.Fatal("forgery accepted")
	}
	if err := v.Check(good, pub); err != nil {
		t.Fatalf("legit message rejected after forgery attempt: %v", err)
	}
}

func TestStationMessageSignVerify(t *testing.T) {
	pub, priv := keypair(t)
	m, err := SignStation(priv, TypeNetmap, "conn1", 7, Netmap{DeviceID: "d"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(pub); err != nil {
		t.Fatalf("valid: %v", err)
	}
	otherPub, _ := keypair(t)
	if err := m.Verify(otherPub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("impostor station accepted: %v", err)
	}
	// Seq, connection binding and payload are all covered by the signature.
	for name, f := range map[string]func(m *Signed){
		"seq":     func(m *Signed) { m.Seq = 8 },
		"conn":    func(m *Signed) { m.ConnNonce = "conn2" },
		"payload": func(m *Signed) { m.Payload = json.RawMessage(`{"device_id":"evil"}`) },
		"type":    func(m *Signed) { m.Type = TypeEnrolled },
	} {
		c := *m
		f(&c)
		if err := c.Verify(pub); !errors.Is(err, ErrBadSignature) {
			t.Errorf("tampered %s accepted", name)
		}
	}
}

func TestEnvelopeAndStationSignaturesAreNotInterchangeable(t *testing.T) {
	// A Rider signature must never validate as a Station message (domain separation).
	pub, priv := keypair(t)
	e, _ := SignEnvelope(priv, "dev", TypeNetmap, Netmap{}, time.Now())
	m := &Signed{Type: e.Type, ConnNonce: e.Nonce, Seq: 1, TS: e.TS, Payload: e.Payload, Sig: e.Sig}
	if err := m.Verify(pub); err == nil {
		t.Fatal("rider signature accepted as station signature")
	}
}
