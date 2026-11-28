package station_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/rider"
	"github.com/nookarin/waystation/internal/signalbox"
	"github.com/nookarin/waystation/internal/station"
)

func relayEnv(t *testing.T) *env {
	return startWith(t, func(c *station.Config) {
		c.RelayAddr = "127.0.0.1:0"
		c.RelayWS = true
		c.RelayBytesPerSec = 1 << 20
	})
}

type riderKeys struct {
	st   *rider.State
	keys *identity.Keys
}

func loadRider(t *testing.T, dir string) riderKeys {
	t.Helper()
	st, keys, err := rider.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return riderKeys{st, keys}
}

func (e *env) relayWS() string {
	return "ws" + strings.TrimPrefix(e.ctrl, "http") + "/control/v1/relay"
}

func (r riderKeys) dialUDP(t *testing.T, e *env) *signalbox.Client {
	t.Helper()
	c, err := signalbox.DialUDP(context.Background(), e.st.RelayAddr(), r.keys.SignPrivate, r.keys.WGPublic)
	if err != nil {
		t.Fatalf("udp relay: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func (r riderKeys) dialWS(t *testing.T, e *env) *signalbox.Client {
	t.Helper()
	c, err := signalbox.DialWS(context.Background(), e.relayWS(), nil, r.keys.SignPrivate, r.keys.WGPublic)
	if err != nil {
		t.Fatalf("websocket relay: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func gotPacket(c *signalbox.Client, d time.Duration) (signalbox.Packet, bool) {
	select {
	case p := <-c.Packets():
		return p, true
	case <-time.After(d):
		return signalbox.Packet{}, false
	}
}

// REL-1, REL-2, ACL-1, DEV-4 against a real Station with real enrolled devices.
func TestSignalBoxRelaysOnlyBetweenOneUsersDevices(t *testing.T) {
	e := relayEnv(t)
	admin := e.setupAdmin()
	alice, bob := e.newUser(admin, "alice"), e.newUser(admin, "bob")
	laptop := loadRider(t, e.join(alice, "laptop"))
	phoneDir := e.join(alice, "phone")
	phone := loadRider(t, phoneDir)
	bobpc := loadRider(t, e.join(bob, "bobpc"))

	// The netmap tells devices where the relay is.
	w := e.watch(phoneDir)
	nm := w.waitFor(t, "a netmap with relay info", func(n *control.Netmap) bool { return n.Relay != nil })
	if !nm.Relay.WS || nm.Relay.UDPPort == 0 {
		t.Fatalf("relay advertisement incomplete: %+v", nm.Relay)
	}

	// Alice's laptop (UDP) and phone (WebSocket, as behind a Cloudflare Tunnel).
	lc, pc, bc := laptop.dialUDP(t, e), phone.dialWS(t, e), bobpc.dialUDP(t, e)

	if err := lc.Send(pc.ID(), []byte("laptop to phone")); err != nil {
		t.Fatal(err)
	}
	if p, ok := gotPacket(pc, 3*time.Second); !ok || string(p.Payload) != "laptop to phone" || p.Src != lc.ID() {
		t.Fatal("same-user relay across UDP and WebSocket failed")
	}
	pc.Send(lc.ID(), []byte("phone to laptop"))
	if p, ok := gotPacket(lc, 3*time.Second); !ok || string(p.Payload) != "phone to laptop" {
		t.Fatal("reverse relay failed")
	}

	// ACL-1: Bob's device is online on the same relay but unreachable from Alice's, and vice versa.
	lc.Send(bc.ID(), []byte("alice to bob"))
	bc.Send(lc.ID(), []byte("bob to alice"))
	if _, ok := gotPacket(bc, 500*time.Millisecond); ok {
		t.Fatal("alice's packet reached bob (ACL-1 violated)")
	}
	if _, ok := gotPacket(lc, 500*time.Millisecond); ok {
		t.Fatal("bob's packet reached alice (ACL-1 violated)")
	}
	if e.st.Relay().Stats().Denied < 2 {
		t.Fatalf("denials not counted: %+v", e.st.Relay().Stats())
	}

	// DEV-4: revoking the phone drops its relay session at once and it cannot come back.
	alice.mustOK("DELETE", "/api/devices/"+phone.st.DeviceID, nil)
	select {
	case <-pc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("revoked device kept its relay session")
	}
	if _, err := signalbox.DialWS(context.Background(), e.relayWS(), nil, phone.keys.SignPrivate, phone.keys.WGPublic); !errors.Is(err, signalbox.ErrRejected) && err == nil {
		t.Fatal("revoked device reconnected to the relay")
	}
	lc.Send(pc.ID(), []byte("to a revoked device"))
	if _, ok := gotPacket(pc, 300*time.Millisecond); ok {
		t.Fatal("packet delivered to a revoked device")
	}
}

func TestSignalBoxRejectsStrangersAndForgedIdentities(t *testing.T) {
	e := relayEnv(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	laptop := loadRider(t, e.join(alice, "laptop"))

	// A device that was never enrolled.
	var wg [32]byte
	rand.Read(wg[:])
	_, sign, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := signalbox.DialWS(context.Background(), e.relayWS(), nil, sign, wg); err == nil {
		t.Fatal("stranger joined the relay")
	}
	// Claiming Alice's laptop key with a different signing key.
	if _, err := signalbox.DialWS(context.Background(), e.relayWS(), nil, sign, laptop.keys.WGPublic); err == nil {
		t.Fatal("forged identity joined the relay")
	}
	if e.st.Relay().Sessions() != 0 {
		t.Fatal("rejected clients left sessions behind")
	}
	// The real device still can.
	laptop.dialUDP(t, e)
}

// The Station's own key can never be claimed over a socket: it joins in-process only.
func TestStationIdentityCannotBeClaimedOverTheWire(t *testing.T) {
	e := relayEnv(t)
	_, sign, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := signalbox.DialWS(context.Background(), e.relayWS(), nil, sign, e.st.Keys().WGPublic); err == nil {
		t.Fatal("someone claimed the Station's relay identity")
	}
}

func TestRelayAbsentWhenDisabled(t *testing.T) {
	e := start(t) // no relay configured
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	dir := e.join(alice, "laptop")
	nm := e.watch(dir).waitFor(t, "netmap", func(n *control.Netmap) bool { return true })
	if nm.Relay != nil {
		t.Fatalf("relay advertised though disabled: %+v", nm.Relay)
	}
	resp, err := http.Get(e.ctrl + "/control/v1/relay")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("relay route present though disabled: %d", resp.StatusCode)
	}
}
