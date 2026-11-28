package station_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/rider"
	"github.com/nookarin/waystation/internal/signalbox"
	"github.com/nookarin/waystation/internal/station"
)

// DEV-5 end to end: keys expire, the device is cut off everywhere, the owner
// renews it in the Departures Board, and it comes back without re-joining.
func TestDeviceKeyExpiryAndRenewal(t *testing.T) {
	e := startWith(t, func(c *station.Config) {
		c.RelayAddr = "127.0.0.1:0"
		c.RelayWS = true
		c.DeviceKeyLifetime = 3 * time.Second
		c.ExpirySweep = 100 * time.Millisecond
	})
	admin := e.setupAdmin()
	alice, bob := e.newUser(admin, "alice"), e.newUser(admin, "bob")
	dir := e.join(alice, "laptop")
	r := loadRider(t, dir)
	id := r.st.DeviceID

	relay := r.dialUDP(t, e) // works while the keys are valid

	// The device list shows when the keys expire.
	if _, data := alice.raw("GET", "/api/devices", nil, nil); !strings.Contains(string(data), `"key_expires_at":"`) {
		t.Fatalf("device list has no key_expires_at: %s", data)
	}

	// Expiry cuts the device off from the relay...
	select {
	case <-relay.Done():
	case <-time.After(8 * time.Second):
		t.Fatal("an expired device kept its relay session")
	}
	// ...and from the control channel, with a message that says what to do.
	c := &rider.Client{State: r.st, Keys: r.keys, Dir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.ConnectOnce(ctx, func(*control.Netmap) error { return nil }); !errors.Is(err, rider.ErrKeyExpired) {
		t.Fatalf("expired device on the control channel: %v, want ErrKeyExpired", err)
	}
	if _, err := dialRelay(r, e); err == nil {
		t.Fatal("expired device rejoined the relay")
	}

	// Only the owner (or an admin) can renew; nobody else can touch the device.
	if code, _ := bob.do("POST", "/api/devices/"+id+"/renew", map[string]string{}); code != http.StatusNotFound {
		t.Fatalf("another user renewed alice's device: %d", code)
	}
	if code, _ := e.newClient().do("POST", "/api/devices/"+id+"/renew", map[string]string{}); code != http.StatusUnauthorized {
		t.Fatalf("anonymous renew: %d", code)
	}
	out := alice.mustOK("POST", "/api/devices/"+id+"/renew", map[string]string{})
	if out["key_expires_at"] == nil {
		t.Fatalf("renewal returned no new expiry: %v", out)
	}

	// The device is back without re-joining.
	if _, err := dialRelay(r, e); err != nil {
		t.Fatalf("renewed device cannot use the relay: %v", err)
	}
	w := e.watch(dir)
	w.waitFor(t, "a netmap after renewal", func(*control.Netmap) bool { return true })
}

func TestOnlyAdminsCanSwitchExpiryOff(t *testing.T) {
	e := startWith(t, func(c *station.Config) { c.DeviceKeyLifetime = time.Hour })
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	e.join(alice, "server")
	id := deviceID(t, alice, "server")

	if code, _ := alice.do("PUT", "/api/devices/"+id+"/key-expiry", map[string]bool{"enabled": false}); code != http.StatusForbidden {
		t.Fatalf("a non-admin switched expiry off: %d", code)
	}
	if code, _ := admin.do("PUT", "/api/devices/"+id+"/key-expiry", map[string]string{"x": "y"}); code != http.StatusBadRequest {
		t.Fatalf("missing field accepted: %d", code)
	}
	out := admin.mustOK("PUT", "/api/devices/"+id+"/key-expiry", map[string]bool{"enabled": false})
	if out["key_expires_at"] != nil {
		t.Fatalf("expiry still set after switching it off: %v", out["key_expires_at"])
	}
	out = admin.mustOK("PUT", "/api/devices/"+id+"/key-expiry", map[string]bool{"enabled": true})
	if out["key_expires_at"] == nil {
		t.Fatal("switching expiry back on set nothing")
	}
}

// dialRelay is dialUDP that reports failure instead of failing the test.
func dialRelay(r riderKeys, e *env) (*signalbox.Client, error) {
	return signalbox.DialUDP(context.Background(), e.st.RelayAddr(), r.keys.SignPrivate, r.keys.WGPublic)
}
