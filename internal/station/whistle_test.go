package station_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nookarin/waystation/internal/rider"
)

func deviceID(t *testing.T, c *client, name string) string {
	t.Helper()
	resp, data := c.raw("GET", "/api/devices", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("devices: %d", resp.StatusCode)
	}
	var list []map[string]any
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		if d["name"] == name {
			return d["id"].(string)
		}
	}
	t.Fatalf("device %q not found in %v", name, list)
	return ""
}

func TestWhistlePermissionsAndMAC(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	bob := e.newUser(admin, "bob")
	e.join(alice, "gaming-pc")
	id := deviceID(t, alice, "gaming-pc")

	// No MAC on file yet (the test Rider may report one; clear it to be sure).
	alice.mustOK("PATCH", "/api/devices/"+id, map[string]any{"mac": ""})
	if code, out := alice.do("POST", "/api/devices/"+id+"/wake", map[string]string{}); code != http.StatusConflict {
		t.Fatalf("wake without MAC: %d %v", code, out)
	}
	// MAC validation (WOL-1: users can edit or add one).
	for _, bad := range []string{"nonsense", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"} {
		if code, _ := alice.do("PATCH", "/api/devices/"+id, map[string]any{"mac": bad}); code != http.StatusBadRequest {
			t.Errorf("MAC %q accepted: %d", bad, code)
		}
	}
	alice.mustOK("PATCH", "/api/devices/"+id, map[string]any{"mac": "02:AA:BB:CC:DD:EE"})
	if code, _ := alice.do("PATCH", "/api/devices/"+id, map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("empty patch: %d", code)
	}

	// WOL-3: only the owner and admins may trigger Whistle.
	if code, _ := bob.do("POST", "/api/devices/"+id+"/wake", map[string]string{}); code != http.StatusNotFound {
		t.Fatalf("another user woke alice's device: %d", code)
	}
	if code, _ := bob.do("PATCH", "/api/devices/"+id, map[string]any{"mac": "02:00:00:00:00:99"}); code != http.StatusNotFound {
		t.Fatalf("another user edited alice's MAC: %d", code)
	}
	anon := e.newClient()
	if code, _ := anon.do("POST", "/api/devices/"+id+"/wake", map[string]string{}); code != http.StatusUnauthorized {
		t.Fatalf("anonymous wake: %d", code)
	}
	// The owner and an admin get past authorization: the packet is sent, or Whistle
	// reports it cannot reach a LAN from this environment (never 404/403).
	for name, c := range map[string]*client{"owner": alice, "admin": admin} {
		code, out := c.do("POST", "/api/devices/"+id+"/wake", map[string]string{})
		if code != http.StatusOK && code != http.StatusServiceUnavailable {
			t.Errorf("%s wake: %d %v", name, code, out)
		}
	}
}

func TestRiderWhistleRequestIsScopedToOwner(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	bob := e.newUser(admin, "bob")
	aDir := e.join(alice, "laptop")
	e.join(alice, "desktop")
	e.join(bob, "bobs-box")

	st, keys, err := rider.Load(aDir)
	if err != nil {
		t.Fatal(err)
	}
	c := &rider.Client{State: st, Keys: keys, Dir: aDir}

	// Another user's device is indistinguishable from one that does not exist.
	if _, err := c.Whistle(context.Background(), "bobs-box"); err == nil || err.Error() != "no device with that name" {
		t.Fatalf("waking another user's device: %v", err)
	}
	if _, err := c.Whistle(context.Background(), "nope"); err == nil || err.Error() != "no device with that name" {
		t.Fatalf("unknown device: %v", err)
	}
	// Alice's own device, with the MAC cleared, reports the missing MAC.
	alice.mustOK("PATCH", "/api/devices/"+deviceID(t, alice, "desktop"), map[string]any{"mac": ""})
	if _, err := c.Whistle(context.Background(), "desktop"); err == nil || err.Error() != "that device has no MAC address on file" {
		t.Fatalf("no MAC: %v", err)
	}
}
