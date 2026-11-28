package station_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nookarin/waystation/internal/station"
)

// The dashboard is told when expiry is off, and the endpoints refuse with a
// clear conflict instead of reporting success for a no-op.
func TestExpiryOffIsReportedAndRefused(t *testing.T) {
	e := startWith(t, func(c *station.Config) { c.DeviceKeyLifetime = -1 })
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	e.join(alice, "laptop")
	id := deviceID(t, alice, "laptop")

	state := alice.mustOK("GET", "/api/state", nil)
	if on, _ := state["key_expiry"].(bool); on {
		t.Fatalf("state says expiry is on: %v", state["key_expiry"])
	}
	if code, out := alice.do("POST", "/api/devices/"+id+"/renew", map[string]string{}); code != http.StatusConflict {
		t.Fatalf("renew with expiry off: %d %v", code, out)
	}
	if code, out := admin.do("PUT", "/api/devices/"+id+"/key-expiry", map[string]bool{"enabled": true}); code != http.StatusConflict {
		t.Fatalf("turning expiry on with expiry off: %d %v", code, out)
	}
	// A device on a Station with expiry off has no expiry date at all.
	_, data := alice.raw("GET", "/api/devices", nil, nil)
	if want := `"key_expires_at":null`; !strings.Contains(string(data), want) {
		t.Fatalf("device list should carry %s: %s", want, data)
	}
}
