package devices_test

import (
	"errors"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/devices"
)

// With expiry switched off for the whole Station, stored expiry dates are not
// enforced, but they are not lost either: switching it back on enforces them again.
func TestStationWideExpiryOffIgnoresStoredDatesWithoutLosingThem(t *testing.T) {
	e := setup(t)
	e.dev.SetKeyLifetime(300 * time.Millisecond)
	d := e.enroll(t, "alice", "laptop")
	time.Sleep(450 * time.Millisecond)
	if active, _ := e.dev.ListActive(e.ctx); len(active) != 0 {
		t.Fatal("precondition: the device should have expired")
	}

	e.dev.SetKeyLifetime(0) // operator turns expiry off Station-wide
	active, _ := e.dev.ListActive(e.ctx)
	if len(active) != 1 {
		t.Fatalf("expiry is off, but %d devices are active (want 1)", len(active))
	}
	got, _ := e.dev.Get(e.ctx, d.ID)
	if got.KeyExpiresAt != nil || got.Expired(time.Now()) {
		t.Fatalf("a device reports expired although expiry is off: %v", got.KeyExpiresAt)
	}

	e.dev.SetKeyLifetime(time.Hour) // ...and back on: the stored date applies again
	if active, _ := e.dev.ListActive(e.ctx); len(active) != 0 {
		t.Fatal("the stored expiry was lost while expiry was switched off")
	}
}

// Renew and the admin switch must say so, not silently write "never expires".
func TestRenewAndExpirySwitchRefuseWhenExpiryIsOff(t *testing.T) {
	e := setup(t)
	d := e.enroll(t, "alice", "laptop")
	e.dev.SetKeyLifetime(0)
	if err := e.dev.Renew(e.ctx, d.ID); !errors.Is(err, devices.ErrExpiryDisabled) {
		t.Fatalf("Renew with expiry off: %v", err)
	}
	if err := e.dev.SetKeyExpiry(e.ctx, d.ID, true); !errors.Is(err, devices.ErrExpiryDisabled) {
		t.Fatalf("turning expiry on with expiry off: %v", err)
	}
	// The device's stored date was not clobbered by the refused calls.
	e.dev.SetKeyLifetime(time.Hour)
	got, _ := e.dev.Get(e.ctx, d.ID)
	if got.KeyExpiresAt == nil {
		t.Fatal("a refused Renew silently exempted the device from expiry")
	}
}
