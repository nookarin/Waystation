package devices_test

import (
	"errors"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/routes"
)

func TestKeysExpireByDefaultAfter180Days(t *testing.T) {
	e := setup(t)
	d := e.enroll(t, "alice", "laptop")
	if d.KeyExpiresAt == nil {
		t.Fatal("new devices must have an expiry by default (DEV-5)")
	}
	want := time.Now().Add(180 * 24 * time.Hour)
	if diff := d.KeyExpiresAt.Sub(want); diff < -time.Minute || diff > time.Minute {
		t.Fatalf("expiry = %v, want about %v", d.KeyExpiresAt, want)
	}
	if d.Expired(time.Now()) || !d.Usable(time.Now()) {
		t.Fatal("a fresh device must be usable")
	}
	if !d.Expired(time.Now().Add(181*24*time.Hour)) || d.Usable(time.Now().Add(181*24*time.Hour)) {
		t.Fatal("a device must expire after its lifetime")
	}
}

func TestLifetimeIsConfigurableAndCanBeOff(t *testing.T) {
	e := setup(t)
	e.dev.SetKeyLifetime(30 * 24 * time.Hour)
	d := e.enroll(t, "alice", "short")
	if diff := time.Until(*d.KeyExpiresAt) - 30*24*time.Hour; diff < -time.Minute || diff > time.Minute {
		t.Fatalf("configured lifetime ignored: %v", d.KeyExpiresAt)
	}
	e.dev.SetKeyLifetime(0)
	d = e.enroll(t, "alice", "forever")
	if d.KeyExpiresAt != nil {
		t.Fatalf("lifetime 0 must mean no expiry, got %v", d.KeyExpiresAt)
	}
}

// An expired device drops out of everything that decides who may reach whom,
// but its owner can still see it (to renew it).
func TestExpiredDeviceLeavesTheMeshButOwnerStillSeesIt(t *testing.T) {
	e := setup(t)
	e.dev.SetKeyLifetime(300 * time.Millisecond)
	a1 := e.enroll(t, "alice", "a1")
	a2 := e.enroll(t, "alice", "a2")
	time.Sleep(450 * time.Millisecond)

	active, err := e.dev.ListActive(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 0 {
		t.Fatalf("expired devices still active: %d", len(active))
	}
	own, _ := e.dev.ListByUser(e.ctx, e.user["alice"])
	if len(own) != 2 {
		t.Fatalf("the owner must still see expired devices, got %d", len(own))
	}
	got, _ := e.dev.Get(e.ctx, a1.ID)
	if !got.Expired(time.Now()) {
		t.Fatal("device should report expired")
	}
	if peers := routes.VisiblePeers(got, own); len(peers) != 0 {
		t.Fatalf("an expired device must not see peers: %v", peers)
	}
	_ = a2
}

func TestRenewRestoresAnExpiredDevice(t *testing.T) {
	e := setup(t)
	e.dev.SetKeyLifetime(300 * time.Millisecond)
	d := e.enroll(t, "alice", "laptop")
	time.Sleep(450 * time.Millisecond)

	e.dev.SetKeyLifetime(time.Hour)
	if err := e.dev.Renew(e.ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := e.dev.Get(e.ctx, d.ID)
	if got.Expired(time.Now()) || got.KeyExpiresAt == nil || time.Until(*got.KeyExpiresAt) < 50*time.Minute {
		t.Fatalf("renewal did not give a fresh lifetime: %v", got.KeyExpiresAt)
	}
	if active, _ := e.dev.ListActive(e.ctx); len(active) != 1 {
		t.Fatal("a renewed device must be active again")
	}
}

func TestRenewRefusesRevokedAndUnknownDevices(t *testing.T) {
	e := setup(t)
	d := e.enroll(t, "alice", "laptop")
	if err := e.dev.Revoke(e.ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.dev.Renew(e.ctx, d.ID); !errors.Is(err, devices.ErrNotFound) {
		t.Fatalf("renewing a revoked device: %v (revocation must stay final)", err)
	}
	if err := e.dev.Renew(e.ctx, "no-such-device"); !errors.Is(err, devices.ErrNotFound) {
		t.Fatalf("renewing an unknown device: %v", err)
	}
	if err := e.dev.SetKeyExpiry(e.ctx, d.ID, false); !errors.Is(err, devices.ErrNotFound) {
		t.Fatalf("disabling expiry on a revoked device: %v", err)
	}
}

func TestAdminCanSwitchExpiryOffAndOnPerDevice(t *testing.T) {
	e := setup(t)
	d := e.enroll(t, "alice", "server")
	if err := e.dev.SetKeyExpiry(e.ctx, d.ID, false); err != nil {
		t.Fatal(err)
	}
	got, _ := e.dev.Get(e.ctx, d.ID)
	if got.KeyExpiresAt != nil || got.Expired(time.Now().Add(100*365*24*time.Hour)) {
		t.Fatal("a device with expiry off must never expire")
	}
	if err := e.dev.SetKeyExpiry(e.ctx, d.ID, true); err != nil {
		t.Fatal(err)
	}
	got, _ = e.dev.Get(e.ctx, d.ID)
	if got.KeyExpiresAt == nil {
		t.Fatal("switching expiry back on must set a new expiry")
	}
}
