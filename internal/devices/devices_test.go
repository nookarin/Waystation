package devices_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/accounts"
	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/routes"
	"github.com/nookarin/waystation/internal/store"
	"github.com/nookarin/waystation/internal/tickets"
)

type env struct {
	st   *store.Store
	acc  *accounts.Service
	tk   *tickets.Service
	dev  *devices.Service
	ctx  context.Context
	user map[string]string // name -> id
}

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	acc, err := accounts.NewService(st.DB, st)
	if err != nil {
		t.Fatal(err)
	}
	tk := tickets.NewService(st.DB)
	dev, err := devices.NewService(st.DB, tk, "10.77.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{st: st, acc: acc, tk: tk, dev: dev, ctx: context.Background(), user: map[string]string{}}
	adm, err := acc.Setup(e.ctx, "admin", "a long admin password")
	if err != nil {
		t.Fatal(err)
	}
	e.user["admin"] = adm.ID
	acc.SetRegistrationMode(e.ctx, accounts.RegOpen)
	for _, n := range []string{"alice", "bob"} {
		u, err := acc.Register(e.ctx, n, n+" long password", "")
		if err != nil {
			t.Fatal(err)
		}
		e.user[n] = u.ID
	}
	return e
}

func key(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return base64.StdEncoding.EncodeToString(pub)
}

func (e *env) enroll(t *testing.T, user, name string) *devices.Device {
	t.Helper()
	id, secret, _, err := e.tk.Create(e.ctx, e.user[user], 0)
	if err != nil {
		t.Fatal(err)
	}
	d, err := e.dev.Enroll(e.ctx, devices.EnrollInput{
		TicketID: id, TicketSecret: secret, Name: name, WGPublic: key(t), SignPublic: key(t),
	})
	if err != nil {
		t.Fatalf("enroll %s/%s: %v", user, name, err)
	}
	return d
}

func TestTicketIsSingleUse(t *testing.T) {
	e := setup(t)
	id, secret, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
	in := devices.EnrollInput{TicketID: id, TicketSecret: secret, Name: "laptop", WGPublic: key(t), SignPublic: key(t)}
	if _, err := e.dev.Enroll(e.ctx, in); err != nil {
		t.Fatal(err)
	}
	in.Name, in.WGPublic, in.SignPublic = "second", key(t), key(t)
	if _, err := e.dev.Enroll(e.ctx, in); !errors.Is(err, tickets.ErrInvalid) {
		t.Fatalf("reused ticket: %v, want ErrInvalid", err)
	}
}

func TestTicketWrongSecretAndExpiry(t *testing.T) {
	e := setup(t)
	id, secret, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
	bad := devices.EnrollInput{TicketID: id, TicketSecret: secret + "x", Name: "laptop", WGPublic: key(t), SignPublic: key(t)}
	if _, err := e.dev.Enroll(e.ctx, bad); !errors.Is(err, tickets.ErrInvalid) {
		t.Fatalf("wrong secret: %v", err)
	}
	// a wrong guess must not burn the real ticket
	good := bad
	good.TicketSecret = secret
	if _, err := e.dev.Enroll(e.ctx, good); err != nil {
		t.Fatalf("real secret after wrong guess: %v", err)
	}

	id2, secret2, _, _ := e.tk.Create(e.ctx, e.user["alice"], time.Minute)
	e.tk.SetClock(func() time.Time { return time.Now().Add(2 * time.Minute) })
	exp := devices.EnrollInput{TicketID: id2, TicketSecret: secret2, Name: "phone", WGPublic: key(t), SignPublic: key(t)}
	if _, err := e.dev.Enroll(e.ctx, exp); !errors.Is(err, tickets.ErrInvalid) {
		t.Fatalf("expired ticket: %v", err)
	}
}

func TestTicketSecretNotStoredInClear(t *testing.T) {
	e := setup(t)
	id, secret, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
	var h string
	e.st.DB.QueryRow(`SELECT secret_hash FROM tickets WHERE id = ?`, id).Scan(&h)
	if h == "" || h == secret {
		t.Fatalf("secret stored unhashed: %q", h)
	}
	if len(secret) < 22 { // 16 bytes base64url
		t.Fatalf("secret too short for 128 bits: %d chars", len(secret))
	}
}

func TestFailedEnrollmentKeepsTicket(t *testing.T) {
	e := setup(t)
	id, secret, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
	_, err := e.dev.Enroll(e.ctx, devices.EnrollInput{TicketID: id, TicketSecret: secret, Name: "Bad Name!", WGPublic: key(t), SignPublic: key(t)})
	if !errors.Is(err, devices.ErrBadName) {
		t.Fatalf("bad name: %v", err)
	}
	if _, err := e.dev.Enroll(e.ctx, devices.EnrollInput{TicketID: id, TicketSecret: secret, Name: "laptop", WGPublic: key(t), SignPublic: key(t)}); err != nil {
		t.Fatalf("ticket should still work after a validation failure: %v", err)
	}
}

func TestMeshIPAllocation(t *testing.T) {
	e := setup(t)
	if got := e.dev.StationIP().String(); got != "10.77.0.1" {
		t.Fatalf("station ip %s", got)
	}
	a := e.enroll(t, "alice", "laptop")
	b := e.enroll(t, "alice", "phone")
	c := e.enroll(t, "bob", "laptop")
	if a.MeshIP != "10.77.0.2" || b.MeshIP != "10.77.0.3" || c.MeshIP != "10.77.0.4" {
		t.Fatalf("unexpected IPs %s %s %s", a.MeshIP, b.MeshIP, c.MeshIP)
	}
	// a revoked device's address is not recycled
	if err := e.dev.Revoke(e.ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	d := e.enroll(t, "bob", "desktop")
	if d.MeshIP != "10.77.0.5" {
		t.Fatalf("address reuse after revoke: %s", d.MeshIP)
	}
}

func TestMeshRangeValidation(t *testing.T) {
	e := setup(t)
	for _, bad := range []string{"", "nonsense", "10.0.0.0/30", "10.0.0.0/4", "fd00::/64"} {
		if _, err := devices.NewService(e.st.DB, e.tk, bad); err == nil {
			t.Errorf("range %q accepted", bad)
		}
	}
}

func TestMeshFull(t *testing.T) {
	e := setup(t)
	small, err := devices.NewService(e.st.DB, e.tk, "10.9.0.0/29") // .1 station, .2-.6 usable
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		id, sec, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
		if _, err := small.Enroll(e.ctx, devices.EnrollInput{TicketID: id, TicketSecret: sec,
			Name: "d" + string(rune('a'+i)), WGPublic: key(t), SignPublic: key(t)}); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}
	id, sec, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
	_, err = small.Enroll(e.ctx, devices.EnrollInput{TicketID: id, TicketSecret: sec, Name: "overflow", WGPublic: key(t), SignPublic: key(t)})
	if !errors.Is(err, devices.ErrMeshFull) {
		t.Fatalf("overflow: %v", err)
	}
}

func TestNamesUniquePerUser(t *testing.T) {
	e := setup(t)
	e.enroll(t, "alice", "laptop")
	id, sec, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
	_, err := e.dev.Enroll(e.ctx, devices.EnrollInput{TicketID: id, TicketSecret: sec, Name: "LAPTOP", WGPublic: key(t), SignPublic: key(t)})
	if !errors.Is(err, devices.ErrNameTaken) {
		t.Fatalf("duplicate name for same user: %v", err)
	}
	e.enroll(t, "bob", "laptop") // other users may reuse a name
}

func TestEnrollValidation(t *testing.T) {
	e := setup(t)
	id, sec, _, _ := e.tk.Create(e.ctx, e.user["alice"], 0)
	base := devices.EnrollInput{TicketID: id, TicketSecret: sec, Name: "laptop", WGPublic: key(t), SignPublic: key(t)}
	cases := map[string]func(in *devices.EnrollInput){
		"short key": func(in *devices.EnrollInput) { in.WGPublic = base64.StdEncoding.EncodeToString([]byte("short")) },
		"not b64":   func(in *devices.EnrollInput) { in.SignPublic = "!!!" },
		"bad mac":   func(in *devices.EnrollInput) { in.MAC = "zz:zz" },
		"bad ep":    func(in *devices.EnrollInput) { in.Endpoints = []string{"not-an-endpoint"} },
		"ep port 0": func(in *devices.EnrollInput) { in.Endpoints = []string{"10.0.0.1:0"} },
		"many eps": func(in *devices.EnrollInput) {
			for i := 0; i < 17; i++ {
				in.Endpoints = append(in.Endpoints, "10.0.0.1:1000")
			}
		},
	}
	for name, mut := range cases {
		in := base
		mut(&in)
		if _, err := e.dev.Enroll(e.ctx, in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	in := base
	in.MAC = "AA-BB-CC-DD-EE-FF"
	in.Endpoints = []string{"192.168.1.5:51821"}
	d, err := e.dev.Enroll(e.ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if d.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("mac not normalised: %s", d.MAC)
	}
}

func TestRevokeAndRename(t *testing.T) {
	e := setup(t)
	d := e.enroll(t, "alice", "laptop")
	if err := e.dev.Rename(e.ctx, d.ID, "work-laptop"); err != nil {
		t.Fatal(err)
	}
	got, _ := e.dev.Get(e.ctx, d.ID)
	if got.Name != "work-laptop" {
		t.Fatalf("rename: %s", got.Name)
	}
	if err := e.dev.Revoke(e.ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.dev.Revoke(e.ctx, d.ID); !errors.Is(err, devices.ErrNotFound) {
		t.Fatalf("double revoke: %v", err)
	}
	if act, _ := e.dev.ListActive(e.ctx); len(act) != 0 {
		t.Fatalf("revoked device still active: %d", len(act))
	}
	if _, err := e.dev.SetEndpoints(e.ctx, d.ID, []string{"10.0.0.1:1"}); !errors.Is(err, devices.ErrNotFound) {
		t.Fatalf("revoked device may not update endpoints: %v", err)
	}
	// name is free again after revoke
	e.enroll(t, "alice", "work-laptop")
}

// ACL-1: the security boundary for cross-user isolation.
func TestVisiblePeersDefaultPolicy(t *testing.T) {
	e := setup(t)
	a1 := e.enroll(t, "alice", "a1")
	a2 := e.enroll(t, "alice", "a2")
	b1 := e.enroll(t, "bob", "b1")
	adm := e.enroll(t, "admin", "adm")
	all, _ := e.dev.ListActive(e.ctx)

	ids := func(ds []*devices.Device) map[string]bool {
		m := map[string]bool{}
		for _, d := range ds {
			m[d.Name] = true
		}
		return m
	}
	got := ids(routes.VisiblePeers(a1, all))
	if len(got) != 1 || !got["a2"] {
		t.Fatalf("a1 must see exactly a2, saw %v", got)
	}
	if got := ids(routes.VisiblePeers(a2, all)); len(got) != 1 || !got["a1"] {
		t.Fatalf("a2 must see exactly a1, saw %v", got)
	}
	if got := ids(routes.VisiblePeers(b1, all)); len(got) != 0 {
		t.Fatalf("bob must see no one else's devices, saw %v", got)
	}
	// admins get no special network visibility by default
	if got := ids(routes.VisiblePeers(adm, all)); len(got) != 0 {
		t.Fatalf("admin must not see users' devices by default, saw %v", got)
	}

	// revoked peers vanish immediately for everyone
	e.dev.Revoke(e.ctx, a2.ID)
	all, _ = e.dev.ListActive(e.ctx)
	if got := ids(routes.VisiblePeers(a1, all)); len(got) != 0 {
		t.Fatalf("revoked peer still visible: %v", got)
	}
	// and a revoked device sees nothing even from a stale list
	a2r, _ := e.dev.Get(e.ctx, a2.ID)
	stale := append([]*devices.Device{a2r}, all...)
	if got := routes.VisiblePeers(a2r, stale); len(got) != 0 {
		t.Fatalf("revoked device still has peers: %v", got)
	}
}

func TestTicketEncodeDecode(t *testing.T) {
	p := tickets.Payload{Station: "http://192.168.1.10:8081", StationKey: "abc", ID: "i", Secret: "s"}
	got, err := tickets.Decode("  " + tickets.Encode(p) + "\n")
	if err != nil || got != p {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{
		"", "garbage", "wst1.", "wst1.!!!", tickets.Prefix + "e30",
		tickets.Encode(tickets.Payload{Station: "ftp://x", StationKey: "k", ID: "i", Secret: "s"}),
		tickets.Encode(tickets.Payload{Station: "http://x", ID: "i", Secret: "s"}),
	} {
		if _, err := tickets.Decode(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
