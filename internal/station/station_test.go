package station_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/rider"
	"github.com/nookarin/waystation/internal/station"
	"github.com/nookarin/waystation/web"
)

type env struct {
	t    *testing.T
	st   *station.Station
	base string
	ctrl string
}

func start(t *testing.T) *env { return startWith(t, nil) }

// startWith is start with a chance to adjust the Station config.
func startWith(t *testing.T, tweak func(*station.Config)) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cfg := station.Config{
		DataDir: t.TempDir(), BoardAddr: "127.0.0.1:0", ControlAddr: "127.0.0.1:0",
		MeshCIDR: "10.77.0.0/16", DisableMesh: true, Static: web.Dist(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if tweak != nil {
		tweak(&cfg)
	}
	s, err := station.Start(ctx, cfg)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); s.Close() })
	return &env{t: t, st: s, base: "http://" + s.BoardAddr(), ctrl: "http://" + s.ControlAddr()}
}

type client struct {
	e    *env
	hc   *http.Client
	csrf string
}

func (e *env) newClient() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, hc: &http.Client{Jar: jar, Timeout: 20 * time.Second}}
}

func (c *client) raw(method, path string, body any, hdr map[string]string) (*http.Response, []byte) {
	c.e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

// do sends an authenticated JSON request (with the CSRF header) and decodes the reply.
func (c *client) do(method, path string, body any) (int, map[string]any) {
	c.e.t.Helper()
	hdr := map[string]string{}
	if c.csrf != "" {
		hdr["X-CSRF-Token"] = c.csrf
	}
	resp, data := c.raw(method, path, body, hdr)
	var out map[string]any
	json.Unmarshal(data, &out)
	if out == nil {
		out = map[string]any{}
	}
	if csrf, ok := out["csrf"].(string); ok {
		c.csrf = csrf
	}
	return resp.StatusCode, out
}

func (c *client) mustOK(method, path string, body any) map[string]any {
	c.e.t.Helper()
	code, out := c.do(method, path, body)
	if code < 200 || code > 299 {
		c.e.t.Fatalf("%s %s = %d %v", method, path, code, out)
	}
	return out
}

func (e *env) setupAdmin() *client {
	e.t.Helper()
	c := e.newClient()
	c.mustOK("POST", "/api/setup", map[string]string{
		"setup_code": e.st.Board().SetupCode(), "username": "admin", "password": "a long admin password"})
	return c
}

func (e *env) invite(admin *client) string {
	return admin.mustOK("POST", "/api/invites", map[string]string{})["invite_code"].(string)
}

func (e *env) newUser(admin *client, name string) *client {
	e.t.Helper()
	c := e.newClient()
	c.mustOK("POST", "/api/register", map[string]string{
		"username": name, "password": name + " long password", "invite_code": e.invite(admin)})
	return c
}

func (c *client) ticket() string {
	c.e.t.Helper()
	return c.mustOK("POST", "/api/tickets", map[string]string{})["ticket"].(string)
}

func (e *env) join(c *client, name string) string {
	e.t.Helper()
	dir := e.t.TempDir()
	if _, _, err := rider.Join(context.Background(), c.ticket(), rider.JoinOptions{Dir: dir, Name: name, ListenPort: 51821}); err != nil {
		e.t.Fatalf("join %s: %v", name, err)
	}
	return dir
}

// ---- netmap watcher ----

type watcher struct {
	ch   chan *control.Netmap
	done chan error
	stop context.CancelFunc
}

func (e *env) watch(dir string) *watcher {
	e.t.Helper()
	st, keys, err := rider.Load(dir)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &watcher{ch: make(chan *control.Netmap, 64), done: make(chan error, 1), stop: cancel}
	c := &rider.Client{State: st, Keys: keys, Dir: dir}
	go func() {
		w.done <- c.ConnectOnce(ctx, func(nm *control.Netmap) error { w.ch <- nm; return nil })
	}()
	e.t.Cleanup(cancel)
	return w
}

func (w *watcher) waitFor(t *testing.T, what string, cond func(*control.Netmap) bool) *control.Netmap {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case nm := <-w.ch:
			if cond(nm) {
				return nm
			}
		case err := <-w.done:
			t.Fatalf("connection ended while waiting for %s: %v", what, err)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func hasPeer(nm *control.Netmap, name string) bool {
	for _, p := range nm.Peers {
		if p.Name == name {
			return true
		}
	}
	return false
}

// ---- tests ----

func TestSetupAndAuthFlow(t *testing.T) {
	e := start(t)
	c := e.newClient()

	_, st := c.do("GET", "/api/state", nil)
	if st["setup_required"] != true || st["registration_mode"] != "closed" {
		t.Fatalf("fresh state: %v", st)
	}
	if code, _ := c.do("POST", "/api/register", map[string]string{"username": "mallory", "password": "mallory long pass"}); code != 403 {
		t.Fatalf("registering before setup = %d, want 403", code)
	}
	if code, _ := c.do("POST", "/api/setup", map[string]string{"setup_code": "WRONG-CODE-HERE", "username": "admin", "password": "a long admin password"}); code != 403 {
		t.Fatalf("wrong setup code = %d, want 403", code)
	}
	code := e.st.Board().SetupCode()
	if code == "" {
		t.Fatal("no setup code generated")
	}
	if c2, _ := c.do("POST", "/api/setup", map[string]string{"setup_code": code, "username": "admin", "password": "short"}); c2 != 400 {
		t.Fatalf("weak password = %d, want 400", c2)
	}
	// forgiving about case / dashes
	resp, _ := c.raw("POST", "/api/setup", map[string]string{
		"setup_code": strings.ToLower(strings.ReplaceAll(code, "-", "")), "username": "admin", "password": "a long admin password"}, nil)
	if resp.StatusCode != 201 {
		t.Fatalf("setup = %d", resp.StatusCode)
	}
	var sc *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == "ws_session" {
			sc = ck
		}
	}
	if sc == nil || !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie flags wrong: %+v", sc)
	}
	if e.st.Board().SetupCode() != "" {
		t.Fatal("setup code must be cleared after setup")
	}
	// A second setup attempt, even with the old code, fails.
	if c3, _ := c.do("POST", "/api/setup", map[string]string{"setup_code": code, "username": "evil", "password": "evil long password"}); c3 != 403 {
		t.Fatalf("second setup = %d, want 403", c3)
	}
	// Security headers on every response.
	h := resp.Header
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", h)
	}
}

func TestCSRFAndOriginProtection(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()

	// No CSRF token.
	r, _ := admin.raw("POST", "/api/tickets", map[string]string{}, map[string]string{"X-CSRF-Token": ""})
	if r.StatusCode != 403 {
		t.Fatalf("no CSRF token = %d, want 403", r.StatusCode)
	}
	// Wrong CSRF token.
	r, _ = admin.raw("POST", "/api/tickets", map[string]string{}, map[string]string{"X-CSRF-Token": "nope"})
	if r.StatusCode != 403 {
		t.Fatalf("bad CSRF token = %d, want 403", r.StatusCode)
	}
	// Right token but cross-origin.
	r, _ = admin.raw("POST", "/api/tickets", map[string]string{}, map[string]string{"X-CSRF-Token": admin.csrf, "Origin": "http://evil.example"})
	if r.StatusCode != 403 {
		t.Fatalf("cross-origin = %d, want 403", r.StatusCode)
	}
	r, _ = admin.raw("POST", "/api/tickets", map[string]string{}, map[string]string{"X-CSRF-Token": admin.csrf, "Sec-Fetch-Site": "cross-site"})
	if r.StatusCode != 403 {
		t.Fatalf("Sec-Fetch-Site cross-site = %d, want 403", r.StatusCode)
	}
	// A form post (what a hostile page could send without preflight) is refused outright.
	req, _ := http.NewRequest("POST", e.base+"/api/login", strings.NewReader("username=admin&password=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fr, _ := http.DefaultClient.Do(req)
	fr.Body.Close()
	if fr.StatusCode != 415 {
		t.Fatalf("form post = %d, want 415", fr.StatusCode)
	}
	// Legitimate same-origin request works.
	r, _ = admin.raw("POST", "/api/tickets", map[string]string{}, map[string]string{"X-CSRF-Token": admin.csrf, "Origin": e.base})
	if r.StatusCode != 201 {
		t.Fatalf("same-origin = %d, want 201", r.StatusCode)
	}
	// Unauthenticated access.
	anon := e.newClient()
	if code, _ := anon.do("GET", "/api/devices", nil); code != 401 {
		t.Fatalf("anon devices = %d", code)
	}
}

func TestRoleEnforcement(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	bob := e.newUser(admin, "bob")

	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/users"}, {"POST", "/api/invites"}, {"PUT", "/api/settings/registration"}, {"POST", "/api/users/x/password"},
	} {
		if code, _ := alice.do(tc.method, tc.path, map[string]string{"mode": "open", "password": "whatever long"}); code != 403 {
			t.Errorf("non-admin %s %s = %d, want 403", tc.method, tc.path, code)
		}
	}
	// Alice cannot see or touch Bob's device; to her it simply doesn't exist.
	bobDir := e.join(bob, "bobs-laptop")
	st, _, _ := rider.Load(bobDir)
	if code, _ := alice.do("DELETE", "/api/devices/"+st.DeviceID, nil); code != 404 {
		t.Fatalf("alice revoking bob's device = %d, want 404", code)
	}
	if code, _ := alice.do("PATCH", "/api/devices/"+st.DeviceID, map[string]string{"name": "pwned"}); code != 404 {
		t.Fatalf("alice renaming bob's device = %d, want 404", code)
	}
	// but the admin can
	if code, _ := admin.do("PATCH", "/api/devices/"+st.DeviceID, map[string]string{"name": "renamed"}); code != 200 {
		t.Fatalf("admin rename = %d", code)
	}
}

func TestRegistrationModesOverHTTP(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	anon := e.newClient()

	if code, _ := anon.do("POST", "/api/register", map[string]string{"username": "carol", "password": "carol long password"}); code != 403 {
		t.Fatalf("invite-only without code = %d, want 403", code)
	}
	admin.mustOK("PUT", "/api/settings/registration", map[string]string{"mode": "open"})
	if code, _ := anon.do("POST", "/api/register", map[string]string{"username": "carol", "password": "carol long password"}); code != 201 {
		t.Fatalf("open registration = %d, want 201", code)
	}
	admin.mustOK("PUT", "/api/settings/registration", map[string]string{"mode": "closed"})
	if code, _ := e.newClient().do("POST", "/api/register", map[string]string{"username": "dave", "password": "dave long password"}); code != 403 {
		t.Fatalf("closed registration = %d, want 403", code)
	}
	if code, _ := admin.do("PUT", "/api/settings/registration", map[string]string{"mode": "bogus"}); code != 400 {
		t.Fatalf("bogus mode = %d", code)
	}
}

func TestLoginRateLimitOverHTTP(t *testing.T) {
	e := start(t)
	e.setupAdmin()
	c := e.newClient()
	var got429 bool
	for i := 0; i < 8; i++ {
		code, _ := c.do("POST", "/api/login", map[string]string{"username": "admin", "password": "wrong password!!"})
		if code == 429 {
			got429 = true
			break
		}
		if code != 401 {
			t.Fatalf("attempt %d = %d", i, code)
		}
	}
	if !got429 {
		t.Fatal("brute force was never rate limited (ACC-5)")
	}
	// even the right password is refused while locked out
	if code, _ := c.do("POST", "/api/login", map[string]string{"username": "admin", "password": "a long admin password"}); code != 429 {
		t.Fatalf("locked-out login = %d, want 429", code)
	}
}

// The core of Phase 1: enrollment, real-time netmaps, ACL-1 and revocation.
func TestEnrollmentNetmapACLAndRevocation(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	bob := e.newUser(admin, "bob")

	a1dir := e.join(alice, "a1")
	a1 := e.watch(a1dir)
	nm := a1.waitFor(t, "a1 initial netmap", func(*control.Netmap) bool { return true })
	if len(nm.Peers) != 0 || nm.MeshIP != "10.77.0.2" || nm.Station.MeshIP != "10.77.0.1" {
		t.Fatalf("a1 initial netmap: %+v", nm)
	}
	st, _, _ := rider.Load(a1dir)
	if st.MeshIP != "10.77.0.2" || st.StationKey == "" {
		t.Fatalf("a1 state: %+v", st)
	}

	// NET-3: a second device of the same user appears for a1 in real time.
	a2dir := e.join(alice, "a2")
	a2st, _, _ := rider.Load(a2dir)
	nm = a1.waitFor(t, "a1 sees a2", func(n *control.Netmap) bool { return hasPeer(n, "a2") })
	if len(nm.Peers) != 1 || nm.Peers[0].MeshIP != "10.77.0.3" {
		t.Fatalf("a1 peers: %+v", nm.Peers)
	}
	_, a2keys, _ := rider.Load(a2dir)
	if nm.Peers[0].WGPublic != identity.B64(a2keys.WGPublic[:]) {
		t.Fatal("peer key mismatch")
	}

	// ACL-1: Bob's device is invisible to Alice's, and vice versa.
	b1dir := e.join(bob, "b1")
	b1 := e.watch(b1dir)
	bnm := b1.waitFor(t, "b1 initial netmap", func(*control.Netmap) bool { return true })
	if len(bnm.Peers) != 0 {
		t.Fatalf("bob sees other users' devices: %+v", bnm.Peers)
	}
	// Give any (wrongly) triggered update time to arrive, then verify a1 never saw b1.
	time.Sleep(300 * time.Millisecond)
	for {
		select {
		case n := <-a1.ch:
			if hasPeer(n, "b1") {
				t.Fatalf("alice's device was told about bob's: %+v", n.Peers)
			}
			continue
		default:
		}
		break
	}
	select {
	case n := <-b1.ch:
		if len(n.Peers) != 0 {
			t.Fatalf("bob's device was told about alice's: %+v", n.Peers)
		}
	default:
	}

	// DEV-4: revocation reaches peers immediately...
	alice.mustOK("DELETE", "/api/devices/"+a2st.DeviceID, nil)
	a1.waitFor(t, "a1 drops revoked a2", func(n *control.Netmap) bool { return !hasPeer(n, "a2") })
	// ...and the revoked device is cut off from the control channel.
	st2, keys2, _ := rider.Load(a2dir)
	c2 := &rider.Client{State: st2, Keys: keys2, Dir: a2dir}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c2.ConnectOnce(ctx, func(*control.Netmap) error { return nil }); !errors.Is(err, rider.ErrRejected) {
		t.Fatalf("revoked device reconnect: %v, want ErrRejected", err)
	}
	// The revoked name is reusable and the address is not recycled.
	e.join(alice, "a2")
	n3 := a1.waitFor(t, "a1 sees new a2", func(n *control.Netmap) bool { return hasPeer(n, "a2") })
	if n3.Peers[0].MeshIP == "10.77.0.3" {
		t.Fatal("revoked device's mesh address was recycled")
	}

	// UI-3 data: online flag reflects live control connections.
	_, _ = alice.do("GET", "/api/devices", nil)
	resp, data := alice.raw("GET", "/api/devices", nil, nil)
	var devs []map[string]any
	json.Unmarshal(data, &devs)
	if resp.StatusCode != 200 || len(devs) != 2 {
		t.Fatalf("alice devices: %d %s", resp.StatusCode, data)
	}
	for _, d := range devs {
		if d["name"] == "a1" && d["online"] != true {
			t.Fatalf("a1 should be online: %v", d)
		}
	}
}

func TestEnrollEndpointHardening(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	ticket := admin.ticket()
	p, _ := decodeTicket(t, ticket)

	post := func(env *control.Envelope) (int, string) {
		b, _ := json.Marshal(env)
		resp, err := http.Post(e.ctrl+"/control/v1/enroll", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		d, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(d)
	}
	keys, _ := identity.New()
	req := control.EnrollRequest{
		TicketID: p.ID, TicketSecret: p.Secret, Name: "laptop",
		WGPublic: identity.B64(keys.WGPublic[:]), SignPublic: identity.B64(keys.SignPublic),
	}

	// Unsigned.
	unsigned, _ := control.SignEnvelope(keys.SignPrivate, "", control.TypeEnroll, req, time.Now())
	unsigned.Sig = ""
	if code, _ := post(unsigned); code != 401 {
		t.Fatalf("unsigned enroll = %d, want 401", code)
	}
	// Signed by a key other than the one being enrolled (no proof of possession).
	other, _ := identity.New()
	wrong, _ := control.SignEnvelope(other.SignPrivate, "", control.TypeEnroll, req, time.Now())
	if code, _ := post(wrong); code != 401 {
		t.Fatalf("enroll signed by a different key = %d, want 401", code)
	}
	// Stale timestamp.
	stale, _ := control.SignEnvelope(keys.SignPrivate, "", control.TypeEnroll, req, time.Now().Add(-time.Hour))
	if code, _ := post(stale); code != 401 {
		t.Fatalf("stale enroll = %d, want 401", code)
	}
	// Wrong ticket secret must not consume the ticket.
	bad := req
	bad.TicketSecret = "AAAAAAAAAAAAAAAAAAAAAA"
	badEnv, _ := control.SignEnvelope(keys.SignPrivate, "", control.TypeEnroll, bad, time.Now())
	if code, _ := post(badEnv); code != 401 {
		t.Fatalf("wrong secret = %d, want 401", code)
	}
	// The genuine request works once...
	good, _ := control.SignEnvelope(keys.SignPrivate, "", control.TypeEnroll, req, time.Now())
	code, body := post(good)
	if code != 200 {
		t.Fatalf("valid enroll = %d %s", code, body)
	}
	// ...the station's reply is signed with the key pinned in the ticket...
	var m control.Signed
	json.Unmarshal([]byte(body), &m)
	if err := m.Verify(e.st.Keys().SignPublic); err != nil || m.ConnNonce != good.Nonce {
		t.Fatalf("station reply not authentic: %v", err)
	}
	// ...and replaying the very same bytes is rejected (nonce, then ticket).
	if code, msg := post(good); code != 401 {
		t.Fatalf("replayed enroll = %d %s, want 401", code, msg)
	}
}

func TestControlEndpointServesNoBoard(t *testing.T) {
	e := start(t)
	for _, path := range []string{"/", "/api/state", "/api/login", "/index.html", "/app.js"} {
		resp, err := http.Get(e.ctrl + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 && resp.StatusCode != 405 {
			t.Errorf("control endpoint served %s with %d; it must expose no dashboard or login", path, resp.StatusCode)
		}
	}
	if resp, err := http.Get(e.ctrl + "/healthz"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz: %v", err)
	}
	// WebSocket handshake without credentials is refused.
	resp, err := http.Get(e.ctrl + "/control/v1/ws")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated ws = %d, want 401", resp.StatusCode)
	}
}

func TestBoardServesDashboard(t *testing.T) {
	e := start(t)
	resp, err := http.Get(e.base + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "Waystation") {
		t.Fatalf("dashboard: %d %s", resp.StatusCode, b)
	}
}

func TestTicketsEmbedStationKeyAndEntropy(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	p, _ := decodeTicket(t, admin.ticket())
	if p.StationKey != identity.B64(e.st.Keys().SignPublic) {
		t.Fatal("ticket does not carry the station's signing key")
	}
	if !strings.HasPrefix(p.Station, "http://127.0.0.1:") {
		t.Fatalf("ticket station url: %s", p.Station)
	}
	if len(p.Secret) < 22 {
		t.Fatalf("ticket secret too short: %d", len(p.Secret))
	}
	p2, _ := decodeTicket(t, admin.ticket())
	if p.Secret == p2.Secret || p.ID == p2.ID {
		t.Fatal("tickets must be unique")
	}
}
