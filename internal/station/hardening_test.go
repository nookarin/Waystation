package station_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/station"
)

// First-run setup must never be doable through the proxy, even with public
// clients allowed and the client-IP header trusted.
func TestSetupRefusedFromTheInternet(t *testing.T) {
	e := startWith(t, func(c *station.Config) {
		c.AllowPublicClients = true
		c.ClientIPHeader = "CF-Connecting-IP"
	})
	code := e.st.Board().SetupCode()
	body := map[string]string{"setup_code": code, "username": "admin", "password": "a long admin password"}

	for name, hdr := range map[string]map[string]string{
		"public client via header": {"CF-Connecting-IP": "203.0.113.9"},
		"private claim via header": {"CF-Connecting-IP": "192.168.1.5"}, // proxy marker alone is enough
		"cf-ray":                   {"Cf-Ray": "abc"},
		"x-forwarded-for":          {"X-Forwarded-For": "192.168.1.5"},
		"forwarded":                {"Forwarded": "for=192.168.1.5"},
		"x-real-ip":                {"X-Real-Ip": "192.168.1.5"},
	} {
		c := e.newClient()
		resp, data := c.raw("POST", "/api/setup", body, hdr)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(data), "setup is only available from the local network") {
			t.Errorf("%s: setup = %d %s", name, resp.StatusCode, data)
		}
		// The state endpoint must not invite them to run setup.
		resp, data = c.raw("GET", "/api/state", nil, hdr)
		var st map[string]any
		json.Unmarshal(data, &st)
		if resp.StatusCode != 200 || st["setup_required"] == true {
			t.Errorf("%s: state invites setup: %s", name, data)
		}
	}
	if e.st.Board().SetupCode() == "" {
		t.Fatal("a refused setup must not consume the setup code")
	}

	// A plain loopback request still sees and completes setup.
	c := e.newClient()
	_, data := c.raw("GET", "/api/state", nil, nil)
	var st map[string]any
	json.Unmarshal(data, &st)
	if st["setup_required"] != true {
		t.Fatalf("local state should offer setup: %s", data)
	}
	c.mustOK("POST", "/api/setup", body)
	if e.st.Board().SetupCode() != "" {
		t.Fatal("setup should have completed")
	}
}

// With a BasePath and SecureCookies the same instance serves the proxy (prefix,
// HTTPS in front) and the LAN (no prefix, plain HTTP); each must be able to sign in.
func TestCookieScopeFollowsHowTheRequestArrived(t *testing.T) {
	e := startWith(t, func(c *station.Config) {
		c.BasePath = "/waystation"
		c.SecureCookies = true
		c.AllowPublicClients = true
		c.ClientIPHeader = "CF-Connecting-IP"
	})
	e.setupAdmin() // from the LAN, without the prefix

	login := func(prefix string) *http.Cookie {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"username": "admin", "password": "a long admin password"})
		req, _ := http.NewRequest("POST", e.base+prefix+"/api/login", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("login via %q: %d", prefix, resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == "ws_session" {
				return c
			}
		}
		t.Fatalf("login via %q set no session cookie", prefix)
		return nil
	}
	authed := func(prefix string, c *http.Cookie) int {
		t.Helper()
		req, _ := http.NewRequest("GET", e.base+prefix+"/api/devices", nil)
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	via := login("/waystation")
	if !via.Secure || via.Path != "/waystation/" {
		t.Errorf("via prefix: Secure=%v Path=%q", via.Secure, via.Path)
	}
	if got := authed("/waystation", via); got != 200 {
		t.Errorf("authed call via prefix: %d", got)
	}

	lan := login("")
	if lan.Secure || lan.Path != "/" {
		t.Errorf("LAN: Secure=%v Path=%q", lan.Secure, lan.Path)
	}
	if got := authed("", lan); got != 200 {
		t.Errorf("authed call on the LAN: %d", got)
	}

	// Logging out clears the cookie with the same scope it was set with.
	for prefix, want := range map[string]struct {
		path   string
		secure bool
		c      *http.Cookie
	}{"/waystation": {"/waystation/", true, via}, "": {"/", false, lan}} {
		req, _ := http.NewRequest("GET", e.base+prefix+"/api/state", nil)
		req.AddCookie(&http.Cookie{Name: want.c.Name, Value: want.c.Value})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var st struct{ CSRF string }
		json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		req, _ = http.NewRequest("POST", e.base+prefix+"/api/logout", nil)
		req.AddCookie(&http.Cookie{Name: want.c.Name, Value: want.c.Value})
		req.Header.Set("X-CSRF-Token", st.CSRF)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		var cleared *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == "ws_session" {
				cleared = c
			}
		}
		if resp.StatusCode != 200 || cleared == nil || cleared.Path != want.path || cleared.Secure != want.secure || !cleared.Expires.Before(time.Now()) {
			t.Errorf("logout via %q: %d %+v", prefix, resp.StatusCode, cleared)
		}
	}
}

func davClient(e *env) func(user, pass, method, path string, body io.Reader, hdr map[string]string) (*http.Response, string) {
	return func(user, pass, method, path string, body io.Reader, hdr map[string]string) (*http.Response, string) {
		req, _ := http.NewRequest(method, e.base+path, body)
		req.SetBasicAuth(user, pass)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			e.t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
}

// One user's LOCK must not block, or be visible to, any other user.
func TestWebDAVLocksAreIsolatedPerUser(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	e.newUser(admin, "alice")
	e.newUser(admin, "bob")
	dav := davClient(e)
	const apw, bpw = "alice long password", "bob long password"

	lock := `<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>alice</D:owner></D:lockinfo>`
	resp, body := dav("alice", apw, "LOCK", "/dav/", strings.NewReader(lock), map[string]string{"Depth": "infinity", "Timeout": "Second-600", "Content-Type": "application/xml"})
	if resp.StatusCode != 200 || !strings.Contains(body, "locktoken") {
		t.Fatalf("alice LOCK: %d %s", resp.StatusCode, body)
	}
	// The lock really is in force for alice...
	if resp, _ := dav("alice", apw, "PUT", "/dav/a.txt", strings.NewReader("x"), nil); resp.StatusCode != 423 {
		t.Fatalf("alice's own unlocked write should be refused (423), got %d", resp.StatusCode)
	}
	// ...and invisible to bob.
	if resp, _ := dav("bob", bpw, "MKCOL", "/dav/docs", nil, nil); resp.StatusCode != 201 {
		t.Fatalf("bob MKCOL blocked by alice's lock: %d", resp.StatusCode)
	}
	if resp, _ := dav("bob", bpw, "PUT", "/dav/docs/b.txt", strings.NewReader("y"), nil); resp.StatusCode != 201 {
		t.Fatalf("bob PUT blocked by alice's lock: %d", resp.StatusCode)
	}
	if resp, body := dav("bob", bpw, "PROPFIND", "/dav/", nil, map[string]string{"Depth": "0"}); resp.StatusCode != 207 || strings.Contains(body, "activelock") || strings.Contains(body, "alice") {
		t.Fatalf("bob sees alice's lock: %d %s", resp.StatusCode, body)
	}
}

// A password reset takes effect for WebDAV immediately, not after the cache TTL.
func TestWebDAVCacheDroppedOnPasswordReset(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	e.newUser(admin, "alice")
	dav := davClient(e)
	const old = "alice long password"

	if resp, _ := dav("alice", old, "PROPFIND", "/dav/", nil, map[string]string{"Depth": "0"}); resp.StatusCode != 207 {
		t.Fatalf("alice: %d", resp.StatusCode)
	}
	var id string
	for _, u := range admin.mustOKList("GET", "/api/users") {
		if u["username"] == "alice" {
			id, _ = u["id"].(string)
		}
	}
	if id == "" {
		t.Fatal("alice not listed")
	}
	admin.mustOK("POST", "/api/users/"+id+"/password", map[string]string{"password": "alice brand new password"})
	if resp, _ := dav("alice", old, "PROPFIND", "/dav/", nil, map[string]string{"Depth": "0"}); resp.StatusCode != 401 {
		t.Fatalf("old password still accepted after reset: %d", resp.StatusCode)
	}
	if resp, _ := dav("alice", "alice brand new password", "PROPFIND", "/dav/", nil, map[string]string{"Depth": "0"}); resp.StatusCode != 207 {
		t.Fatalf("new password refused: %d", resp.StatusCode)
	}
}

func (c *client) mustOKList(method, path string) []map[string]any {
	c.e.t.Helper()
	resp, data := c.raw(method, path, nil, nil)
	if resp.StatusCode != 200 {
		c.e.t.Fatalf("%s %s = %d %s", method, path, resp.StatusCode, data)
	}
	var out []map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		c.e.t.Fatal(err)
	}
	return out
}

// WebDAV writes honour the upload cap and leave no partial file behind.
func TestWebDAVHonoursMaxUploadBytes(t *testing.T) {
	e := startWith(t, func(c *station.Config) { c.MaxUploadBytes = 16 })
	admin := e.setupAdmin()
	e.newUser(admin, "alice")
	dav := davClient(e)
	const apw = "alice long password"

	if resp, _ := dav("alice", apw, "PUT", "/dav/small.txt", strings.NewReader("0123456789"), nil); resp.StatusCode != 201 {
		t.Fatalf("small PUT: %d", resp.StatusCode)
	}
	big := strings.Repeat("x", 64)
	// Declared length over the cap is refused up front.
	if resp, _ := dav("alice", apw, "PUT", "/dav/big.txt", strings.NewReader(big), nil); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversize PUT: %d", resp.StatusCode)
	}
	// An undeclared (chunked) length is caught while writing.
	chunked := io.MultiReader(strings.NewReader(big[:32]), strings.NewReader(big[32:]))
	resp, _ := dav("alice", apw, "PUT", "/dav/chunked.txt", io.NopCloser(chunked), nil)
	if resp.StatusCode < 400 {
		t.Fatalf("chunked oversize PUT succeeded: %d", resp.StatusCode)
	}
	for _, name := range []string{"big.txt", "chunked.txt"} {
		if resp, _ := dav("alice", apw, "GET", "/dav/"+name, nil, nil); resp.StatusCode != 404 {
			t.Errorf("%s: partial file left behind (GET %d)", name, resp.StatusCode)
		}
	}
	if resp, body := dav("alice", apw, "GET", "/dav/small.txt", nil, nil); resp.StatusCode != 200 || body != "0123456789" {
		t.Errorf("small file: %d %q", resp.StatusCode, body)
	}
}
