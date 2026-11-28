package station_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// send performs a request with an arbitrary (non-JSON) body, with the session
// cookie and CSRF token.
func (c *client) send(method, path, ctype string, body []byte, hdr map[string]string) (*http.Response, []byte) {
	c.e.t.Helper()
	req, _ := http.NewRequest(method, c.e.base+path, bytes.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func (c *client) put(path, content string) int {
	c.e.t.Helper()
	resp, _ := c.send("PUT", "/api/lockers/files?path="+url.QueryEscape(path), "application/octet-stream", []byte(content), nil)
	return resp.StatusCode
}

func (c *client) names(dir string) []string {
	c.e.t.Helper()
	out := c.mustOK("GET", "/api/lockers/files?path="+url.QueryEscape(dir), nil)
	var names []string
	for _, e := range out["entries"].([]any) {
		names = append(names, e.(map[string]any)["name"].(string))
	}
	return names
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func TestLockersFileOperations(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	bob := e.newUser(admin, "bob")

	alice.mustOK("POST", "/api/lockers/folders", map[string]string{"path": "/docs"})
	if code := alice.put("/docs/hello.txt", "hello locker"); code != 201 {
		t.Fatalf("upload: %d", code)
	}
	if got := alice.names("/docs"); len(got) != 1 || got[0] != "hello.txt" {
		t.Fatalf("list: %v", got)
	}

	// LCK-7: a download can never render in the dashboard's origin.
	resp, body := alice.raw("GET", "/api/lockers/download?path=/docs/hello.txt", nil, nil)
	if resp.StatusCode != 200 || string(body) != "hello locker" {
		t.Fatalf("download: %d %q", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Fatalf("download must be an attachment, got %q", cd)
	}
	if resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("unsafe download headers: %v", resp.Header)
	}
	// Ranges work, so interrupted downloads resume.
	if resp, body := alice.raw("GET", "/api/lockers/download?path=/docs/hello.txt", nil, map[string]string{"Range": "bytes=6-"}); resp.StatusCode != 206 || string(body) != "locker" {
		t.Fatalf("range: %d %q", resp.StatusCode, body)
	}

	alice.mustOK("POST", "/api/lockers/move", map[string]string{"from": "/docs/hello.txt", "to": "/docs/renamed.txt"})
	if got := alice.names("/docs"); len(got) != 1 || got[0] != "renamed.txt" {
		t.Fatalf("after move: %v", got)
	}

	// Path traversal stays inside the locker (LCK-6): "../../evil" is just "/evil".
	if code := alice.put("../../evil.txt", "x"); code != 201 {
		t.Fatalf("traversal upload: %d", code)
	}
	if !contains(alice.names("/"), "evil.txt") {
		t.Fatal("clamped path should land in the locker root")
	}
	for _, bad := range []string{"/.ws-uploads/x", "/a\\b", "/a\x00b"} {
		if code := alice.put(bad, "x"); code != 400 {
			t.Errorf("PUT %q = %d, want 400", bad, code)
		}
	}

	// Lockers are private: bob sees nothing of alice's, and cannot fetch it.
	if got := bob.names("/"); len(got) != 0 {
		t.Fatalf("bob sees alice's files: %v", got)
	}
	if code, _ := bob.do("GET", "/api/lockers/download?path=/docs/renamed.txt", nil); code != 404 {
		t.Fatalf("bob downloaded alice's file: %d", code)
	}
	if code, _ := bob.do("GET", "/api/lockers/files?path=/../"+"docs", nil); code != 404 {
		t.Fatalf("bob traversal into /docs: %d", code)
	}

	// Not signed in, and cross-site writes are refused.
	anon := e.newClient()
	if code, _ := anon.do("GET", "/api/lockers/files", nil); code != 401 {
		t.Fatalf("anonymous list: %d", code)
	}
	if resp, _ := alice.send("PUT", "/api/lockers/files?path=/x", "application/octet-stream", []byte("x"), map[string]string{"Origin": "https://evil.example"}); resp.StatusCode != 403 {
		t.Fatalf("cross-origin upload: %d", resp.StatusCode)
	}
	if resp, _ := alice.send("PUT", "/api/lockers/files?path=/x", "application/octet-stream", []byte("x"), map[string]string{"X-CSRF-Token": "wrong"}); resp.StatusCode != 403 {
		t.Fatalf("bad CSRF upload: %d", resp.StatusCode)
	}

	alice.mustOK("DELETE", "/api/lockers/files?path=/docs", nil)
	if contains(alice.names("/"), "docs") {
		t.Fatal("folder not deleted")
	}
	if u := alice.mustOK("POST", "/api/lockers/rescan", nil); u["files"].(float64) != 1 {
		t.Fatalf("rescan: %v", u)
	}
}

func tusMeta(path string) string {
	return "path " + base64.StdEncoding.EncodeToString([]byte(path))
}

func TestResumableUploadSurvivesInterruption(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	bob := e.newUser(admin, "bob")

	data := make([]byte, 3<<20)
	for i := range data {
		data[i] = byte(i * 7)
	}
	tus := map[string]string{"Tus-Resumable": "1.0.0"}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range tus {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	resp, _ := alice.send("POST", "/api/lockers/uploads", "", nil, with(map[string]string{
		"Upload-Length": strconv.Itoa(len(data)), "Upload-Metadata": tusMeta("/big/file.bin")}))
	if resp.StatusCode != 201 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/api/lockers/uploads/") {
		t.Fatalf("Location should be a path on this server, got %q", loc)
	}

	patch := func(c *client, off int, chunk []byte) *http.Response {
		r, _ := c.send("PATCH", loc, "application/offset+octet-stream", chunk, with(map[string]string{"Upload-Offset": strconv.Itoa(off)}))
		return r
	}
	if r := patch(alice, 0, data[:1<<20]); r.StatusCode != 204 {
		t.Fatalf("first chunk: %d", r.StatusCode)
	}

	// The connection "drops": the client asks where it got to, then carries on.
	head, _ := alice.send("HEAD", loc, "", nil, tus)
	if head.StatusCode != 200 || head.Header.Get("Upload-Offset") != strconv.Itoa(1<<20) {
		t.Fatalf("resume offset: %d %q", head.StatusCode, head.Header.Get("Upload-Offset"))
	}

	// Another user cannot see, resume, or finish alice's upload.
	if r, _ := bob.send("HEAD", loc, "", nil, tus); r.StatusCode == 200 {
		t.Fatal("bob can query alice's upload")
	}
	if r := patch(bob, 1<<20, data[1<<20:]); r.StatusCode == 204 {
		t.Fatal("bob can write to alice's upload")
	}
	if contains(alice.names("/"), "big") {
		t.Fatal("file appeared before the upload finished")
	}

	if r := patch(alice, 1<<20, data[1<<20:]); r.StatusCode != 204 {
		t.Fatalf("second chunk: %d", r.StatusCode)
	}
	resp, body := alice.raw("GET", "/api/lockers/download?path=/big/file.bin", nil, nil)
	if resp.StatusCode != 200 || sha256.Sum256(body) != sha256.Sum256(data) {
		t.Fatalf("uploaded file differs from the original (status %d, %d bytes)", resp.StatusCode, len(body))
	}
	// The staging area is never visible.
	if got := alice.names("/"); contains(got, ".ws-uploads") {
		t.Fatalf("staging folder is listed: %v", got)
	}

	// Bad destinations are refused at creation.
	for _, bad := range []string{"/", "/.ws-uploads/x"} {
		r, _ := alice.send("POST", "/api/lockers/uploads", "", nil, with(map[string]string{
			"Upload-Length": "1", "Upload-Metadata": tusMeta(bad)}))
		if r.StatusCode != 400 {
			t.Errorf("destination %q accepted: %d", bad, r.StatusCode)
		}
	}
}

func TestWebDAV(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	e.newUser(admin, "alice")
	e.newUser(admin, "bob")

	dav := func(user, pass, method, path string, body string, hdr map[string]string) (*http.Response, string) {
		req, _ := http.NewRequest(method, e.base+path, strings.NewReader(body))
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	const apw, bpw = "alice long password", "bob long password"

	if resp, _ := dav("", "", "PROPFIND", "/dav/", "", nil); resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("anonymous: %d", resp.StatusCode)
	}
	if resp, _ := dav("alice", "wrong password!", "PROPFIND", "/dav/", "", nil); resp.StatusCode != 401 {
		t.Fatalf("bad password: %d", resp.StatusCode)
	}
	if resp, _ := dav("alice", apw, "MKCOL", "/dav/notes", "", nil); resp.StatusCode != 201 {
		t.Fatalf("MKCOL: %d", resp.StatusCode)
	}
	if resp, _ := dav("alice", apw, "PUT", "/dav/notes/a.txt", "dav data", nil); resp.StatusCode != 201 {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	resp, body := dav("alice", apw, "GET", "/dav/notes/a.txt", "", nil)
	if resp.StatusCode != 200 || body != "dav data" {
		t.Fatalf("GET: %d %q", resp.StatusCode, body)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("WebDAV content must not render in a browser: %v", resp.Header)
	}
	if resp, _ := dav("alice", apw, "MOVE", "/dav/notes/a.txt", "", map[string]string{"Destination": e.base + "/dav/notes/b.txt"}); resp.StatusCode != 201 {
		t.Fatalf("MOVE: %d", resp.StatusCode)
	}
	resp, body = dav("alice", apw, "PROPFIND", "/dav/notes/", "", map[string]string{"Depth": "1"})
	if resp.StatusCode != 207 || !strings.Contains(body, "b.txt") || strings.Contains(body, "a.txt") {
		t.Fatalf("PROPFIND: %d %s", resp.StatusCode, body)
	}

	// Files written over WebDAV are visible in the Board (same storage), and are private.
	resp, body = dav("alice", apw, "PROPFIND", "/dav/", "", map[string]string{"Depth": "1"})
	if strings.Contains(body, ".ws-") {
		t.Fatalf("reserved entries listed over WebDAV: %s", body)
	}
	if resp, body := dav("bob", bpw, "GET", "/dav/notes/b.txt", "", nil); resp.StatusCode != 404 {
		t.Fatalf("bob read alice's file over WebDAV: %d %q", resp.StatusCode, body)
	}
	if resp, _ := dav("bob", bpw, "PUT", "/dav/../../etc/x", "x", nil); resp.StatusCode >= 500 {
		t.Fatalf("traversal attempt: %d", resp.StatusCode)
	}

	// Repeated wrong passwords lock the account out for that address.
	e.newUser(admin, "carol")
	for i := 0; i < 6; i++ {
		dav("carol", "nope nope nope nope", "PROPFIND", "/dav/", "", nil)
	}
	if resp, _ := dav("carol", "carol long password", "PROPFIND", "/dav/", "", nil); resp.StatusCode != 429 {
		t.Fatalf("lockout: %d", resp.StatusCode)
	}
}
