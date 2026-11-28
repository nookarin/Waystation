package netutil

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClientAddrTrustsHeaderOnlyFromLoopback(t *testing.T) {
	mk := func(remote, hdr string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if hdr != "" {
			r.Header.Set("CF-Connecting-IP", hdr)
		}
		return r
	}
	if got := ClientAddr(mk("127.0.0.1:5000", "203.0.113.9"), "CF-Connecting-IP", nil); got.String() != "203.0.113.9" {
		t.Fatalf("loopback peer should be trusted, got %v", got)
	}
	if got := ClientAddr(mk("192.168.1.50:5000", "203.0.113.9"), "CF-Connecting-IP", nil); got.String() != "192.168.1.50" {
		t.Fatalf("LAN peer must not be able to spoof the header, got %v", got)
	}
	if got := ClientAddr(mk("127.0.0.1:5000", "not-an-ip"), "CF-Connecting-IP", nil); got.String() != "127.0.0.1" {
		t.Fatalf("garbage header must fall back to the peer, got %v", got)
	}
	// A proxy container on a Docker bridge is trusted only when listed.
	bridge, err := ParsePrefixes("172.18.0.0/16, 10.9.9.9")
	if err != nil || len(bridge) != 2 {
		t.Fatalf("ParsePrefixes: %v %v", bridge, err)
	}
	if got := ClientAddr(mk("172.18.0.1:5000", "203.0.113.9"), "CF-Connecting-IP", bridge); got.String() != "203.0.113.9" {
		t.Fatalf("listed bridge peer should be trusted, got %v", got)
	}
	if got := ClientAddr(mk("127.0.0.1:5000", "203.0.113.9"), "CF-Connecting-IP", bridge); got.String() != "127.0.0.1" {
		t.Fatalf("explicit list replaces the loopback default, got %v", got)
	}
	if got := ClientAddr(mk("172.18.0.1:5000", "203.0.113.9"), "CF-Connecting-IP", nil); got.String() != "172.18.0.1" {
		t.Fatalf("bridge peer untrusted by default, got %v", got)
	}
	if _, err := ParsePrefixes("nonsense"); err == nil {
		t.Fatal("bad proxy address must error")
	}
	if got := ClientAddr(mk("127.0.0.1:5000", "203.0.113.9"), "", nil); got.String() != "127.0.0.1" {
		t.Fatalf("header ignored when not configured, got %v", got)
	}
}

func TestPeerWatchThrottlesAndOnlyWarnsForUntrustedPeers(t *testing.T) {
	var buf bytes.Buffer
	now := time.Unix(1000, 0)
	w := &PeerWatch{Log: slog.New(slog.NewTextHandler(&buf, nil)), now: func() time.Time { return now }}
	mk := func(remote, hdr string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if hdr != "" {
			r.Header.Set("CF-Connecting-IP", hdr)
		}
		return r
	}
	if w.Check(mk("172.18.0.2:1", ""), "CF-Connecting-IP", nil) {
		t.Fatal("no header, no warning")
	}
	if w.Check(mk("127.0.0.1:1", "203.0.113.9"), "CF-Connecting-IP", nil) {
		t.Fatal("trusted loopback peer must not warn")
	}
	if !w.Check(mk("172.18.0.2:1", "203.0.113.9"), "CF-Connecting-IP", nil) {
		t.Fatal("untrusted peer with header must warn")
	}
	if !strings.Contains(buf.String(), "untrusted peer 172.18.0.2") || !strings.Contains(buf.String(), "WAYSTATION_TRUSTED_PROXIES") {
		t.Fatalf("unexpected log: %s", buf.String())
	}
	now = now.Add(9 * time.Minute)
	if w.Check(mk("172.18.0.2:1", "203.0.113.9"), "CF-Connecting-IP", nil) {
		t.Fatal("second warning inside 10 minutes must be throttled")
	}
	now = now.Add(2 * time.Minute)
	if !w.Check(mk("172.18.0.2:1", "203.0.113.9"), "CF-Connecting-IP", nil) {
		t.Fatal("warning should return after the interval")
	}
}

func TestPrefixed(t *testing.T) {
	var got bool
	h := StripBase("/waystation", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = Prefixed(r) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/waystation/api/state", nil))
	if !got {
		t.Error("request via the prefix must report Prefixed")
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/state", nil))
	if got {
		t.Error("request without the prefix must not report Prefixed")
	}
}

func TestStripBase(t *testing.T) {
	var seen string
	h := StripBase("/waystation", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.URL.Path }))
	for in, want := range map[string]string{
		"/waystation/api/state": "/api/state",
		"/waystation/":          "/",
		"/api/state":            "/api/state",
		"/waystationx/y":        "/waystationx/y", // not a prefix match
	} {
		seen = ""
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", in, nil))
		if seen != want {
			t.Errorf("%s -> %q, want %q", in, seen, want)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/waystation", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/waystation/" {
		t.Errorf("bare prefix: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if CleanBasePath(" waystation/ ") != "/waystation" || CleanBasePath("/") != "" {
		t.Error("CleanBasePath")
	}
}
