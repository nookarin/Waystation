package board

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestIsPrivate(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "10.77.0.5": true, "192.168.1.20": true, "172.16.5.5": true, "172.31.255.1": true,
		"169.254.1.1": true, "100.64.0.9": true, "::1": true, "fd00::1": true, "::ffff:192.168.1.5": true,
		"8.8.8.8": false, "203.0.113.7": false, "172.32.0.1": false, "100.128.0.1": false, "2001:db8::1": false,
	} {
		if got := isPrivate(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isPrivate(%s) = %v, want %v", addr, got, want)
		}
	}
}

// The Board must never act as a public login page (4.1.4).
func TestLanOnlyRejectsPublicClients(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	b := &Board{cfg: Config{}}
	h := b.lanOnly(ok)
	for remote, want := range map[string]int{
		"192.168.1.20:5000": 200, "10.77.0.2:5000": 200, "127.0.0.1:1": 200,
		"8.8.8.8:5000": 403, "203.0.113.7:1": 403, "[2001:db8::1]:1": 403, "garbage": 403,
	} {
		req := httptest.NewRequest("GET", "/api/state", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("client %s: status %d, want %d", remote, rec.Code, want)
		}
	}
	// X-Forwarded-For must not be trusted to claim a private address.
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "8.8.8.8:1"
	req.Header.Set("X-Forwarded-For", "192.168.1.5")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatal("spoofed X-Forwarded-For bypassed the LAN restriction")
	}
	// Explicit opt-out.
	open := (&Board{cfg: Config{AllowPublicClients: true}}).lanOnly(ok)
	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "8.8.8.8:1"
	rec = httptest.NewRecorder()
	open.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatal("AllowPublicClients should disable the restriction")
	}
}

func TestSetupCodeShapeAndNormalization(t *testing.T) {
	a, err := newSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newSetupCode()
	if a == b {
		t.Fatal("setup codes must be random")
	}
	if len(a) != 14 || strings.Count(a, "-") != 2 {
		t.Fatalf("unexpected code shape %q", a)
	}
	if normalizeCode(strings.ToLower(strings.ReplaceAll(a, "-", " "))) != a {
		t.Fatalf("normalizeCode did not recover %q", a)
	}
	if normalizeCode("short") == a {
		t.Fatal("garbage normalised to a valid code")
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := secureHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/state", nil))
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
	} {
		if rec.Header().Get(k) != want {
			t.Errorf("%s = %q, want %q", k, rec.Header().Get(k), want)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, must := range []string{"default-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, must) {
			t.Errorf("CSP %q lacks %q", csp, must)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP must not allow inline script: %q", csp)
	}
}
