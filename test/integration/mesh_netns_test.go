//go:build integration && linux

// Package integration holds tests that need root and a real network stack.
//
// TestMeshNetns is the Phase 1 acceptance test (PRD section 12): it enrolls
// three devices belonging to two users, each in its own Linux network
// namespace with a real WireGuard tunnel, and checks that same-user devices
// reach each other and the Station, cross-user traffic is blocked, and
// revocation cuts a device off.
//
// Run (as root, e.g. from WSL):
//
//	go test -tags integration -count=1 -v ./test/integration/
package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// The test talks to the Station over the bridge address, not 127.0.0.1: under
// WSL2 "mirrored" networking, loopback connections inside the distro are
// refused even for trivial listeners, so loopback cannot be relied on.
const (
	bridge    = "wstbr0"
	hostIP    = "10.200.0.254"
	boardAddr = hostIP + ":18080"
	ctrlPort  = "18081"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type proc struct {
	cmd  *exec.Cmd
	out  *lockedBuf
	done chan struct{}
}

func startProc(t *testing.T, env []string, name string, args ...string) *proc {
	t.Helper()
	p := &proc{cmd: exec.Command(name, args...), out: &lockedBuf{}, done: make(chan struct{})}
	p.cmd.Env = append(os.Environ(), env...)
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	go func() { p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		<-p.done
		if t.Failed() {
			t.Logf("--- output of %s %v ---\n%s", name, args, p.out.String())
		}
	})
	return p
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func tryRun(name string, args ...string) bool { return exec.Command(name, args...).Run() == nil }

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", d, what)
}

func repoRoot(t *testing.T) string {
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

type api struct {
	t    *testing.T
	hc   *http.Client
	csrf string
}

func newAPI(t *testing.T) *api {
	jar, _ := cookiejar.New(nil)
	return &api{t: t, hc: &http.Client{Jar: jar, Timeout: 20 * time.Second}}
}

func (a *api) call(method, path string, body any) (int, map[string]any) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://"+boardAddr+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.csrf != "" {
		req.Header.Set("X-CSRF-Token", a.csrf)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	if c, ok := out["csrf"].(string); ok {
		a.csrf = c
	}
	return resp.StatusCode, out
}

func (a *api) must(method, path string, body any) map[string]any {
	a.t.Helper()
	code, out := a.call(method, path, body)
	if code/100 != 2 {
		a.t.Fatalf("%s %s = %d %v", method, path, code, out)
	}
	return out
}

type rider struct {
	ns, dir, ip, deviceID string
	up                    *proc
}

func TestMeshNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (network namespaces and TUN devices)")
	}
	for _, c := range []string{"ip", "ping", "curl", "go"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skipf("%s not found", c)
		}
	}

	// ---- build binaries ----
	root := repoRoot(t)
	bin := t.TempDir()
	for _, b := range []string{"waystationd", "way"} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(bin, b), "./cmd/"+b)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b, err, out)
		}
	}
	waystationd, way := filepath.Join(bin, "waystationd"), filepath.Join(bin, "way")

	// ---- network: three namespaces on one bridge ("the LAN") ----
	names := []string{"a1", "a2", "b1"}
	cleanup := func() {
		for _, n := range names {
			tryRun("ip", "netns", "del", "wst-"+n)
			tryRun("ip", "link", "del", "wsh-"+n)
		}
		tryRun("ip", "link", "del", bridge)
	}
	cleanup()
	t.Cleanup(cleanup)
	run(t, "ip", "link", "add", bridge, "type", "bridge")
	run(t, "ip", "addr", "add", hostIP+"/24", "dev", bridge)
	run(t, "ip", "link", "set", bridge, "up")
	// firewalld (the Fedora default) rejects traffic arriving on interfaces it
	// does not know, which looks like "no route to host". Trust only this
	// throwaway test bridge, at runtime only (it vanishes with the interface).
	if _, err := exec.LookPath("firewall-cmd"); err == nil && tryRun("firewall-cmd", "--state") {
		run(t, "firewall-cmd", "--zone=trusted", "--add-interface="+bridge)
		t.Cleanup(func() { tryRun("firewall-cmd", "--zone=trusted", "--remove-interface="+bridge) })
	}
	for i, n := range names {
		ns := "wst-" + n
		run(t, "ip", "netns", "add", ns)
		run(t, "ip", "link", "add", "wsh-"+n, "type", "veth", "peer", "name", "wsp-"+n)
		run(t, "ip", "link", "set", "wsp-"+n, "netns", ns)
		run(t, "ip", "link", "set", "wsh-"+n, "master", bridge)
		run(t, "ip", "link", "set", "wsh-"+n, "up")
		run(t, "ip", "-n", ns, "addr", "add", fmt.Sprintf("10.200.0.%d/24", 11+i), "dev", "wsp-"+n)
		run(t, "ip", "-n", ns, "link", "set", "wsp-"+n, "up")
		run(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}

	// ---- Station ----
	station := startProc(t, []string{
		"WAYSTATION_DATA=" + t.TempDir(),
		"WAYSTATION_BOARD_ADDR=0.0.0.0:18080",
		"WAYSTATION_CONTROL_ADDR=0.0.0.0:" + ctrlPort,
		"WAYSTATION_WG_PORT=51820",
		"WAYSTATION_PUBLIC_URL=http://" + hostIP + ":" + ctrlPort,
	}, waystationd)
	eventually(t, 20*time.Second, "station to listen", func() bool {
		resp, err := http.Get("http://" + hostIP + ":" + ctrlPort + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})
	var setupCode string
	eventually(t, 5*time.Second, "setup code in the station log", func() bool {
		m := regexp.MustCompile(`setup_code=([A-Z0-9-]+)`).FindStringSubmatch(station.out.String())
		if m != nil {
			setupCode = m[1]
		}
		return setupCode != ""
	})

	admin := newAPI(t)
	admin.must("POST", "/api/setup", map[string]string{"setup_code": setupCode, "username": "admin", "password": "a long admin password"})
	mkUser := func(name string) *api {
		inv := admin.must("POST", "/api/invites", map[string]string{})["invite_code"].(string)
		u := newAPI(t)
		u.must("POST", "/api/register", map[string]string{"username": name, "password": name + " long password", "invite_code": inv})
		return u
	}
	alice, bob := mkUser("alice"), mkUser("bob")
	owners := map[string]*api{"a1": alice, "a2": alice, "b1": bob}

	// ---- riders: join + up, each inside its namespace ----
	riders := map[string]*rider{}
	for _, n := range names {
		r := &rider{ns: "wst-" + n, dir: t.TempDir()}
		ticket := owners[n].must("POST", "/api/tickets", map[string]string{})["ticket"].(string)
		out := run(t, "ip", "netns", "exec", r.ns, way, "join", ticket, "--state-dir", r.dir, "--name", n)
		t.Logf("%s: %s", n, strings.ReplaceAll(strings.TrimSpace(out), "\n", " | "))
		var st struct {
			MeshIP   string `json:"mesh_ip"`
			DeviceID string `json:"device_id"`
		}
		b, _ := os.ReadFile(filepath.Join(r.dir, "state.json"))
		json.Unmarshal(b, &st)
		r.ip, r.deviceID = st.MeshIP, st.DeviceID
		riders[n] = r
	}
	for _, n := range names {
		r := riders[n]
		r.up = startProc(t, nil, "ip", "netns", "exec", r.ns, way, "up", "--state-dir", r.dir)
		eventually(t, 15*time.Second, n+" tunnel interface", func() bool {
			out, _ := exec.Command("ip", "-n", r.ns, "-4", "-o", "addr", "show", "dev", "way0").CombinedOutput()
			return strings.Contains(string(out), r.ip+"/16")
		})
	}
	a1, a2, b1 := riders["a1"], riders["a2"], riders["b1"]
	t.Logf("mesh addresses: a1=%s a2=%s b1=%s", a1.ip, a2.ip, b1.ip)

	ping := func(from *rider, to string, count int) bool {
		return exec.Command("ip", "netns", "exec", from.ns, "ping", "-c", fmt.Sprint(count), "-W", "2", "-n", to).Run() == nil
	}

	// ---- ACL-1: same-user devices reach each other (direct, same LAN: NET-4) ----
	eventually(t, 25*time.Second, "a1 -> a2 ping over the mesh", func() bool { return ping(a1, a2.ip, 1) })
	eventually(t, 25*time.Second, "a2 -> a1 ping over the mesh", func() bool { return ping(a2, a1.ip, 1) })

	// ---- devices reach the Station's mesh address and services ----
	eventually(t, 25*time.Second, "a1 -> station mesh ping", func() bool { return ping(a1, "10.77.0.1", 1) })
	eventually(t, 25*time.Second, "b1 -> station mesh ping", func() bool { return ping(b1, "10.77.0.1", 1) })
	curl := func(from *rider) (string, error) {
		out, err := exec.Command("ip", "netns", "exec", from.ns, "curl", "-sS", "--max-time", "5",
			"http://10.77.0.1:8080/api/state").CombinedOutput()
		return string(out), err
	}
	for _, r := range []*rider{a1, b1} {
		out, err := curl(r)
		if err != nil || !strings.Contains(out, `"registration_mode"`) {
			t.Fatalf("%s could not reach the Departures Board over the mesh: %v %s", r.ns, err, out)
		}
	}

	// ---- cross-user traffic is blocked, in both directions ----
	for i := 0; i < 3; i++ {
		if ping(a1, b1.ip, 1) {
			t.Fatalf("a1 (alice) reached b1 (bob) at %s: cross-user traffic must be denied", b1.ip)
		}
		if ping(b1, a1.ip, 1) {
			t.Fatalf("b1 (bob) reached a1 (alice) at %s: cross-user traffic must be denied", a1.ip)
		}
		if ping(a2, b1.ip, 1) {
			t.Fatalf("a2 reached b1: cross-user traffic must be denied")
		}
	}
	// the Station's Board is not exposed on the LAN side to non-LAN origins, and the
	// control endpoint serves no dashboard
	if resp, err := http.Get("http://" + hostIP + ":" + ctrlPort + "/api/state"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("control endpoint exposed the Board API")
		}
	}

	// ---- DEV-4: revocation takes effect for peers and for the device itself ----
	admin.must("DELETE", "/api/devices/"+a2.deviceID, nil)
	eventually(t, 20*time.Second, "a1 loses a2 after revocation", func() bool { return !ping(a1, a2.ip, 1) })
	select {
	case <-a2.up.done:
	case <-time.After(30 * time.Second):
		t.Fatal("revoked device's `way up` kept running")
	}
	if !strings.Contains(a2.up.out.String(), "rejected") && !strings.Contains(a2.up.out.String(), "revoked") {
		t.Logf("note: revoked rider output: %s", a2.up.out.String())
	}
	// unaffected devices keep working
	eventually(t, 15*time.Second, "a1 still reaches the station", func() bool { return ping(a1, "10.77.0.1", 1) })
}
