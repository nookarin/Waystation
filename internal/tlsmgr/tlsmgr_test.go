package tlsmgr

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func newTest(t *testing.T, ips ...string) *Local {
	t.Helper()
	l, err := NewLocal(filepath.Join(t.TempDir(), "tls"), []string{"nas.lan"})
	if err != nil {
		t.Fatal(err)
	}
	l.ifIPs = func() []net.IP {
		var out []net.IP
		for _, s := range ips {
			out = append(out, net.ParseIP(s))
		}
		return out
	}
	return l
}

func verify(t *testing.T, l *Local, cert *tls.Certificate, host string) error {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(l.CAPEM()) {
		t.Fatal("CA PEM did not parse")
	}
	_, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host})
	return err
}

func TestCertificateCoversIPsAndNames(t *testing.T) {
	l := newTest(t, "192.168.1.10", "10.77.0.1")
	c, err := l.certificate()
	if err != nil {
		t.Fatal(err)
	}
	// TLS-2: certificates include IP SANs, so https://<ip> verifies once the CA is trusted.
	for _, host := range []string{"192.168.1.10", "10.77.0.1", "127.0.0.1", "localhost", "nas.lan"} {
		if err := verify(t, l, c, host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	if err := verify(t, l, c, "192.168.1.99"); err == nil {
		t.Error("certificate must not cover an address it was not issued for")
	}
	if err := verify(t, l, c, "evil.example"); err == nil {
		t.Error("certificate must not cover unrelated names")
	}
	if c.Leaf.IsCA {
		t.Error("the server certificate must not be a CA")
	}
}

func TestCertificateFollowsIPChanges(t *testing.T) {
	l := newTest(t, "192.168.1.10")
	now := time.Now()
	l.now = func() time.Time { return now }
	first, _ := l.certificate()
	// DHCP hands the NAS a new address: after the recheck interval the cert is reissued.
	l.ifIPs = func() []net.IP { return []net.IP{net.ParseIP("192.168.1.55")} }
	if again, _ := l.certificate(); again != first {
		t.Fatal("certificate was reissued before the recheck interval")
	}
	now = now.Add(sanRecheckTime + time.Second)
	second, err := l.certificate()
	if err != nil || second == first {
		t.Fatalf("expected a new certificate after the IP changed: %v", err)
	}
	if err := verify(t, l, second, "192.168.1.55"); err != nil {
		t.Errorf("new address: %v", err)
	}
}

func TestCAPersistsAcrossRestarts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	a, err := NewLocal(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLocal(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("CA changed on restart: every device would have to trust it again")
	}
	if len(a.Fingerprint()) != 32*3-1 {
		t.Fatalf("fingerprint format: %q", a.Fingerprint())
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(dir, "ca.key")); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("CA key must be owner-only: %v %v", fi, err)
		}
	}
}

func TestExpiringLeafIsRenewed(t *testing.T) {
	l := newTest(t, "192.168.1.10")
	now := time.Now()
	l.now = func() time.Time { return now }
	first, _ := l.certificate()
	now = now.Add(leafValidity - renewBefore + time.Hour)
	second, err := l.certificate()
	if err != nil || second == first {
		t.Fatalf("near-expiry certificate not renewed: %v", err)
	}
}

func TestCorruptCAIsNotSilentlyReplaced(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if _, err := NewLocal(dir, nil); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("garbage"), 0o644)
	if _, err := NewLocal(dir, nil); err == nil {
		t.Fatal("a damaged CA must be reported, not replaced (that would silently break trust on every device)")
	}
}
