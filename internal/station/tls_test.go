package station_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/nookarin/waystation/internal/station"
	"github.com/nookarin/waystation/web"
)

// TLS-2: with no domain, the Station serves HTTPS from its own CA, and the CA
// is downloadable so a device can trust it.
func TestBoardOverLocalCAHTTPS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s, err := station.Start(ctx, station.Config{
		DataDir: t.TempDir(), BoardAddr: "127.0.0.1:0", ControlAddr: "127.0.0.1:0", TLSAddr: "127.0.0.1:0",
		MeshCIDR: "10.77.0.0/16", DisableMesh: true, Static: web.Dist(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); s.Close() })
	if s.TLSAddr() == "" || s.CAFingerprint() == "" {
		t.Fatal("HTTPS did not start")
	}

	// Fetch the CA over plain HTTP (the bootstrap step), then trust only it.
	resp, err := http.Get("http://" + s.BoardAddr() + "/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	pool := x509.NewCertPool()
	if resp.StatusCode != 200 || !pool.AppendCertsFromPEM(ca) {
		t.Fatalf("CA download: %d", resp.StatusCode)
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	// Connecting by IP address works because the certificate has IP SANs.
	r, err := hc.Get("https://" + s.TLSAddr() + "/api/state")
	if err != nil {
		t.Fatalf("HTTPS by IP with the CA trusted: %v", err)
	}
	r.Body.Close()
	if r.TLS == nil || r.StatusCode != 200 {
		t.Fatalf("status %d, tls %v", r.StatusCode, r.TLS)
	}
	// Without trusting the CA the connection is refused.
	if _, err := (&http.Client{}).Get("https://" + s.TLSAddr() + "/api/state"); err == nil {
		t.Fatal("an untrusting client accepted the certificate")
	}
}

// The Android app reaches the Board by the Station's mesh address, so that
// address must be in the certificate even though no host interface carries it.
func TestCertificateNamesTheMeshAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s, err := station.Start(ctx, station.Config{
		DataDir: t.TempDir(), BoardAddr: "127.0.0.1:0", ControlAddr: "127.0.0.1:0", TLSAddr: "127.0.0.1:0",
		MeshCIDR: "10.77.0.0/16", DisableMesh: true, Static: web.Dist(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); s.Close() })
	conn, err := tls.Dial("tcp", s.TLSAddr(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, ip := range conn.ConnectionState().PeerCertificates[0].IPAddresses {
		if ip.String() == "10.77.0.1" {
			return
		}
	}
	t.Fatalf("certificate IPs %v do not include the mesh address 10.77.0.1", conn.ConnectionState().PeerCertificates[0].IPAddresses)
}
