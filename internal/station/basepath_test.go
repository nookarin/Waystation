package station_test

import (
	"context"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/nookarin/waystation/internal/station"
	"github.com/nookarin/waystation/web"
)

// Behind a reverse proxy the app is published at https://host/waystation/.
func TestServedUnderBasePath(t *testing.T) {
	if _, err := fs.Stat(web.Dist(), "index.html"); err != nil {
		t.Skip("dashboard not built: run `npm run build` in web/app (CI does this)")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s, err := station.Start(ctx, station.Config{
		DataDir: t.TempDir(), BoardAddr: "127.0.0.1:0", ControlAddr: "127.0.0.1:0",
		MeshCIDR: "10.77.0.0/16", DisableMesh: true, Static: web.Dist(),
		BasePath: "/waystation", ClientIPHeader: "CF-Connecting-IP", AllowPublicClients: true,
		PublicURL: "https://nookarin.dev/waystation",
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); s.Close() })
	board, ctrl := "http://"+s.BoardAddr(), "http://"+s.ControlAddr()

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(c *http.Client, u string) (*http.Response, string) {
		t.Helper()
		resp, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	if resp, _ := get(noRedirect, board+"/waystation"); resp.StatusCode != 301 || resp.Header.Get("Location") != "/waystation/" {
		t.Fatalf("bare prefix: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body := get(http.DefaultClient, board+"/waystation/")
	if resp.StatusCode != 200 || !strings.Contains(body, `"./assets/`) || strings.Contains(body, `"/assets/`) {
		t.Fatalf("index under prefix must use relative asset URLs: %d %s", resp.StatusCode, body)
	}
	// Follow the first asset exactly as a browser would: relative to /waystation/.
	start := strings.Index(body, `"./assets/`) + len(`"./`)
	asset := body[start : start+strings.Index(body[start:], `"`)]
	if resp, _ := get(http.DefaultClient, board+"/waystation/"+asset); resp.StatusCode != 200 {
		t.Fatalf("%s under prefix: %d", asset, resp.StatusCode)
	}
	if resp, _ := get(http.DefaultClient, board+"/waystation/api/state"); resp.StatusCode != 200 {
		t.Fatalf("api under prefix: %d", resp.StatusCode)
	}
	// LAN access without the prefix keeps working.
	if resp, _ := get(http.DefaultClient, board+"/api/state"); resp.StatusCode != 200 {
		t.Fatalf("api without prefix: %d", resp.StatusCode)
	}
	// The control endpoint is reachable under the prefix and still serves no Board.
	if resp, _ := get(http.DefaultClient, ctrl+"/waystation/healthz"); resp.StatusCode != 200 {
		t.Fatalf("control healthz under prefix: %d", resp.StatusCode)
	}
	if resp, _ := get(http.DefaultClient, ctrl+"/waystation/api/state"); resp.StatusCode != 404 {
		t.Fatalf("control endpoint must not serve the Board under the prefix: %d", resp.StatusCode)
	}
}
