// waystationd is the Station: control plane, mesh endpoint and Departures
// Board in one process.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nookarin/waystation/internal/netutil"
	"github.com/nookarin/waystation/internal/station"
	"github.com/nookarin/waystation/web"
)

var version = "dev"

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	v := strings.ToLower(os.Getenv(key))
	return v == "1" || v == "true" || v == "yes"
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe the local control endpoint and exit 0 if healthy (for container health checks)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("waystationd", version)
		return
	}
	controlAddr := env("WAYSTATION_CONTROL_ADDR", ":8081")
	if *healthcheck {
		os.Exit(probe(controlAddr))
	}

	level := slog.LevelInfo
	if strings.EqualFold(os.Getenv("WAYSTATION_LOG_LEVEL"), "debug") {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	boardAddr := env("WAYSTATION_BOARD_ADDR", ":8080")
	if strings.EqualFold(boardAddr, "off") {
		boardAddr = ""
	}
	for _, k := range []string{"WAYSTATION_DOMAIN", "WAYSTATION_DNS_PROVIDER"} {
		if os.Getenv(k) != "" {
			log.Warn("setting is not used yet (automatic certificates arrive in a later release)", "var", k)
		}
	}

	// HTTPS with the Station's own CA (TLS-2): on by default, "off" disables it.
	tlsAddr := env("WAYSTATION_TLS_ADDR", ":8443")
	if strings.EqualFold(tlsAddr, "off") {
		tlsAddr = ""
	}
	var tlsHosts []string
	for _, h := range strings.Split(os.Getenv("WAYSTATION_TLS_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			tlsHosts = append(tlsHosts, h)
		}
	}

	// DEV-5: device keys last 180 days by default; 0 turns expiry off.
	keyLifetime := time.Duration(envInt("WAYSTATION_DEVICE_KEY_DAYS", 180)) * 24 * time.Hour
	if keyLifetime == 0 {
		keyLifetime = -1
	}

	// Signal Box (REL-1..4): UDP (also answers STUN) on :51822, and WebSocket on
	// the control endpoint. "off" turns a transport off. (51821 is the Rider's
	// default WireGuard port, and a Rider may run on the same machine.)
	relayAddr := env("WAYSTATION_RELAY_ADDR", ":51822")
	if strings.EqualFold(relayAddr, "off") {
		relayAddr = ""
	}
	relayWS := !strings.EqualFold(env("WAYSTATION_RELAY_WS", "true"), "false")

	trusted, err := netutil.ParsePrefixes(os.Getenv("WAYSTATION_TRUSTED_PROXIES"))
	if err != nil {
		log.Error("WAYSTATION_TRUSTED_PROXIES", "err", err)
		os.Exit(1)
	}

	if hdr := os.Getenv("WAYSTATION_CLIENT_IP_HEADER"); hdr != "" && len(trusted) == 0 {
		log.Warn("WAYSTATION_CLIENT_IP_HEADER is set but WAYSTATION_TRUSTED_PROXIES is empty: "+
			"only loopback proxies may set the header, so behind a containerised proxy (cloudflared) it will be ignored "+
			"and every remote client will share one rate-limit key; set WAYSTATION_TRUSTED_PROXIES to the proxy's address (a /32)",
			"header", hdr)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("starting waystationd", "version", version)
	s, err := station.Start(ctx, station.Config{
		DataDir:            env("WAYSTATION_DATA", "/data"),
		BoardAddr:          boardAddr,
		ControlAddr:        controlAddr,
		WGPort:             envInt("WAYSTATION_WG_PORT", 51820),
		MeshBoardPort:      envInt("WAYSTATION_MESH_BOARD_PORT", 8080),
		MeshCIDR:           env("WAYSTATION_MESH_CIDR", "10.77.0.0/16"),
		PublicURL:          os.Getenv("WAYSTATION_PUBLIC_URL"),
		SecureCookies:      envBool("WAYSTATION_SECURE_COOKIES"),
		AllowPublicClients: envBool("WAYSTATION_ALLOW_PUBLIC_CLIENTS"),
		BasePath:           netutil.CleanBasePath(os.Getenv("WAYSTATION_BASE_PATH")),
		ClientIPHeader:     os.Getenv("WAYSTATION_CLIENT_IP_HEADER"),
		TrustedProxies:     trusted,
		TLSAddr:            tlsAddr,
		TLSHosts:           tlsHosts,
		DeviceKeyLifetime:  keyLifetime,
		RelayAddr:          relayAddr,
		RelayUDPAdvertise:  os.Getenv("WAYSTATION_RELAY_UDP_ADVERTISE"),
		RelayWS:            relayWS,
		RelayBytesPerSec:   envInt("WAYSTATION_RELAY_RATE_KB", 0) << 10,
		WGEndpoint:         os.Getenv("WAYSTATION_WG_ENDPOINT"),
		MaxUploadBytes:     int64(envInt("WAYSTATION_MAX_UPLOAD_MB", 0)) << 20,
		Static:             web.Dist(),
		Log:                log,
	})
	if err != nil {
		log.Error("cannot start", "err", err)
		os.Exit(1)
	}
	<-ctx.Done()
	log.Info("shutting down")
	s.Close()
}

// probe checks the control endpoint's /healthz on loopback.
func probe(controlAddr string) int {
	_, port, err := net.SplitHostPort(controlAddr)
	if err != nil {
		return 1
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
