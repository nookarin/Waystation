// Package station assembles the Station: store, accounts, enrollment, mesh,
// control endpoint and the Departures Board, in one process.
package station

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nookarin/waystation/internal/accounts"
	"github.com/nookarin/waystation/internal/board"
	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/lockers"
	"github.com/nookarin/waystation/internal/mesh"
	"github.com/nookarin/waystation/internal/netutil"
	"github.com/nookarin/waystation/internal/signalbox"
	"github.com/nookarin/waystation/internal/store"
	"github.com/nookarin/waystation/internal/tickets"
	"github.com/nookarin/waystation/internal/tlsmgr"
	"github.com/nookarin/waystation/internal/whistle"
)

// Config configures a Station.
type Config struct {
	DataDir string
	// BoardAddr is the LAN listener for the Departures Board. Empty disables it
	// (the Board is then reachable over the mesh only). See PRD 4.1.4.
	BoardAddr string
	// ControlAddr is the public control endpoint.
	ControlAddr string
	// WGPort is the Station's WireGuard UDP port.
	WGPort int
	// MeshBoardPort is the Board's port on the mesh address.
	MeshBoardPort int
	MeshCIDR      string
	// PublicURL is the control URL embedded in tickets. If empty, it is derived
	// from the Host the admin used to open the Board.
	PublicURL          string
	SecureCookies      bool
	AllowPublicClients bool
	// BasePath publishes the Board and control endpoint under a URL prefix such as
	// "/waystation" (requests without the prefix still work, for LAN use).
	BasePath string
	// ClientIPHeader is a header set by a reverse proxy on this host, e.g. CF-Connecting-IP.
	ClientIPHeader string
	// TrustedProxies lists the proxies allowed to set ClientIPHeader (default:
	// loopback only). A cloudflared container on a Docker bridge needs that
	// bridge's gateway/subnet here.
	TrustedProxies []netip.Prefix
	// MaxUploadBytes caps one resumable upload or WebDAV file write (0 = unlimited).
	MaxUploadBytes int64
	// TLSAddr enables HTTPS for the Board using a Station-generated local CA
	// (TLS-2). Empty disables it. TLSHosts adds names/IPs to the certificate.
	TLSAddr  string
	TLSHosts []string
	// RelayAddr is the UDP address of the Signal Box, which also answers STUN
	// (NET-5, REL-2). Empty or "off" disables the UDP transport.
	RelayAddr string
	// RelayUDPAdvertise is what devices are told: "" = the control host on the
	// bound port, "off" = no UDP relay (for example behind a Cloudflare Tunnel,
	// which carries no UDP), or "host:port" for a standalone Signal Box (REL-3b).
	RelayUDPAdvertise string
	// RelayWS serves the Signal Box over WebSocket on the control endpoint
	// (REL-2, REL-3c).
	RelayWS bool
	// RelayBytesPerSec limits each device's relayed traffic (REL-4; 0 = default).
	RelayBytesPerSec int
	// WGEndpoint is advertised as where the Station's WireGuard UDP port can be
	// reached directly: "" = the control host, "off" = nowhere, or "host:port".
	WGEndpoint string
	// DeviceKeyLifetime is how long device keys last from enrollment or renewal
	// (DEV-5). Zero uses the default (180 days); negative means they never expire.
	DeviceKeyLifetime time.Duration
	// ExpirySweep is how often the Station looks for devices whose keys just
	// expired (default 30s).
	ExpirySweep time.Duration
	// DisableMesh skips starting WireGuard (tests that only exercise HTTP).
	DisableMesh bool
	Static      fs.FS
	Log         *slog.Logger
}

// Station is a running Station.
type Station struct {
	cfg     Config
	log     *slog.Logger
	store   *store.Store
	keys    *identity.Keys
	devices *devices.Service
	control *control.Server
	board   *board.Board
	mesh    *mesh.Station

	hub       *signalbox.Hub
	relayAuth *relayAuth
	relayPC   net.PacketConn

	stop      chan struct{} // closed on Close, ends background loops
	activeSig string        // identifies the device set last synced (guarded by syncMu)

	tls                *tlsmgr.Local
	boardLn, controlLn net.Listener
	tlsLn              net.Listener
	servers            []*http.Server
	wg                 sync.WaitGroup
	syncMu             sync.Mutex
	closeOnce          sync.Once
}

// Start brings the Station up. It returns once listeners are bound.
func Start(ctx context.Context, cfg Config) (*Station, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.MeshBoardPort == 0 {
		cfg.MeshBoardPort = 8080
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "waystation.db"))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	s := &Station{cfg: cfg, log: cfg.Log, store: st, stop: make(chan struct{})}
	fail := func(err error) (*Station, error) { s.Close(); return nil, err }

	if s.keys, err = identity.LoadOrCreate(filepath.Join(cfg.DataDir, "station-keys.json")); err != nil {
		return fail(fmt.Errorf("station keys: %w", err))
	}
	acc, err := accounts.NewService(st.DB, st)
	if err != nil {
		return fail(err)
	}
	tk := tickets.NewService(st.DB)
	if s.devices, err = devices.NewService(st.DB, tk, cfg.MeshCIDR); err != nil {
		return fail(err)
	}
	// The Station's own keys are public (they are in every netmap); no device may claim them.
	s.devices.Reserve(identity.B64(s.keys.WGPublic[:]), identity.B64(s.keys.SignPublic))
	switch {
	case cfg.DeviceKeyLifetime < 0:
		s.devices.SetKeyLifetime(0)
	case cfg.DeviceKeyLifetime > 0:
		s.devices.SetKeyLifetime(cfg.DeviceKeyLifetime)
	}
	relayWS, relayInfo, err := s.startRelay(ctx)
	if err != nil {
		return fail(err)
	}
	s.control = control.NewServer(control.Config{
		Relay: relayWS, RelayInfo: relayInfo, WGEndpoint: cfg.WGEndpoint,
		Devices: s.devices, Keys: s.keys, WGPort: cfg.WGPort, ClientIPHeader: cfg.ClientIPHeader, TrustedProxies: cfg.TrustedProxies, OnChange: s.changed, Log: s.log,
		Whistle: func(ctx context.Context, from *devices.Device, target string) (int, error) {
			t, err := s.devices.FindByName(ctx, from.UserID, target)
			if err != nil {
				return 0, errors.New("no device with that name")
			}
			if t.MAC == "" {
				return 0, errors.New("that device has no MAC address on file")
			}
			if ok, why := whistle.Available(); !ok {
				return 0, errors.New("Wake-on-LAN unavailable: " + why)
			}
			n, err := whistle.Send(t.MAC)
			if err != nil {
				return 0, errors.New("could not send the wake packet")
			}
			s.log.Info("whistle", "device", t.ID, "name", t.Name, "by-device", from.ID)
			return n, nil
		},
	})

	// Control endpoint first, so its real port is known for tickets.
	if s.controlLn, err = net.Listen("tcp", cfg.ControlAddr); err != nil {
		return fail(fmt.Errorf("control listener: %w", err))
	}
	controlPort := s.controlLn.Addr().(*net.TCPAddr).Port

	if cfg.TLSAddr != "" {
		hosts := append([]string{}, cfg.TLSHosts...)
		// Devices reach the Board by the Station's mesh address, so it must be in the certificate.
		hosts = append(hosts, s.devices.StationIP().String())
		if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
		}
		if s.tls, err = tlsmgr.NewLocal(filepath.Join(cfg.DataDir, "tls"), hosts); err != nil {
			return fail(fmt.Errorf("local CA: %w", err))
		}
	}
	lk, err := lockers.NewService(cfg.DataDir, st.DB, s.log)
	if err != nil {
		return fail(err)
	}
	lk.RunScanner(ctx, 10*time.Minute) // LCK-13: disk is the source of truth
	s.board, err = board.New(ctx, board.Config{
		Lockers: lk, MaxUploadBytes: cfg.MaxUploadBytes, TLS: s.tls,
		Accounts: acc, Devices: s.devices, Tickets: tk, Control: s.control, Keys: s.keys,
		OnChange: s.changed, Relayed: s.relayedDevices, Probe: s.probeDevice, SecureCookies: cfg.SecureCookies, AllowPublicClients: cfg.AllowPublicClients,
		ClientIPHeader: cfg.ClientIPHeader, TrustedProxies: cfg.TrustedProxies, BasePath: cfg.BasePath,
		Static: cfg.Static, Log: s.log, BoardTLSURL: boardTLSURL(s.tls != nil, cfg.TLSAddr, s.devices.StationIP().String()),
		ControlURL: func(r *http.Request) string {
			if cfg.PublicURL != "" {
				return cfg.PublicURL
			}
			host, _, err := net.SplitHostPort(r.Host)
			if err != nil {
				host = r.Host
			}
			return "http://" + net.JoinHostPort(host, strconv.Itoa(controlPort))
		},
	})
	if err != nil {
		return fail(err)
	}

	if !cfg.DisableMesh {
		if s.mesh, err = mesh.NewStation(s.keys.WGPrivate, s.devices.StationIP(), cfg.WGPort); err != nil {
			return fail(fmt.Errorf("start mesh: %w", err))
		}
		if s.hub != nil {
			// The Station joins its own Signal Box in-process, so devices that
			// cannot reach its WireGuard port directly are still served.
			local, err := s.hub.AttachLocal(s.keys.WGPublic)
			if err != nil {
				return fail(fmt.Errorf("attach relay: %w", err))
			}
			s.mesh.AttachRelay(local)
		}
		if err := s.syncMesh(ctx); err != nil {
			return fail(err)
		}
		ln, err := s.mesh.ListenTCP(cfg.MeshBoardPort)
		if err != nil {
			return fail(fmt.Errorf("mesh board listener: %w", err))
		}
		s.serve(ln, netutil.StripBase(cfg.BasePath, s.board.Handler()), "board (mesh)")
		s.log.Info("mesh up", "mesh_ip", s.devices.StationIP(), "wg_port", cfg.WGPort, "board_port", cfg.MeshBoardPort)
		// The same HTTPS Board on the mesh: the Android app opens it by the mesh
		// address and pins the Station's CA (AND-3). The host listener below is
		// not reachable through the mesh, which has its own network stack.
		if s.tls != nil {
			if port := tlsPort(cfg.TLSAddr); port > 0 && port != cfg.MeshBoardPort {
				mln, err := s.mesh.ListenTCP(port)
				if err != nil {
					return fail(fmt.Errorf("mesh HTTPS listener: %w", err))
				}
				s.serve(tls.NewListener(mln, s.tls.TLSConfig()), netutil.StripBase(cfg.BasePath, s.board.Handler()), "board (mesh HTTPS)")
			}
		}
	} else {
		s.log.Warn("mesh disabled")
		if err := s.syncMesh(ctx); err != nil { // still load the relay's device snapshot
			return fail(err)
		}
	}

	if s.tls != nil {
		// A busy port must not stop the Station: plain HTTP still works on the LAN.
		if ln, err := net.Listen("tcp", cfg.TLSAddr); err != nil {
			s.log.Warn("HTTPS listener disabled", "addr", cfg.TLSAddr, "err", err)
		} else {
			s.tlsLn = ln
			s.serve(tls.NewListener(ln, s.tls.TLSConfig()), netutil.StripBase(cfg.BasePath, s.board.Handler()), "board (HTTPS)")
			s.log.Info("Departures Board listening with HTTPS (local CA)", "addr", ln.Addr().String(), "ca_fingerprint", s.tls.Fingerprint())
		}
	}

	if cfg.BoardAddr != "" {
		if s.boardLn, err = net.Listen("tcp", cfg.BoardAddr); err != nil {
			return fail(fmt.Errorf("board listener: %w", err))
		}
		s.serve(s.boardLn, netutil.StripBase(cfg.BasePath, s.board.Handler()), "board (LAN)")
		s.log.Info("Departures Board listening on the LAN", "addr", s.boardLn.Addr().String())
	} else {
		s.log.Info("LAN listener disabled: the Board is reachable over the mesh only")
	}
	s.serve(s.controlLn, netutil.StripBase(cfg.BasePath, s.control.Handler()), "control")
	s.log.Info("control endpoint listening", "addr", s.controlLn.Addr().String())

	s.wg.Add(1)
	go s.sweepExpired()

	go func() { <-ctx.Done(); s.Close() }()
	return s, nil
}

// sweepExpired notices devices whose keys have just expired (DEV-5). Expiry is
// a matter of the clock, not an event, so without this an expired device would
// stay in netmaps, in the Station's own WireGuard peers and on the relay until
// the next unrelated change.
func (s *Station) sweepExpired() {
	defer s.wg.Done()
	every := s.cfg.ExpirySweep
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		devs, err := s.devices.ListActive(ctx)
		cancel()
		if err != nil {
			continue
		}
		s.syncMu.Lock()
		same := deviceSig(devs) == s.activeSig
		s.syncMu.Unlock()
		if !same {
			s.changed()
		}
	}
}

// deviceSig identifies a set of devices, to tell whether it changed.
func deviceSig(devs []*devices.Device) string {
	ids := make([]string, len(devs))
	for i, d := range devs {
		ids[i] = d.ID
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

func (s *Station) serve(ln net.Listener, h http.Handler, name string) {
	srv := &http.Server{
		Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	s.servers = append(s.servers, srv)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("server stopped", "server", name, "err", err)
		}
	}()
}

// changed reacts to any enrollment, revocation, rename or endpoint change:
// update the Station's own WireGuard peers and push new maps to Riders.
func (s *Station) changed() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.syncMesh(ctx); err != nil {
		s.log.Error("syncing mesh peers failed", "err", err)
	}
	s.control.Notify()
}

func (s *Station) syncMesh(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	devs, err := s.devices.ListActive(ctx)
	if err != nil {
		return err
	}
	s.activeSig = deviceSig(devs)
	if s.relayAuth != nil {
		s.relayAuth.refresh(devs)
		s.hub.Recheck() // a revoked device loses its relay session now
	}
	if s.mesh == nil {
		return nil
	}
	peers := make([]mesh.StationPeer, 0, len(devs))
	for _, d := range devs {
		k, err := identity.DecodeKey32(d.WGPublic)
		ip, err2 := netip.ParseAddr(d.MeshIP)
		if err != nil || err2 != nil {
			continue
		}
		peers = append(peers, mesh.StationPeer{PublicKey: k, MeshIP: ip, Candidates: candidates(d.Endpoints)})
	}
	return s.mesh.SetPeers(peers)
}

// BoardAddr is the bound LAN listener address ("" if disabled).
func (s *Station) BoardAddr() string {
	if s.boardLn == nil {
		return ""
	}
	return s.boardLn.Addr().String()
}

// TLSAddr is the bound HTTPS address ("" if HTTPS is off or could not bind).
func (s *Station) TLSAddr() string {
	if s.tlsLn == nil {
		return ""
	}
	return s.tlsLn.Addr().String()
}

// CAFingerprint is the local CA's SHA-256 fingerprint ("" if HTTPS is off).
func (s *Station) CAFingerprint() string {
	if s.tls == nil {
		return ""
	}
	return s.tls.Fingerprint()
}

// ControlAddr is the bound control endpoint address.
func (s *Station) ControlAddr() string { return s.controlLn.Addr().String() }

// Board exposes the Board (tests read the setup code from it).
func (s *Station) Board() *board.Board { return s.board }

// Keys returns the Station's keys.
func (s *Station) Keys() *identity.Keys { return s.keys }

// Close stops everything. It is safe to call more than once.
func (s *Station) Close() { s.closeOnce.Do(s.close) }

func (s *Station) close() {
	close(s.stop)
	for _, srv := range s.servers {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		srv.Shutdown(ctx)
		cancel()
	}
	if s.controlLn != nil {
		s.controlLn.Close()
	}
	if s.tlsLn != nil {
		s.tlsLn.Close()
	}
	if s.relayPC != nil {
		s.relayPC.Close()
	}
	s.wg.Wait()
	if s.mesh != nil {
		s.mesh.Close()
		s.mesh = nil
	}
	if s.store != nil {
		s.store.Close()
		s.store = nil
	}
}

// boardTLSURL is the Board's HTTPS address on the mesh, for tickets ("" if off).
func boardTLSURL(enabled bool, tlsAddr, stationIP string) string {
	if !enabled || stationIP == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(tlsAddr)
	if err != nil || port == "" {
		return ""
	}
	return "https://" + net.JoinHostPort(stationIP, port)
}

// tlsPort is the port in a listen address such as ":8443" (0 if none).
func tlsPort(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}
