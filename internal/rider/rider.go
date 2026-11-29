// Package rider is the headless device agent behind the `way` CLI: it enrolls
// with a ticket, keeps a signed control connection to the Station and applies
// the network maps the Station pushes.
package rider

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/mesh"
	"github.com/nookarin/waystation/internal/signalbox"
	"github.com/nookarin/waystation/internal/tickets"
)

// DefaultListenPort is the UDP port a Rider's WireGuard device listens on.
const DefaultListenPort = 51821

// ErrRejected means the Station refused this device's credentials (revoked).
var ErrRejected = errors.New("the station rejected this device; it may have been revoked (run `way leave`, then join again with a new ticket)")

// ErrKeyExpired means this device's keys expired (DEV-5). Nothing is lost: the
// owner renews the device in the Departures Board and it reconnects by itself.
var ErrKeyExpired = errors.New("this device's keys have expired; renew the device in the Departures Board (Devices > Renew), then run `way up` again")

// State is a Rider's persisted enrollment.
type State struct {
	StationURL string `json:"station_url"`
	StationKey string `json:"station_key"` // base64 Ed25519, pinned from the ticket
	DeviceID   string `json:"device_id"`
	Name       string `json:"name"`
	MeshIP     string `json:"mesh_ip"`
	MeshCIDR   string `json:"mesh_cidr"`
	ListenPort int    `json:"listen_port"`
}

const (
	stateFile = "state.json"
	keysFile  = "keys.json"
)

// DefaultDir is where a Rider keeps its state unless told otherwise.
func DefaultDir() string {
	if d := os.Getenv("WAY_STATE_DIR"); d != "" {
		return d
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "way")
	}
	return ".way"
}

// Load reads state and keys from dir.
func Load(dir string) (*State, *identity.Keys, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, errors.New("this device has not joined a station yet (run `way join <ticket>`)")
		}
		return nil, nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, nil, fmt.Errorf("state file: %w", err)
	}
	keys, err := identity.LoadOrCreate(filepath.Join(dir, keysFile))
	if err != nil {
		return nil, nil, err
	}
	return &st, keys, nil
}

// Leave forgets the enrollment (keys and state).
func Leave(dir string) error {
	var errs []error
	for _, f := range []string{stateFile, keysFile, "status.json"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func saveJSON(path string, v any) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var nonLabel = regexp.MustCompile(`[^a-z0-9-]+`)

// DefaultName derives a device name from the hostname.
func DefaultName() string {
	h, _ := os.Hostname()
	h = strings.ToLower(strings.SplitN(h, ".", 2)[0])
	h = strings.Trim(nonLabel.ReplaceAllString(h, "-"), "-")
	if h == "" {
		h = "device"
	}
	if len(h) > 63 {
		h = strings.Trim(h[:63], "-")
	}
	return h
}

// JoinOptions control enrollment.
type JoinOptions struct {
	Dir             string
	Name            string
	ListenPort      int
	StationOverride string // optional: reach the Station at a different URL than the ticket says
	HTTPClient      *http.Client
}

// Join redeems a ticket and persists the resulting enrollment (DEV-2). Private
// keys are generated here and never transmitted.
func Join(ctx context.Context, ticket string, o JoinOptions) (*State, *control.Netmap, error) {
	p, err := tickets.Decode(ticket)
	if err != nil {
		return nil, nil, err
	}
	if o.Dir == "" {
		o.Dir = DefaultDir()
	}
	if _, err := os.Stat(filepath.Join(o.Dir, stateFile)); err == nil {
		return nil, nil, errors.New("this device has already joined a station; run `way leave` first")
	}
	if o.Name == "" {
		o.Name = DefaultName()
	}
	if o.ListenPort == 0 {
		o.ListenPort = DefaultListenPort
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	stationURL := strings.TrimRight(p.Station, "/")
	if o.StationOverride != "" {
		stationURL = strings.TrimRight(o.StationOverride, "/")
	}
	pinned, err := base64.StdEncoding.DecodeString(p.StationKey)
	if err != nil || len(pinned) != ed25519.PublicKeySize {
		return nil, nil, errors.New("ticket carries an invalid station key")
	}

	keys, err := identity.New()
	if err != nil {
		return nil, nil, err
	}
	req := control.EnrollRequest{
		TicketID: p.ID, TicketSecret: p.Secret, Name: o.Name,
		WGPublic:   identity.B64(keys.WGPublic[:]),
		SignPublic: identity.B64(keys.SignPublic),
		MAC:        PrimaryMAC(),
		Endpoints:  LocalEndpoints(o.ListenPort, netip.Prefix{}),
	}
	env, err := control.SignEnvelope(keys.SignPrivate, "", control.TypeEnroll, req, time.Now())
	if err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(env)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(stationURL, "/")+"/control/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := o.HTTPClient.Do(hreq)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot reach the station at %s: %w", stationURL, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return nil, nil, fmt.Errorf("enrollment refused: %s", e.Error)
	}
	var m control.Signed
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, errors.New("malformed response from station")
	}
	// Everything the Station says is authenticated by the key pinned in the ticket.
	if err := m.Verify(ed25519.PublicKey(pinned)); err != nil {
		return nil, nil, errors.New("the station's response was not signed by the key in your ticket; refusing")
	}
	if m.Type != control.TypeEnrolled || m.ConnNonce != env.Nonce || m.Seq != 1 {
		return nil, nil, errors.New("unexpected response from station")
	}
	var nm control.Netmap
	if err := json.Unmarshal(m.Payload, &nm); err != nil {
		return nil, nil, errors.New("malformed network map")
	}
	st := &State{
		StationURL: stationURL, StationKey: p.StationKey, DeviceID: nm.DeviceID, Name: o.Name,
		MeshIP: nm.MeshIP, MeshCIDR: nm.MeshCIDR, ListenPort: o.ListenPort,
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, nil, err
	}
	if err := keys.Save(filepath.Join(o.Dir, keysFile)); err != nil {
		return nil, nil, err
	}
	if err := saveJSON(filepath.Join(o.Dir, stateFile), st); err != nil {
		return nil, nil, err
	}
	return st, &nm, nil
}

// Client holds a Rider's identity for the control connection.
type Client struct {
	State *State
	Keys  *identity.Keys
	Dir   string
	Log   func(format string, args ...any)
	// ExtraEndpoints supplies addresses to report besides the local ones, such
	// as the public address learned with STUN (NET-5). Optional.
	ExtraEndpoints func() []string
}

// endpoints is everything this device reports to the Station.
func (c *Client) endpoints() []string {
	eps := LocalEndpoints(c.State.ListenPort, meshPrefix(c.State))
	if c.ExtraEndpoints != nil {
		for _, e := range c.ExtraEndpoints() {
			if len(eps) < 16 && !containsString(eps, e) {
				eps = append(eps, e)
			}
		}
	}
	return eps
}

func containsString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (c *Client) logf(f string, a ...any) {
	if c.Log != nil {
		c.Log(f, a...)
	}
}

func (c *Client) wsURL() (string, error) {
	u, err := url.Parse(c.State.StationURL)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	default:
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/control/v1/ws"
	u.RawPath = ""
	return u.String(), nil
}

// ConnectOnce opens one control connection and feeds every netmap to apply
// until the connection ends. It returns ErrRejected if the Station refuses the
// handshake as unauthorized.
func (c *Client) ConnectOnce(ctx context.Context, apply func(*control.Netmap) error) error {
	pinned, err := base64.StdEncoding.DecodeString(c.State.StationKey)
	if err != nil {
		return err
	}
	wsURL, err := c.wsURL()
	if err != nil {
		return err
	}
	env, err := control.SignEnvelope(c.Keys.SignPrivate, c.State.DeviceID, control.TypeConnect, struct{}{}, time.Now())
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(env)
	hdr := http.Header{"X-Way-Auth": []string{base64.RawURLEncoding.EncodeToString(raw)}}
	dctx, cancelDial := context.WithTimeout(ctx, 20*time.Second)
	ws, resp, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	cancelDial()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			if resp.Body != nil {
				if body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048)); bytes.Contains(body, []byte("key expired")) {
					return ErrKeyExpired
				}
			}
			return ErrRejected
		}
		return err
	}
	ws.SetReadLimit(1 << 20)
	defer ws.CloseNow()

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()

	send := func(typ string, payload any) error {
		e, err := control.SignEnvelope(c.Keys.SignPrivate, c.State.DeviceID, typ, payload, time.Now())
		if err != nil {
			return err
		}
		b, _ := json.Marshal(e)
		wctx, wc := context.WithTimeout(cctx, 10*time.Second)
		defer wc()
		return ws.Write(wctx, websocket.MessageText, b)
	}
	// Keepalive + endpoint refresh.
	go func() {
		var last []string
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for first := true; ; first = false {
			eps := c.endpoints()
			if first || !equalStrings(eps, last) {
				if send(control.TypeEndpoints, control.EndpointsReport{Endpoints: eps}) != nil {
					cancel()
					return
				}
				last = eps
			} else if send(control.TypePing, struct{}{}) != nil {
				cancel()
				return
			}
			select {
			case <-cctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	var lastSeq uint64
	for {
		_, data, err := ws.Read(cctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		var m control.Signed
		if json.Unmarshal(data, &m) != nil {
			return errors.New("malformed message from station")
		}
		if err := m.Verify(ed25519.PublicKey(pinned)); err != nil {
			return errors.New("message from station failed signature check; dropping connection")
		}
		if m.ConnNonce != env.Nonce || m.Seq <= lastSeq {
			return errors.New("replayed or out-of-order message from station; dropping connection")
		}
		lastSeq = m.Seq
		if m.Type != control.TypeNetmap {
			continue
		}
		var nm control.Netmap
		if json.Unmarshal(m.Payload, &nm) != nil {
			return errors.New("malformed network map")
		}
		if err := apply(&nm); err != nil {
			c.logf("applying network map failed: %v", err)
		}
	}
}

// Run keeps the control connection alive, reconnecting with backoff, until ctx
// ends or the Station rejects the device.
func (c *Client) Run(ctx context.Context, apply func(*control.Netmap) error) error {
	backoff := time.Second
	for {
		started := time.Now()
		err := c.ConnectOnce(ctx, apply)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrRejected) {
			return err
		}
		if errors.Is(err, ErrKeyExpired) {
			// Keep trying slowly: once the owner renews the device it comes back
			// without a restart. (The error text, with the renewal instructions,
			// is logged once by the line below.)
			backoff = 30 * time.Second
		}
		if time.Since(started) > time.Minute && !errors.Is(err, ErrKeyExpired) {
			backoff = time.Second
		}
		c.logf("control connection lost (%v); retrying in %s", err, backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func meshPrefix(s *State) netip.Prefix {
	p, _ := netip.ParsePrefix(s.MeshCIDR)
	return p
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// LocalAddrs lists this machine's interface addresses. Go cannot enumerate
// interfaces on Android 11 and later (netlink is blocked for apps), so the
// Android app replaces it with the addresses Android reports.
var LocalAddrs = net.InterfaceAddrs

// LocalEndpoints lists this machine's usable IPv4 addresses with the given
// UDP port, excluding loopback, link-local and addresses inside `exclude`
// (the mesh itself).
func LocalEndpoints(port int, exclude netip.Prefix) []string {
	var out []string
	if port < 1 || port > 65535 {
		return out
	}
	addrs, err := LocalAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		if exclude.IsValid() && exclude.Contains(ip) {
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, uint16(port)).String())
		if len(out) == 16 {
			break
		}
	}
	return out
}

// PrimaryMAC returns the hardware address of the first up, non-loopback
// interface that has an IPv4 address, for Wake-on-LAN (WOL-1).
func PrimaryMAC() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLinkLocalUnicast() {
				return ifc.HardwareAddr.String()
			}
		}
	}
	return ""
}

// PeersFromNetmap turns a network map into WireGuard peers. localAddrs are
// this machine's own prefixes, used to prefer same-LAN endpoints (NET-4).
func PeersFromNetmap(nm *control.Netmap, stationHost string, local []netip.Prefix) ([]mesh.Peer, error) {
	var peers []mesh.Peer
	stKey, err := identity.DecodeKey32(nm.Station.WGPublic)
	if err != nil {
		return nil, fmt.Errorf("station key: %w", err)
	}
	stIP, err := netip.ParseAddr(nm.Station.MeshIP)
	if err != nil {
		return nil, err
	}
	sp := mesh.Peer{
		PublicKey: stKey, AllowedIPs: []netip.Prefix{netip.PrefixFrom(stIP, 32)}, Keepalive: 25,
		RelayID: signalbox.IDFor(stKey), // reachable through the Signal Box when no direct path works
	}
	if ap, ok := stationEndpoint(nm.Station, stationHost); ok {
		sp.Endpoint = ap
		sp.Candidates = []netip.AddrPort{ap}
	}
	peers = append(peers, sp)
	for _, p := range nm.Peers {
		k, err := identity.DecodeKey32(p.WGPublic)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(p.MeshIP)
		if err != nil {
			continue
		}
		cands := OrderCandidates(local, p.Endpoints)
		peer := mesh.Peer{
			PublicKey: k, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ip, 32)},
			Keepalive: 25, RelayID: signalbox.IDFor(k), Candidates: cands,
		}
		if len(cands) > 0 {
			peer.Endpoint = cands[0]
		}
		peers = append(peers, peer)
	}
	return peers, nil
}

// stationEndpoint is where to try the Station's WireGuard port directly. The
// Station may say the port is not reachable at all (for example behind a
// Cloudflare Tunnel), in which case only the Signal Box is used.
func stationEndpoint(si control.StationInfo, stationHost string) (netip.AddrPort, bool) {
	switch si.Endpoint {
	case "off":
		return netip.AddrPort{}, false
	case "":
		return resolveEndpoint(stationHost, si.WGPort)
	}
	host, portStr, err := net.SplitHostPort(si.Endpoint)
	if err != nil {
		return netip.AddrPort{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return resolveEndpoint(host, port)
}

// OrderCandidates parses a peer's reported endpoints into the addresses worth
// probing: those on one of our own subnets first (same LAN, NET-4), then the
// rest in the order reported (typically the public address learned with STUN
// last, since it needs a NAT that allows hairpinning or a different network).
func OrderCandidates(local []netip.Prefix, eps []string) []netip.AddrPort {
	var lan, rest []netip.AddrPort
	for _, e := range eps {
		ap, err := netip.ParseAddrPort(e)
		if err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			continue
		}
		onLAN := false
		for _, l := range local {
			if l.Contains(ap.Addr()) {
				onLAN = true
				break
			}
		}
		if onLAN {
			lan = append(lan, ap)
		} else {
			rest = append(rest, ap)
		}
	}
	return append(lan, rest...)
}

func resolveEndpoint(host string, port int) (netip.AddrPort, bool) {
	if port < 1 || port > 65535 {
		return netip.AddrPort{}, false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a, uint16(port)), true
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok && a.Unmap().Is4() {
			return netip.AddrPortFrom(a.Unmap(), uint16(port)), true
		}
	}
	return netip.AddrPort{}, false
}

// PickEndpoint chooses which of a peer's reported endpoints to dial: one that
// shares a subnet with us if possible (same LAN, NET-4), else the first.
// Returns the zero AddrPort if none are usable (the peer can still reach us).
func PickEndpoint(local []netip.Prefix, eps []string) netip.AddrPort {
	var first netip.AddrPort
	for _, e := range eps {
		ap, err := netip.ParseAddrPort(e)
		if err != nil {
			continue
		}
		if !first.IsValid() {
			first = ap
		}
		for _, l := range local {
			if l.Contains(ap.Addr()) {
				return ap
			}
		}
	}
	return first
}

// LocalPrefixes lists this machine's IPv4 interface prefixes.
func LocalPrefixes() []netip.Prefix {
	var out []netip.Prefix
	addrs, _ := LocalAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if p, ok := netip.AddrFromSlice(ipn.IP); ok && p.Unmap().Is4() {
				ones, _ := ipn.Mask.Size()
				out = append(out, netip.PrefixFrom(p.Unmap(), ones).Masked())
			}
		}
	}
	return out
}

// StationHost extracts the hostname part of a station URL.
func StationHost(stationURL string) string {
	u, err := url.Parse(stationURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
