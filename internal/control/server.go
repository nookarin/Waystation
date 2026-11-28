package control

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/nookarin/waystation/internal/accounts"
	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/netutil"
	"github.com/nookarin/waystation/internal/routes"
	"github.com/nookarin/waystation/internal/tickets"
)

// Config wires the control server.
type Config struct {
	Devices *devices.Service
	Keys    *identity.Keys // the Station's keys
	WGPort  int
	// ClientIPHeader names a header (e.g. CF-Connecting-IP) set by a reverse proxy
	// on this host; it is trusted only when the TCP peer is loopback.
	ClientIPHeader string
	TrustedProxies []netip.Prefix // proxies allowed to set it; default loopback only
	// Whistle wakes the named device of the requesting device's owner (WOL-3:
	// a Rider can only wake its own user's devices). Nil disables the endpoint.
	Whistle  func(ctx context.Context, requester *devices.Device, target string) (int, error)
	OnChange func() // called after enrollment / endpoint changes
	Log      *slog.Logger

	// Relay, when set, is served at /control/v1/relay: the Signal Box over
	// WebSocket (REL-2). It authenticates devices itself (signed Hello).
	Relay http.Handler
	// RelayInfo is advertised to devices in their netmap; nil if the relay is off.
	RelayInfo *RelayInfo
	// WGEndpoint is advertised as StationInfo.Endpoint ("", "off" or host:port).
	WGEndpoint string
}

// Server is the public control endpoint. It serves no pages, login or
// registration: only enrollment and signed Rider traffic.
type Server struct {
	cfg      Config
	verifier *Verifier
	limiter  *accounts.Limiter
	watch    *netutil.PeerWatch

	mu       sync.Mutex
	sessions map[string]*session // deviceID -> live WebSocket
}

// NewServer builds a Server.
func NewServer(cfg Config) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.OnChange == nil {
		cfg.OnChange = func() {}
	}
	return &Server{
		cfg: cfg, verifier: NewVerifier(), watch: &netutil.PeerWatch{Log: cfg.Log},
		limiter:  accounts.NewLimiter(20, time.Minute),
		sessions: map[string]*session{},
	}
}

// Handler returns the HTTP handler for the control endpoint.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /control/v1/enroll", s.handleEnroll)
	mux.HandleFunc("GET /control/v1/ws", s.handleWS)
	mux.HandleFunc("POST /control/v1/whistle", s.handleWhistle)
	if s.cfg.Relay != nil {
		mux.Handle("GET /control/v1/relay", s.cfg.Relay)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	return mux
}

func (s *Server) clientIP(r *http.Request) string {
	s.watch.Check(r, s.cfg.ClientIPHeader, s.cfg.TrustedProxies)
	return netutil.ClientAddr(r, s.cfg.ClientIPHeader, s.cfg.TrustedProxies).String()
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// NetmapFor computes the network view for a device (ACL-1 applied here).
func (s *Server) NetmapFor(ctx context.Context, d *devices.Device) (*Netmap, error) {
	all, err := s.cfg.Devices.ListActive(ctx)
	if err != nil {
		return nil, err
	}
	nm := &Netmap{
		DeviceID: d.ID, MeshIP: d.MeshIP, MeshCIDR: s.cfg.Devices.MeshPrefix().String(),
		Station: StationInfo{
			WGPublic: identity.B64(s.cfg.Keys.WGPublic[:]),
			MeshIP:   s.cfg.Devices.StationIP().String(),
			WGPort:   s.cfg.WGPort,
			Endpoint: s.cfg.WGEndpoint,
		},
		Relay: s.cfg.RelayInfo,
		Peers: []PeerInfo{},
	}
	for _, p := range routes.VisiblePeers(d, all) {
		nm.Peers = append(nm.Peers, PeerInfo{
			DeviceID: p.ID, Name: p.Name, WGPublic: p.WGPublic, MeshIP: p.MeshIP, Endpoints: p.Endpoints,
		})
	}
	return nm, nil
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.Allow("enroll|" + s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var env Envelope
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&env); err != nil || env.Type != TypeEnroll {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	var req EnrollRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	// Self-certifying: the request must be signed by the key it enrolls, which
	// proves the Rider holds the private key.
	pubBytes, err := base64.StdEncoding.DecodeString(req.SignPublic)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "invalid public key")
		return
	}
	if err := s.verifier.Check(&env, ed25519.PublicKey(pubBytes)); err != nil {
		writeErr(w, http.StatusUnauthorized, "request rejected: "+err.Error())
		return
	}
	d, err := s.cfg.Devices.Enroll(r.Context(), devices.EnrollInput{
		TicketID: req.TicketID, TicketSecret: req.TicketSecret, Name: req.Name,
		WGPublic: req.WGPublic, SignPublic: req.SignPublic, MAC: req.MAC, Endpoints: req.Endpoints,
	})
	switch {
	case errors.Is(err, tickets.ErrInvalid):
		writeErr(w, http.StatusUnauthorized, tickets.ErrInvalid.Error())
		return
	case errors.Is(err, devices.ErrNameTaken):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, devices.ErrBadName), errors.Is(err, devices.ErrBadKey), errors.Is(err, devices.ErrBadMAC),
		errors.Is(err, devices.ErrBadEndpoint):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, devices.ErrMeshFull):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	case err != nil:
		s.cfg.Log.Error("enroll failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	nm, err := s.NetmapFor(r.Context(), d)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	resp, err := SignStation(s.cfg.Keys.SignPrivate, TypeEnrolled, env.Nonce, 1, nm, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.cfg.Log.Info("device enrolled", "device", d.ID, "name", d.Name, "user", d.UserID, "mesh_ip", d.MeshIP)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
	s.cfg.OnChange()
}

// WhistleRequest is the payload of a TypeWhistle message.
type WhistleRequest struct {
	Target string `json:"target"` // device name
}

// ErrNoWhistle is what a Whistle callback returns when the target is unknown or
// has no MAC; the endpoint reports it without detail beyond the message.
var ErrWhistleRefused = errors.New("whistle refused")

func (s *Server) handleWhistle(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Whistle == nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if !s.limiter.Allow("whistle|" + s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var env Envelope
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&env); err != nil || env.Type != TypeWhistle {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	dev, err := s.cfg.Devices.Get(r.Context(), env.Device)
	if err != nil || !dev.Usable(time.Now()) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(dev.SignPublic)
	if err != nil || s.verifier.Check(&env, ed25519.PublicKey(pub)) != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req WhistleRequest
	if json.Unmarshal(env.Payload, &req) != nil || req.Target == "" {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	n, err := s.cfg.Whistle(r.Context(), dev, req.Target)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"sent": n})
}

// ---- WebSocket sessions ----

type session struct {
	srv    *Server
	devID  string
	conn   string // connection nonce from the handshake
	ws     *websocket.Conn
	mu     sync.Mutex
	seq    uint64
	cancel context.CancelFunc
}

// pushNetmap computes and sends the current netmap. Computing inside the lock
// guarantees the last message sent always reflects the latest state.
func (se *session) pushNetmap(ctx context.Context) error {
	se.mu.Lock()
	defer se.mu.Unlock()
	d, err := se.srv.cfg.Devices.Get(ctx, se.devID)
	if err != nil || !d.Usable(time.Now()) {
		return devices.ErrNotFound
	}
	nm, err := se.srv.NetmapFor(ctx, d)
	if err != nil {
		return err
	}
	se.seq++
	m, err := SignStation(se.srv.cfg.Keys.SignPrivate, TypeNetmap, se.conn, se.seq, nm, time.Now())
	if err != nil {
		return err
	}
	b, _ := json.Marshal(m)
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return se.ws.Write(wctx, websocket.MessageText, b)
}

// Notify pushes fresh netmaps to every connected device, and drops sessions of
// devices that were revoked (DEV-4: revocation reaches all peers immediately).
func (s *Server) Notify() {
	s.mu.Lock()
	live := make([]*session, 0, len(s.sessions))
	for _, se := range s.sessions {
		live = append(live, se)
	}
	s.mu.Unlock()
	for _, se := range live {
		go func(se *session) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := se.pushNetmap(ctx); err != nil {
				if errors.Is(err, devices.ErrNotFound) {
					se.ws.Close(websocket.StatusPolicyViolation, "device revoked")
				}
				se.cancel()
			}
		}(se)
	}
}

// Online reports which devices currently hold a control connection.
func (s *Server) Online() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]bool, len(s.sessions))
	for id := range s.sessions {
		out[id] = true
	}
	return out
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.Allow("ws|" + s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Way-Auth"))
	var env Envelope
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &env) != nil || env.Type != TypeConnect {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	dev, err := s.cfg.Devices.Get(r.Context(), env.Device)
	if err != nil || dev.Revoked() {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(dev.SignPublic)
	if err != nil || s.verifier.Check(&env, ed25519.PublicKey(pub)) != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// Only a caller that proved it holds the device key learns that the key
	// expired; anyone else just sees "unauthorized".
	if dev.Expired(time.Now()) {
		writeErr(w, http.StatusUnauthorized, ErrKeyExpiredMsg)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(64 << 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	se := &session{srv: s, devID: dev.ID, conn: env.Nonce, ws: ws, cancel: cancel}

	s.mu.Lock()
	if old := s.sessions[dev.ID]; old != nil {
		old.cancel()
		old.ws.Close(websocket.StatusPolicyViolation, "replaced by a newer connection")
	}
	s.sessions[dev.ID] = se
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.sessions[dev.ID] == se {
			delete(s.sessions, dev.ID)
		}
		s.mu.Unlock()
		ws.CloseNow()
	}()
	s.cfg.Devices.Touch(ctx, dev.ID)
	s.cfg.Log.Info("rider connected", "device", dev.ID, "name", dev.Name)

	if err := se.pushNetmap(ctx); err != nil {
		return
	}
	go func() { // detect dead peers
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, c := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Ping(pctx)
				c()
				if err != nil {
					cancel()
					ws.CloseNow()
					return
				}
			}
		}
	}()

	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			s.cfg.Log.Info("rider disconnected", "device", dev.ID, "name", dev.Name)
			return
		}
		var m Envelope
		if json.Unmarshal(data, &m) != nil || m.Device != dev.ID {
			ws.Close(websocket.StatusPolicyViolation, "bad message")
			return
		}
		cur, err := s.cfg.Devices.Get(ctx, dev.ID)
		if err != nil || !cur.Usable(time.Now()) {
			ws.Close(websocket.StatusPolicyViolation, "device revoked or expired")
			return
		}
		if err := s.verifier.Check(&m, ed25519.PublicKey(pub)); err != nil {
			s.cfg.Log.Warn("rejected rider message", "device", dev.ID, "err", err)
			ws.Close(websocket.StatusPolicyViolation, "unauthorized message")
			return
		}
		switch m.Type {
		case TypeEndpoints:
			var rep EndpointsReport
			if json.Unmarshal(m.Payload, &rep) != nil {
				ws.Close(websocket.StatusUnsupportedData, "bad payload")
				return
			}
			if _, err := s.cfg.Devices.SetEndpoints(ctx, dev.ID, rep.Endpoints); err != nil {
				ws.Close(websocket.StatusUnsupportedData, "bad endpoints")
				return
			}
			s.cfg.OnChange()
		case TypePing:
			s.cfg.Devices.Touch(ctx, dev.ID)
		default:
			ws.Close(websocket.StatusUnsupportedData, "unknown message type")
			return
		}
	}
}
