// Package board serves the Departures Board: the JSON API and static
// dashboard. It binds only to the mesh and (optionally) the LAN, never to the
// public control endpoint (4.1.4).
package board

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nookarin/waystation/internal/accounts"
	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/lockers"
	"github.com/nookarin/waystation/internal/netutil"
	"github.com/nookarin/waystation/internal/tickets"
	"github.com/nookarin/waystation/internal/tlsmgr"
)

const cookieName = "ws_session"

// Config wires the Board.
type Config struct {
	Accounts *accounts.Service
	Lockers  *lockers.Service
	// MaxUploadBytes caps one resumable upload or WebDAV file write (0 = unlimited).
	MaxUploadBytes int64
	// TLS is the local CA, when HTTPS is enabled (TLS-2). Used to publish the CA.
	TLS      *tlsmgr.Local
	Devices  *devices.Service
	Tickets  *tickets.Service
	Control  *control.Server
	Keys     *identity.Keys
	OnChange func()
	// Relayed reports which devices the Station currently reaches through the
	// Signal Box rather than directly, keyed by base64 WireGuard public key (UI-3).
	Relayed func() map[string]bool
	// Probe tests a device's mesh path for the dashboard's "Test network". Nil
	// when the mesh is off.
	Probe func(ctx context.Context, d *devices.Device) *ProbeResult
	// BoardTLSURL is the Board's HTTPS address on the mesh, embedded in tickets
	// together with the CA fingerprint. Empty when HTTPS is off.
	BoardTLSURL string
	// ControlURL returns the control-endpoint URL to embed in tickets.
	ControlURL func(r *http.Request) string
	// SecureCookies forces the Secure cookie flag (it is always set over TLS).
	SecureCookies bool
	// AllowPublicClients disables the private-address restriction (4.1.4).
	AllowPublicClients bool
	// ClientIPHeader: see control.Config. Used for rate limits and the LAN check.
	ClientIPHeader string
	TrustedProxies []netip.Prefix
	// BasePath is the URL prefix the Board is published under (cookie scope).
	BasePath string
	Static   fs.FS
	Log      *slog.Logger
}

// Board is the dashboard HTTP handler.
type Board struct {
	cfg Config
	log *slog.Logger
	ctx context.Context // station lifetime, for background work
	lk  *lockerState
	dav *davAuth

	mu        sync.Mutex
	setupCode string // non-empty while first-run setup is pending

	watch        *netutil.PeerWatch
	ipLimiter    *accounts.Limiter
	setupLimiter *accounts.Limiter
	testLimiter  *accounts.Limiter
}

// New builds a Board. If no account exists yet it generates the one-time
// setup code and logs it (ACC-1).
func New(ctx context.Context, cfg Config) (*Board, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.OnChange == nil {
		cfg.OnChange = func() {}
	}
	b := &Board{cfg: cfg, log: cfg.Log, ctx: ctx, watch: &netutil.PeerWatch{Log: cfg.Log},
		ipLimiter:    accounts.NewLimiter(30, time.Minute),
		setupLimiter: accounts.NewLimiter(10, 15*time.Minute),
		testLimiter:  accounts.NewLimiter(20, time.Minute),
	}
	need, err := cfg.Accounts.NeedsSetup(ctx)
	if err != nil {
		return nil, err
	}
	if need {
		code, err := newSetupCode()
		if err != nil {
			return nil, err
		}
		b.setupCode = code
		b.log.Warn("FIRST-RUN SETUP: open the Departures Board and enter this one-time code to create the admin account",
			"setup_code", code)
	}
	return b, nil
}

// SetupCode returns the pending setup code ("" if setup is complete). Used by tests.
func (b *Board) SetupCode() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.setupCode
}

func newSetupCode() (string, error) {
	const alphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789" // no look-alikes
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, 0, 14)
	for i, v := range buf {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(v)%len(alphabet)])
	}
	return string(out), nil
}

// Handler returns the full Board handler.
func (b *Board) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", b.handleState)
	mux.HandleFunc("POST /api/setup", b.pre(b.handleSetup))
	mux.HandleFunc("POST /api/register", b.pre(b.handleRegister))
	mux.HandleFunc("POST /api/login", b.pre(b.handleLogin))
	mux.HandleFunc("POST /api/logout", b.auth(false, b.handleLogout))
	mux.HandleFunc("POST /api/tickets", b.auth(false, b.handleTicket))
	mux.HandleFunc("GET /api/devices", b.auth(false, b.handleDevices))
	mux.HandleFunc("PATCH /api/devices/{id}", b.auth(false, b.handleDeviceRename))
	mux.HandleFunc("DELETE /api/devices/{id}", b.auth(false, b.handleDeviceRevoke))
	mux.HandleFunc("POST /api/devices/{id}/wake", b.auth(false, b.handleDeviceWake))
	mux.HandleFunc("POST /api/devices/{id}/test", b.auth(false, b.handleDeviceTest))
	mux.HandleFunc("POST /api/devices/{id}/renew", b.auth(false, b.handleDeviceRenew))
	mux.HandleFunc("PUT /api/devices/{id}/key-expiry", b.auth(true, b.handleDeviceKeyExpiry))
	mux.HandleFunc("GET /api/users", b.auth(true, b.handleUsers))
	mux.HandleFunc("POST /api/users/{id}/password", b.auth(true, b.handleResetPassword))
	mux.HandleFunc("POST /api/invites", b.auth(true, b.handleInvite))
	mux.HandleFunc("PUT /api/settings/registration", b.auth(true, b.handleSetRegistration))
	if b.cfg.TLS != nil {
		// The CA certificate is public by nature; it has to be fetchable before
		// a device trusts anything. Compare the fingerprint shown in Settings.
		mux.HandleFunc("GET /ca.crt", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", `attachment; filename="waystation-ca.crt"`)
			w.Write(b.cfg.TLS.CAPEM())
		})
	}
	if b.cfg.Lockers != nil {
		b.lockerRoutes(mux)
	}
	if b.cfg.Static != nil {
		mux.Handle("/", http.FileServerFS(b.cfg.Static))
	}
	return b.lanOnly(secureHeaders(mux))
}

// ---- middleware ----

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isPrivate(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

func (b *Board) clientAddr(r *http.Request) netip.Addr {
	b.watch.Check(r, b.cfg.ClientIPHeader, b.cfg.TrustedProxies)
	return netutil.ClientAddr(r, b.cfg.ClientIPHeader, b.cfg.TrustedProxies)
}

// lanOnly rejects clients outside private address space unless configured
// otherwise: the Board must never be a public login page.
func (b *Board) lanOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !b.cfg.AllowPublicClients {
			if a := b.clientAddr(r); !a.IsValid() || !isPrivate(a) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type authCtx struct {
	User *accounts.User
	Sess *accounts.Session
	tok  string
}

func (b *Board) sessionFrom(r *http.Request) *authCtx {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	sess, u, err := b.cfg.Accounts.LookupSession(r.Context(), c.Value)
	if err != nil {
		return nil
	}
	return &authCtx{User: u, Sess: sess, tok: c.Value}
}

// crossSite reports whether a state-changing request looks cross-origin.
func crossSite(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs == "cross-site" || sfs == "same-site" {
		return true
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Host != r.Host {
			return true
		}
	}
	return false
}

func unsafeMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

// guardUnsafe applies the protections shared by every state-changing request:
// same-origin and JSON content type (which forces a CORS preflight for
// cross-origin callers, so a forged form post cannot reach the handler).
func guardUnsafe(w http.ResponseWriter, r *http.Request) bool { return guard(w, r, true) }

// guard is guardUnsafe with the JSON requirement optional: file uploads carry
// binary bodies. They still need a same-origin request and the CSRF token.
func guard(w http.ResponseWriter, r *http.Request, jsonOnly bool) bool {
	if !unsafeMethod(r.Method) {
		return true
	}
	if crossSite(r) {
		writeErr(w, http.StatusForbidden, "cross-site request refused")
		return false
	}
	if jsonOnly && r.ContentLength != 0 {
		ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
		if ct != "application/json" {
			writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
			return false
		}
	}
	return true
}

// pre wraps unauthenticated state-changing endpoints (setup, register, login).
func (b *Board) pre(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !guardUnsafe(w, r) {
			return
		}
		if !b.ipLimiter.Allow(b.clientAddr(r).String()) {
			writeErr(w, http.StatusTooManyRequests, accounts.ErrRateLimited.Error())
			return
		}
		h(w, r)
	}
}

// auth wraps endpoints that need a session; admin additionally needs the admin role.
func (b *Board) auth(admin bool, h func(http.ResponseWriter, *http.Request, *authCtx)) http.HandlerFunc {
	return b.authWith(admin, true, h)
}

// authRaw is auth for endpoints with non-JSON bodies (file uploads).
func (b *Board) authRaw(h func(http.ResponseWriter, *http.Request, *authCtx)) http.HandlerFunc {
	return b.authWith(false, false, h)
}

func (b *Board) authWith(admin, jsonOnly bool, h func(http.ResponseWriter, *http.Request, *authCtx)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := b.sessionFrom(r)
		if a == nil {
			writeErr(w, http.StatusUnauthorized, "not signed in")
			return
		}
		if unsafeMethod(r.Method) {
			if !guard(w, r, jsonOnly) {
				return
			}
			if !accounts.ConstantTimeEqual(r.Header.Get("X-CSRF-Token"), a.Sess.CSRF) {
				writeErr(w, http.StatusForbidden, "missing or invalid CSRF token")
				return
			}
		}
		if admin && !a.User.IsAdmin() {
			writeErr(w, http.StatusForbidden, "admin only")
			return
		}
		h(w, r, a)
	}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return false
	}
	return true
}

func (b *Board) setCookie(w http.ResponseWriter, r *http.Request, token string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: token, Path: b.cookiePath(r), Expires: exp,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: b.cookieSecure(r),
	})
}

func (b *Board) startSession(w http.ResponseWriter, r *http.Request, u *accounts.User) (csrf string, err error) {
	tok, sess, err := b.cfg.Accounts.CreateSession(r.Context(), u.ID)
	if err != nil {
		return "", err
	}
	b.setCookie(w, r, tok, sess.ExpiresAt)
	return sess.CSRF, nil
}

func (b *Board) accountErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, accounts.ErrInvalidCredentials):
		writeErr(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, accounts.ErrRateLimited):
		writeErr(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, accounts.ErrRegistrationClosed), errors.Is(err, accounts.ErrSetupDone):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, accounts.ErrInvalidInvite):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, accounts.ErrUsernameTaken):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, accounts.ErrBadUsername), errors.Is(err, accounts.ErrWeakPassword):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, accounts.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		if strings.Contains(err.Error(), "password") {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		b.log.Error("request failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// cookiePath scopes the session cookie to the URL the browser used: the
// published prefix when the request came through the reverse proxy, "/" for
// plain LAN access to the same instance.
func (b *Board) cookiePath(r *http.Request) string {
	if b.cfg.BasePath == "" || !netutil.Prefixed(r) {
		return "/"
	}
	return b.cfg.BasePath + "/"
}

// cookieSecure: always over TLS. SecureCookies forces the flag for requests that
// arrive through the TLS-terminating proxy; with a BasePath, plain LAN access
// (no prefix, plain HTTP) must still be able to sign in.
func (b *Board) cookieSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return b.cfg.SecureCookies && (b.cfg.BasePath == "" || netutil.Prefixed(r))
}

// proxyMarkers are headers a reverse proxy or tunnel adds. A request carrying
// any of them did not come straight from the local network.
var proxyMarkers = []string{"Cf-Connecting-Ip", "Cf-Ray", "X-Forwarded-For", "Forwarded", "X-Real-Ip"}

// localOnly reports whether r may perform local-network-only actions such as
// first-run setup: the resolved client is private and no proxy marker is
// present. It does not depend on TRUSTED_PROXIES being right.
func (b *Board) localOnly(r *http.Request) bool {
	if a := b.clientAddr(r); !a.IsValid() || !isPrivate(a) {
		return false
	}
	for _, h := range proxyMarkers {
		if _, ok := r.Header[h]; ok {
			return false
		}
	}
	if b.cfg.ClientIPHeader != "" && r.Header.Get(b.cfg.ClientIPHeader) != "" {
		return false
	}
	return true
}
