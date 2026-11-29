package board

import (
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"rsc.io/qr"

	"github.com/nookarin/waystation/internal/accounts"
	"github.com/nookarin/waystation/internal/devices"
	"github.com/nookarin/waystation/internal/tickets"
	"github.com/nookarin/waystation/internal/whistle"
)

type stateResp struct {
	SetupRequired bool            `json:"setup_required"`
	Registration  string          `json:"registration_mode"`
	User          *accounts.User  `json:"user,omitempty"`
	CSRF          string          `json:"csrf,omitempty"`
	ControlURL    string          `json:"control_url,omitempty"`
	Meta          map[string]bool `json:"meta,omitempty"`
	// Whistle tells the dashboard whether Wake-on-LAN can work (UI-5).
	Whistle *whistleState `json:"whistle,omitempty"`
	Lockers bool          `json:"lockers"`
	// KeyExpiry is false when the Station runs with device key expiry switched
	// off, so the dashboard can hide the renew and expiry controls (DEV-5).
	KeyExpiry bool `json:"key_expiry"`
	// CAFingerprint is set when the Station serves HTTPS with its own CA.
	CAFingerprint string `json:"ca_fingerprint,omitempty"`
	BasePath      string `json:"base_path,omitempty"`
}

type whistleState struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

func (b *Board) handleState(w http.ResponseWriter, r *http.Request) {
	need, err := b.cfg.Accounts.NeedsSetup(r.Context())
	if err != nil {
		b.accountErr(w, err)
		return
	}
	mode, err := b.cfg.Accounts.RegistrationMode(r.Context())
	if err != nil {
		b.accountErr(w, err)
		return
	}
	resp := stateResp{SetupRequired: need, Registration: mode}
	if need {
		resp.Registration = accounts.RegClosed
		if !b.localOnly(r) {
			// Setup can only be done from the local network, so do not invite
			// anyone else to try (the dashboard falls back to the sign-in page).
			resp.SetupRequired = false
		}
	}
	if a := b.sessionFrom(r); a != nil {
		resp.User, resp.CSRF = a.User, a.Sess.CSRF
		resp.ControlURL = b.cfg.ControlURL(r)
		ok, why := whistle.Available()
		resp.Whistle = &whistleState{Available: ok, Reason: why}
		resp.Lockers = b.cfg.Lockers != nil
		resp.KeyExpiry = b.cfg.Devices.KeyLifetime() > 0
		if b.cfg.TLS != nil {
			resp.CAFingerprint = b.cfg.TLS.Fingerprint()
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

type credentials struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	SetupCode  string `json:"setup_code"`
	InviteCode string `json:"invite_code"`
}

func (b *Board) handleSetup(w http.ResponseWriter, r *http.Request) {
	// First-run setup is never available from the internet, even with
	// AllowPublicClients and whatever TRUSTED_PROXIES says.
	if !b.localOnly(r) {
		writeErr(w, http.StatusForbidden, "setup is only available from the local network")
		return
	}
	var c credentials
	if !decode(w, r, &c) {
		return
	}
	// Failed setup-code guesses are limited globally, not just per IP: the code
	// is the only thing between a LAN neighbour and the admin account.
	if b.setupLimiter.Blocked("fail") {
		writeErr(w, http.StatusTooManyRequests, accounts.ErrRateLimited.Error())
		return
	}
	b.mu.Lock()
	want := b.setupCode
	b.mu.Unlock()
	if want == "" {
		writeErr(w, http.StatusForbidden, accounts.ErrSetupDone.Error())
		return
	}
	if !accounts.ConstantTimeEqual(normalizeCode(c.SetupCode), want) {
		b.setupLimiter.Record("fail")
		writeErr(w, http.StatusForbidden, "incorrect setup code")
		return
	}
	u, err := b.cfg.Accounts.Setup(r.Context(), c.Username, c.Password)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	b.mu.Lock()
	b.setupCode = ""
	b.mu.Unlock()
	b.log.Info("admin account created", "user", u.Username)
	csrf, err := b.startSession(w, r, u)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "csrf": csrf})
}

// normalizeCode forgives case and missing dashes in the setup code.
func normalizeCode(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'a' && ch <= 'z':
			out = append(out, ch-32)
		case ch == ' ' || ch == '-':
		default:
			out = append(out, ch)
		}
	}
	if len(out) != 12 {
		return string(out)
	}
	return string(out[0:4]) + "-" + string(out[4:8]) + "-" + string(out[8:12])
}

func (b *Board) handleRegister(w http.ResponseWriter, r *http.Request) {
	var c credentials
	if !decode(w, r, &c) {
		return
	}
	u, err := b.cfg.Accounts.Register(r.Context(), c.Username, c.Password, c.InviteCode)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	csrf, err := b.startSession(w, r, u)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "csrf": csrf})
}

func (b *Board) handleLogin(w http.ResponseWriter, r *http.Request) {
	var c credentials
	if !decode(w, r, &c) {
		return
	}
	u, err := b.cfg.Accounts.Authenticate(r.Context(), b.clientAddr(r).String(), c.Username, c.Password)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	csrf, err := b.startSession(w, r, u)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "csrf": csrf})
}

func (b *Board) handleLogout(w http.ResponseWriter, r *http.Request, a *authCtx) {
	b.cfg.Accounts.DeleteSession(r.Context(), a.tok)
	b.setCookie(w, r, "", time.Unix(0, 0))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (b *Board) handleTicket(w http.ResponseWriter, r *http.Request, a *authCtx) {
	id, secret, exp, err := b.cfg.Tickets.Create(r.Context(), a.User.ID, tickets.DefaultTTL)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	pl := tickets.Payload{
		Station:    b.cfg.ControlURL(r),
		StationKey: base64Std(b.cfg.Keys.SignPublic),
		ID:         id,
		Secret:     secret,
	}
	if b.cfg.TLS != nil && b.cfg.BoardTLSURL != "" {
		pl.CA, pl.Board = b.cfg.TLS.Fingerprint(), b.cfg.BoardTLSURL
	}
	str := tickets.Encode(pl)
	resp := map[string]any{"ticket": str, "expires_at": exp, "station": b.cfg.ControlURL(r)}
	// DEV-7: the same ticket as a QR code for the Android app. It is rendered
	// here so the single-use secret never goes to a third-party QR service.
	if code, err := qr.Encode(str, qr.M); err == nil {
		resp["qr"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
	}
	writeJSON(w, http.StatusCreated, resp)
}

type deviceView struct {
	*devices.Device
	Owner  string `json:"owner"`
	Online bool   `json:"online"`
	// Connection is "direct", "relayed" (through the Signal Box) or "offline" (UI-3).
	Connection string `json:"connection"`
}

func (b *Board) handleDevices(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var (
		list []*devices.Device
		err  error
	)
	all := a.User.IsAdmin() && r.URL.Query().Get("all") == "1"
	if all {
		list, err = b.cfg.Devices.ListActive(r.Context())
	} else {
		list, err = b.cfg.Devices.ListByUser(r.Context(), a.User.ID)
	}
	if err != nil {
		b.accountErr(w, err)
		return
	}
	owners := map[string]string{}
	if all {
		users, _ := b.cfg.Accounts.ListUsers(r.Context())
		for _, u := range users {
			owners[u.ID] = u.Username
		}
	} else {
		owners[a.User.ID] = a.User.Username
	}
	online := b.cfg.Control.Online()
	var relayed map[string]bool // WireGuard public key -> reached through the Signal Box
	if b.cfg.Relayed != nil {
		relayed = b.cfg.Relayed()
	}
	out := make([]deviceView, 0, len(list))
	for _, d := range list {
		conn := "offline"
		if online[d.ID] {
			conn = "direct"
			if relayed[d.WGPublic] {
				conn = "relayed"
			}
		}
		out = append(out, deviceView{Device: d, Owner: owners[d.UserID], Online: online[d.ID], Connection: conn})
	}
	writeJSON(w, http.StatusOK, out)
}

// ownDevice loads a device and enforces that the caller owns it (or is admin).
// Not-owned and nonexistent are indistinguishable to the caller.
func (b *Board) ownDevice(w http.ResponseWriter, r *http.Request, a *authCtx) *devices.Device {
	d, err := b.cfg.Devices.Get(r.Context(), r.PathValue("id"))
	if err != nil || d.Revoked() || (d.UserID != a.User.ID && !a.User.IsAdmin()) {
		writeErr(w, http.StatusNotFound, "device not found")
		return nil
	}
	return d
}

// handleDeviceRenew re-authenticates a device (DEV-5): the logged-in owner (or
// an admin) vouches for it, and its keys get a fresh lifetime. The device
// reconnects by itself; nothing has to be done on it.
func (b *Board) handleDeviceRenew(w http.ResponseWriter, r *http.Request, a *authCtx) {
	d := b.ownDevice(w, r, a)
	if d == nil {
		return
	}
	if err := b.cfg.Devices.Renew(r.Context(), d.ID); err != nil {
		if errors.Is(err, devices.ErrExpiryDisabled) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		b.accountErr(w, err)
		return
	}
	b.cfg.OnChange() // an expired device rejoins netmaps and the relay now
	nd, err := b.cfg.Devices.Get(r.Context(), d.ID)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nd)
}

// handleDeviceKeyExpiry lets an admin switch key expiry off for one device, for
// example a headless server nobody can visit (DEV-5). Admin only.
func (b *Board) handleDeviceKeyExpiry(w http.ResponseWriter, r *http.Request, a *authCtx) {
	d := b.ownDevice(w, r, a)
	if d == nil {
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		writeErr(w, http.StatusBadRequest, `send {"enabled": true|false}`)
		return
	}
	if err := b.cfg.Devices.SetKeyExpiry(r.Context(), d.ID, *body.Enabled); err != nil {
		if errors.Is(err, devices.ErrExpiryDisabled) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		b.accountErr(w, err)
		return
	}
	b.cfg.OnChange()
	nd, err := b.cfg.Devices.Get(r.Context(), d.ID)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nd)
}

func (b *Board) handleDeviceRename(w http.ResponseWriter, r *http.Request, a *authCtx) {
	d := b.ownDevice(w, r, a)
	if d == nil {
		return
	}
	// Both fields are optional; send "mac": "" to clear the Wake-on-LAN address.
	var body struct {
		Name *string `json:"name"`
		MAC  *string `json:"mac"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Name == nil && body.MAC == nil {
		writeErr(w, http.StatusBadRequest, "nothing to change")
		return
	}
	if body.Name != nil {
		if err := b.cfg.Devices.Rename(r.Context(), d.ID, *body.Name); err != nil {
			switch {
			case errors.Is(err, devices.ErrBadName):
				writeErr(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, devices.ErrNameTaken):
				writeErr(w, http.StatusConflict, err.Error())
			default:
				b.accountErr(w, err)
			}
			return
		}
	}
	if body.MAC != nil {
		if err := b.cfg.Devices.SetMAC(r.Context(), d.ID, *body.MAC); err != nil {
			if errors.Is(err, devices.ErrBadMAC) {
				writeErr(w, http.StatusBadRequest, err.Error())
			} else {
				b.accountErr(w, err)
			}
			return
		}
	}
	b.cfg.OnChange()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleDeviceWake sends a Wake-on-LAN magic packet (WOL-3: ownDevice limits
// this to the device's owner and admins).
func (b *Board) handleDeviceWake(w http.ResponseWriter, r *http.Request, a *authCtx) {
	d := b.ownDevice(w, r, a)
	if d == nil {
		return
	}
	if d.MAC == "" {
		writeErr(w, http.StatusConflict, "this device has no MAC address; add one first")
		return
	}
	if ok, why := whistle.Available(); !ok {
		writeErr(w, http.StatusServiceUnavailable, "Wake-on-LAN unavailable: "+why)
		return
	}
	n, err := whistle.Send(d.MAC)
	if err != nil {
		b.log.Warn("whistle", "device", d.ID, "err", err)
		writeErr(w, http.StatusBadGateway, "could not send the wake packet")
		return
	}
	b.log.Info("whistle", "device", d.ID, "name", d.Name, "by", a.User.Username, "interfaces", n)
	writeJSON(w, http.StatusOK, map[string]any{"sent": n})
}

func (b *Board) handleDeviceRevoke(w http.ResponseWriter, r *http.Request, a *authCtx) {
	d := b.ownDevice(w, r, a)
	if d == nil {
		return
	}
	if err := b.cfg.Devices.Revoke(r.Context(), d.ID); err != nil {
		b.accountErr(w, err)
		return
	}
	b.log.Info("device revoked", "device", d.ID, "name", d.Name, "by", a.User.Username)
	b.cfg.OnChange() // peers drop the device and its connection is closed immediately
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (b *Board) handleUsers(w http.ResponseWriter, r *http.Request, a *authCtx) {
	us, err := b.cfg.Accounts.ListUsers(r.Context())
	if err != nil {
		b.accountErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, us)
}

func (b *Board) handleResetPassword(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	if err := b.cfg.Accounts.ResetPassword(r.Context(), r.PathValue("id"), body.Password); err != nil {
		b.accountErr(w, err)
		return
	}
	b.dav.forget(r.PathValue("id"))
	b.log.Info("password reset by admin", "target", r.PathValue("id"), "by", a.User.Username)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (b *Board) handleInvite(w http.ResponseWriter, r *http.Request, a *authCtx) {
	code, exp, err := b.cfg.Accounts.CreateInvite(r.Context(), a.User.ID)
	if err != nil {
		b.accountErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"invite_code": code, "expires_at": exp})
}

func (b *Board) handleSetRegistration(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var body struct {
		Mode string `json:"mode"`
	}
	if !decode(w, r, &body) {
		return
	}
	if err := b.cfg.Accounts.SetRegistrationMode(r.Context(), body.Mode); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	b.log.Info("registration mode changed", "mode", body.Mode, "by", a.User.Username)
	writeJSON(w, http.StatusOK, map[string]string{"registration_mode": body.Mode})
}
