// Package netutil holds small HTTP helpers shared by the Board and the control
// endpoint: client-address resolution behind a local reverse proxy, and
// serving under a URL path prefix.
package netutil

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type prefixedKey struct{}

// Prefixed reports whether r reached the handler through the URL prefix that
// StripBase removes (that is, via the reverse proxy rather than plain LAN access).
func Prefixed(r *http.Request) bool {
	v, _ := r.Context().Value(prefixedKey{}).(bool)
	return v
}

// ClientAddr returns the address of the client that made r.
//
// If header is non-empty (for example "CF-Connecting-IP") and the TCP peer is
// a loopback address, the header's value is used. Loopback means a reverse
// proxy or tunnel running on this host (cloudflared, Caddy, ...), which is
// the only party allowed to vouch for the real client. A LAN client connects
// from its own address, so it cannot spoof the header to dodge rate limits.
func ClientAddr(r *http.Request, header string, trusted []netip.Prefix) netip.Addr {
	peer := peerAddr(r)
	if header != "" && peer.IsValid() && isTrusted(peer.Unmap(), trusted) {
		v := strings.TrimSpace(r.Header.Get(header))
		if i := strings.IndexByte(v, ','); i >= 0 { // X-Forwarded-For style list: first hop
			v = strings.TrimSpace(v[:i])
		}
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap()
		}
	}
	return peer
}

// PeerWatch warns the operator when a request carries the client-IP header but
// its TCP peer is not a trusted proxy: that is the signature of a missing or
// wrong WAYSTATION_TRUSTED_PROXIES (the header is then ignored and every
// remote client shares the proxy's rate-limit key). Warnings are throttled.
type PeerWatch struct {
	Log      *slog.Logger
	Interval time.Duration // minimum gap between warnings (default 10 minutes)

	mu   sync.Mutex
	last time.Time
	now  func() time.Time
}

// Check inspects r and logs a throttled warning when header is present from an
// untrusted peer. It reports whether it logged.
func (w *PeerWatch) Check(r *http.Request, header string, trusted []netip.Prefix) bool {
	if w == nil || header == "" || r.Header.Get(header) == "" {
		return false
	}
	peer := peerAddr(r)
	if peer.IsValid() && isTrusted(peer.Unmap(), trusted) {
		return false
	}
	now := time.Now
	if w.now != nil {
		now = w.now
	}
	interval := w.Interval
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	t := now()
	if !w.last.IsZero() && t.Sub(w.last) < interval {
		return false
	}
	w.last = t
	log := w.Log
	if log == nil {
		log = slog.Default()
	}
	log.Warn(fmt.Sprintf("client IP header present from untrusted peer %s; check WAYSTATION_TRUSTED_PROXIES", peer),
		"header", header, "peer", peer.String())
	return true
}

// isTrusted reports whether a proxy at a may vouch for client addresses. With
// no configured prefixes only loopback is trusted. A containerised proxy
// (cloudflared on a Docker bridge network) shows up as the bridge gateway, so
// that network has to be listed explicitly.
func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return a.IsLoopback()
	}
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ParsePrefixes parses a comma-separated list of CIDRs or single addresses.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy address %q", f)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func peerAddr(r *http.Request) netip.Addr {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	a, _ := netip.ParseAddr(h)
	return a
}

// CleanBasePath normalises a URL path prefix: "" for none, otherwise a leading
// slash and no trailing slash ("waystation/" -> "/waystation").
func CleanBasePath(p string) string {
	p = strings.Trim(strings.TrimSpace(p), "/")
	if p == "" {
		return ""
	}
	return "/" + p
}

// StripBase serves h both at the root and under prefix, so a reverse proxy can
// publish the app at https://example.com/<prefix>/ while LAN clients keep using
// plain http://host:port/. Requests to the bare prefix are redirected to
// prefix + "/" so relative asset URLs resolve.
func StripBase(prefix string, h http.Handler) http.Handler {
	if prefix == "" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == prefix:
			target := prefix + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
		case strings.HasPrefix(r.URL.Path, prefix+"/"):
			r2 := r.WithContext(context.WithValue(r.Context(), prefixedKey{}, true))
			u := *r.URL
			u.Path = strings.TrimPrefix(r.URL.Path, prefix)
			u.RawPath = ""
			r2.URL = &u
			h.ServeHTTP(w, r2)
		default:
			h.ServeHTTP(w, r)
		}
	})
}
