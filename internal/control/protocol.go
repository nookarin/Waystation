// Package control implements the Station <-> Rider control channel (NET-2,
// NET-3): signed messages over HTTP(S) and WebSocket.
//
// Rider -> Station: every message is an Envelope signed with the Rider's
// Ed25519 key, carrying a timestamp and a single-use nonce. The Station
// rejects unsigned, mis-signed, stale or replayed messages.
//
// Station -> Rider: every message is signed with the Station's Ed25519 key,
// which the Rider pinned from its ticket. Messages are bound to the connection
// (ConnNonce) and carry a strictly increasing sequence number, so a network
// attacker can neither forge a peer list nor replay an old one. This keeps the
// channel authentic even before TLS is in play; confidentiality comes from
// TLS (TLS-1/TLS-2).
package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

const protoVersion = "waystation/1"

// MaxSkew is the accepted clock difference between Rider and Station.
const MaxSkew = 2 * time.Minute

// Message types.
const (
	TypeEnroll    = "enroll"    // Rider -> Station (HTTP)
	TypeConnect   = "connect"   // Rider -> Station (WebSocket handshake header)
	TypeEndpoints = "endpoints" // Rider -> Station
	TypePing      = "ping"      // Rider -> Station
	TypeWhistle   = "whistle"   // Rider -> Station (HTTP): wake one of the sender's own devices
	TypeEnrolled  = "enrolled"  // Station -> Rider
	TypeNetmap    = "netmap"    // Station -> Rider
)

// Errors.
var (
	ErrBadSignature = errors.New("bad signature")
	ErrStale        = errors.New("message timestamp outside accepted window")
	ErrReplay       = errors.New("nonce already used")
)

// Envelope is a signed Rider -> Station message.
type Envelope struct {
	Device  string          `json:"device,omitempty"` // empty for enroll (self-certifying)
	TS      int64           `json:"ts"`
	Nonce   string          `json:"nonce"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
	Sig     string          `json:"sig"`
}

func (e *Envelope) signingBytes() []byte {
	h := sha256.Sum256(e.Payload)
	return []byte(fmt.Sprintf("%s\nrider\n%s\n%d\n%s\n%s\n%x", protoVersion, e.Device, e.TS, e.Nonce, e.Type, h))
}

// NewNonce returns a random single-use nonce.
func NewNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// SignEnvelope builds and signs an Envelope.
func SignEnvelope(priv ed25519.PrivateKey, device, typ string, payload any, now time.Time) (*Envelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	e := &Envelope{Device: device, TS: now.Unix(), Nonce: NewNonce(), Type: typ, Payload: raw}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, e.signingBytes()))
	return e, nil
}

// VerifySignature checks only the signature.
func (e *Envelope) VerifySignature(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize || e.Nonce == "" || len(e.Nonce) > 64 {
		return ErrBadSignature
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil || !ed25519.Verify(pub, e.signingBytes(), sig) {
		return ErrBadSignature
	}
	return nil
}

// Verifier checks signature, freshness and nonce uniqueness.
type Verifier struct {
	mu     sync.Mutex
	seen   map[string]time.Time
	now    func() time.Time
	maxAge time.Duration
}

// NewVerifier builds a Verifier.
func NewVerifier() *Verifier {
	return &Verifier{seen: map[string]time.Time{}, now: time.Now, maxAge: 2 * MaxSkew}
}

// Check validates an envelope signed by pub. A nonce is consumed only when the
// signature is valid, so an attacker cannot pre-burn a victim's nonces.
func (v *Verifier) Check(e *Envelope, pub ed25519.PublicKey) error {
	if err := e.VerifySignature(pub); err != nil {
		return err
	}
	now := v.now()
	ts := time.Unix(e.TS, 0)
	if ts.Before(now.Add(-MaxSkew)) || ts.After(now.Add(MaxSkew)) {
		return ErrStale
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.seen) > 4096 {
		for k, t := range v.seen {
			if now.Sub(t) > v.maxAge {
				delete(v.seen, k)
			}
		}
	}
	if len(v.seen) >= 100000 { // hard cap: refuse rather than grow without bound
		return ErrStale
	}
	key := string(pub) + "|" + e.Nonce
	if _, dup := v.seen[key]; dup {
		return ErrReplay
	}
	v.seen[key] = now
	return nil
}

// Signed is a Station -> Rider message.
type Signed struct {
	Type      string          `json:"type"`
	ConnNonce string          `json:"conn"` // nonce of the Rider message this answers / connection it belongs to
	Seq       uint64          `json:"seq"`
	TS        int64           `json:"ts"`
	Payload   json.RawMessage `json:"payload"`
	Sig       string          `json:"sig"`
}

func (m *Signed) signingBytes() []byte {
	h := sha256.Sum256(m.Payload)
	return []byte(fmt.Sprintf("%s\nstation\n%s\n%s\n%d\n%d\n%x", protoVersion, m.Type, m.ConnNonce, m.Seq, m.TS, h))
}

// SignStation builds and signs a Station message.
func SignStation(priv ed25519.PrivateKey, typ, connNonce string, seq uint64, payload any, now time.Time) (*Signed, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	m := &Signed{Type: typ, ConnNonce: connNonce, Seq: seq, TS: now.Unix(), Payload: raw}
	m.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m.signingBytes()))
	return m, nil
}

// Verify checks the Station signature. The caller enforces ConnNonce and Seq.
func (m *Signed) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	sig, err := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil || !ed25519.Verify(pub, m.signingBytes(), sig) {
		return ErrBadSignature
	}
	return nil
}

// ---- payloads ----

// EnrollRequest is the payload of a TypeEnroll envelope.
type EnrollRequest struct {
	TicketID     string   `json:"ticket_id"`
	TicketSecret string   `json:"ticket_secret"`
	Name         string   `json:"name"`
	WGPublic     string   `json:"wg_public"`
	SignPublic   string   `json:"sign_public"`
	MAC          string   `json:"mac,omitempty"`
	Endpoints    []string `json:"endpoints,omitempty"`
}

// EndpointsReport is the payload of a TypeEndpoints envelope.
type EndpointsReport struct {
	Endpoints []string `json:"endpoints"`
}

// StationInfo describes the Station as a WireGuard peer.
type StationInfo struct {
	WGPublic string `json:"wg_public"`
	MeshIP   string `json:"mesh_ip"`
	WGPort   int    `json:"wg_port"`
}

// PeerInfo describes another device this device may reach.
type PeerInfo struct {
	DeviceID  string   `json:"device_id"`
	Name      string   `json:"name"`
	WGPublic  string   `json:"wg_public"`
	MeshIP    string   `json:"mesh_ip"`
	Endpoints []string `json:"endpoints"`
}

// Netmap is the full network view for one device. It is sent on enrollment and
// again on every change (NET-3).
type Netmap struct {
	DeviceID string      `json:"device_id"`
	MeshIP   string      `json:"mesh_ip"`
	MeshCIDR string      `json:"mesh_cidr"`
	Station  StationInfo `json:"station"`
	Peers    []PeerInfo  `json:"peers"`
}
