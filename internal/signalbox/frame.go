// Package signalbox is the relay Riders fall back to when no direct tunnel can
// be established (REL-1). It forwards opaque WireGuard packets between enrolled
// devices and can never read them (NET-7): the payload is already encrypted
// end to end between the two devices.
//
// Two transports share one Hub: plain UDP (fast, needs a forwarded port) and
// WebSocket (works behind an HTTP-only front such as a Cloudflare Tunnel, REL-2).
package signalbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

// Frame types. Every frame starts with one type byte.
const (
	TypeHello   byte = 1 // client -> hub: signed, timestamped, nonce'd identity proof
	TypeHelloOK byte = 2 // hub -> client: [cookie 8][your id 8]
	TypeReject  byte = 3 // hub -> client: [reason 1]
	TypeSend    byte = 4 // client -> hub: [cookie 8][dst id 8][wireguard packet]
	TypeRecv    byte = 5 // hub -> client: [src id 8][wireguard packet]
	TypePing    byte = 6 // either way: [cookie 8]; keeps NAT mappings open and detects a dead path
)

// Reject reasons.
const (
	RejectUnknown byte = 1 // device not enrolled, revoked or expired
	RejectStale   byte = 2 // timestamp outside the allowed window, or nonce replayed
	RejectBadSig  byte = 3
	RejectBusy    byte = 4 // the hub is full
	RejectID      byte = 5 // relay id collision with a different device, or with the Station
	RejectRate    byte = 6 // too many Hello attempts from this device
)

const (
	// Version is the relay protocol version carried in Hello.
	Version = 1

	// IDLen is the length of a relay id.
	IDLen = 8
	// CookieLen is the length of the per-session cookie that authenticates UDP
	// data frames (a UDP source address alone is spoofable).
	CookieLen = 8

	helloLen = 1 + 1 + 32 + 8 + 16 + ed25519.SignatureSize
	// MaxPayload bounds one relayed WireGuard packet. WireGuard at our MTU
	// (1420) emits at most 1452 bytes; leave room for odd peers.
	MaxPayload = 2048

	// ClockSkew is how far a Hello timestamp may differ from the hub's clock.
	ClockSkew = time.Minute
)

// ID is a short stable identifier for a device derived from its WireGuard
// public key. Eight bytes keep a full-size WireGuard packet plus our header
// inside a 1500-byte link MTU; the hub rejects collisions between different
// keys instead of trusting the truncation.
type ID [IDLen]byte

// IDFor derives the relay id of a WireGuard public key.
func IDFor(wg [32]byte) ID {
	h := sha256.New()
	h.Write([]byte("waystation-relay-id-v1\x00"))
	h.Write(wg[:])
	var id ID
	copy(id[:], h.Sum(nil))
	return id
}

// Hello is the decoded identity proof a client sends first.
type Hello struct {
	WG    [32]byte
	Time  time.Time
	Nonce [16]byte
	Sig   [ed25519.SignatureSize]byte
}

func helloSigningBytes(wg [32]byte, ts int64, nonce [16]byte) []byte {
	b := make([]byte, 0, 32+32+8+16)
	b = append(b, "waystation-relay-hello-v1\x00"...)
	b = append(b, wg[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(ts)) // #nosec G115 -- same wrap on both ends; a wrapped value is far outside ClockSkew
	b = append(b, nonce[:]...)
	return b
}

// EncodeHello builds a signed Hello frame with the device's Ed25519 key.
func EncodeHello(sign ed25519.PrivateKey, wg [32]byte, nonce [16]byte, now time.Time) []byte {
	ts := now.Unix()
	b := make([]byte, 0, helloLen)
	b = append(b, TypeHello, Version)
	b = append(b, wg[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(ts)) // #nosec G115 -- same wrap on both ends; a wrapped value is far outside ClockSkew
	b = append(b, nonce[:]...)
	b = append(b, ed25519.Sign(sign, helloSigningBytes(wg, ts, nonce))...)
	return b
}

var errFrame = errors.New("signalbox: malformed frame")

// DecodeHello parses a Hello frame (the type byte included). It does not
// verify the signature; the hub does that once it knows whose key to use.
func DecodeHello(b []byte) (*Hello, error) {
	if len(b) != helloLen || b[0] != TypeHello || b[1] != Version {
		return nil, errFrame
	}
	h := &Hello{}
	copy(h.WG[:], b[2:34])
	h.Time = time.Unix(int64(binary.BigEndian.Uint64(b[34:42])), 0) // #nosec G115 -- a huge value wraps to a time the ClockSkew check rejects
	copy(h.Nonce[:], b[42:58])
	copy(h.Sig[:], b[58:])
	return h, nil
}

// Verify checks the signature against the device's signing key.
func (h *Hello) Verify(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, helloSigningBytes(h.WG, h.Time.Unix(), h.Nonce), h.Sig[:])
}

// EncodeSend builds a client->hub data frame.
func EncodeSend(cookie [CookieLen]byte, dst ID, payload []byte) []byte {
	b := make([]byte, 0, 1+CookieLen+IDLen+len(payload))
	b = append(b, TypeSend)
	b = append(b, cookie[:]...)
	b = append(b, dst[:]...)
	return append(b, payload...)
}

// DecodeSend parses a client->hub data frame.
func DecodeSend(b []byte) (cookie [CookieLen]byte, dst ID, payload []byte, err error) {
	if len(b) < 1+CookieLen+IDLen || b[0] != TypeSend {
		return cookie, dst, nil, errFrame
	}
	copy(cookie[:], b[1:1+CookieLen])
	copy(dst[:], b[1+CookieLen:1+CookieLen+IDLen])
	payload = b[1+CookieLen+IDLen:]
	if len(payload) == 0 || len(payload) > MaxPayload {
		return cookie, dst, nil, errFrame
	}
	return cookie, dst, payload, nil
}

// EncodeRecv builds a hub->client data frame.
func EncodeRecv(src ID, payload []byte) []byte {
	b := make([]byte, 0, 1+IDLen+len(payload))
	b = append(b, TypeRecv)
	b = append(b, src[:]...)
	return append(b, payload...)
}

// DecodeRecv parses a hub->client data frame.
func DecodeRecv(b []byte) (src ID, payload []byte, err error) {
	if len(b) < 1+IDLen+1 || b[0] != TypeRecv {
		return src, nil, errFrame
	}
	copy(src[:], b[1:1+IDLen])
	return src, b[1+IDLen:], nil
}

// EncodeHelloOK builds the hub's acceptance of a Hello.
func EncodeHelloOK(cookie [CookieLen]byte, id ID) []byte {
	b := make([]byte, 0, 1+CookieLen+IDLen)
	b = append(b, TypeHelloOK)
	b = append(b, cookie[:]...)
	return append(b, id[:]...)
}

// DecodeHelloOK parses the hub's acceptance.
func DecodeHelloOK(b []byte) (cookie [CookieLen]byte, id ID, err error) {
	if len(b) != 1+CookieLen+IDLen || b[0] != TypeHelloOK {
		return cookie, id, errFrame
	}
	copy(cookie[:], b[1:1+CookieLen])
	copy(id[:], b[1+CookieLen:])
	return cookie, id, nil
}

// EncodePing builds a keepalive.
func EncodePing(cookie [CookieLen]byte) []byte {
	return append([]byte{TypePing}, cookie[:]...)
}
