// Package identity generates and stores key material: WireGuard keys
// (Curve25519) and Ed25519 signing keys. Private keys are generated on the
// device that uses them and never leave it (DEV-2, 6.1).
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/curve25519"
)

// GenerateWG returns a new WireGuard key pair.
func GenerateWG() (priv, pub [32]byte, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	copy(pub[:], p)
	return
}

// PublicWG derives the WireGuard public key for a private key.
func PublicWG(priv [32]byte) ([32]byte, error) {
	var pub [32]byte
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return pub, err
	}
	copy(pub[:], p)
	return pub, nil
}

// B64 encodes key bytes the way the API carries them.
func B64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Hex encodes key bytes for the WireGuard UAPI.
func Hex(b []byte) string { return hex.EncodeToString(b) }

// DecodeKey32 decodes a base64 32-byte key.
func DecodeKey32(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, errors.New("invalid 32-byte key")
	}
	copy(k[:], b)
	return k, nil
}

// Keys is a WireGuard + signing key set.
type Keys struct {
	WGPrivate   [32]byte
	WGPublic    [32]byte
	SignPrivate ed25519.PrivateKey
	SignPublic  ed25519.PublicKey
}

type keysFile struct {
	WGPrivate   string `json:"wg_private"`
	SignPrivate string `json:"sign_private"` // Ed25519 seed
}

// New generates a fresh key set.
func New() (*Keys, error) {
	priv, pub, err := GenerateWG()
	if err != nil {
		return nil, err
	}
	sp, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Keys{WGPrivate: priv, WGPublic: pub, SignPrivate: sk, SignPublic: sp}, nil
}

// LoadOrCreate loads keys from path, generating and saving them (0600) on
// first use.
func LoadOrCreate(path string) (*Keys, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		return decode(b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := New()
	if err != nil {
		return nil, err
	}
	if err := k.Save(path); err != nil {
		return nil, err
	}
	return k, nil
}

// Save writes the keys to path with 0600 permissions.
func (k *Keys) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(keysFile{
		WGPrivate:   B64(k.WGPrivate[:]),
		SignPrivate: B64(k.SignPrivate.Seed()),
	}, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func decode(b []byte) (*Keys, error) {
	var f keysFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	wg, err := DecodeKey32(f.WGPrivate)
	if err != nil {
		return nil, fmt.Errorf("key file: wg_private: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(f.SignPrivate)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("key file: bad sign_private")
	}
	pub, err := PublicWG(wg)
	if err != nil {
		return nil, err
	}
	sk := ed25519.NewKeyFromSeed(seed)
	return &Keys{WGPrivate: wg, WGPublic: pub, SignPrivate: sk, SignPublic: sk.Public().(ed25519.PublicKey)}, nil
}
