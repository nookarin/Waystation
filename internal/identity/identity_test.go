package identity

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWGKeyPairIsClampedAndConsistent(t *testing.T) {
	priv, pub, err := GenerateWG()
	if err != nil {
		t.Fatal(err)
	}
	if priv[0]&7 != 0 || priv[31]&0x80 != 0 || priv[31]&0x40 == 0 {
		t.Fatal("private key is not clamped per Curve25519")
	}
	again, err := PublicWG(priv)
	if err != nil || again != pub {
		t.Fatal("public key does not match private key")
	}
	p2, _, _ := GenerateWG()
	if p2 == priv {
		t.Fatal("keys must be random")
	}
}

func TestLoadOrCreateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "keys.json")
	k1, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if k1.WGPrivate != k2.WGPrivate || !bytes.Equal(k1.SignPrivate, k2.SignPrivate) || k1.WGPublic != k2.WGPublic {
		t.Fatal("keys changed across loads")
	}
	// the loaded signing key actually works
	msg := []byte("hello")
	if !ed25519.Verify(k2.SignPublic, msg, ed25519.Sign(k2.SignPrivate, msg)) {
		t.Fatal("signing key broken after reload")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("private key file mode %v, want 0600", fi.Mode().Perm())
		}
	}
}

func TestLoadRejectsCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"empty":    ``,
		"junk":     `not json`,
		"short wg": `{"wg_private":"AAAA","sign_private":"AAAA"}`,
	} {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(content), 0o600)
		if _, err := LoadOrCreate(p); err == nil {
			t.Errorf("%s: corrupt key file accepted (must never silently regenerate keys)", name)
		}
	}
}

func TestDecodeKey32(t *testing.T) {
	_, pub, _ := GenerateWG()
	got, err := DecodeKey32(B64(pub[:]))
	if err != nil || got != pub {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", "!!", B64([]byte("short")), B64(make([]byte, 33))} {
		if _, err := DecodeKey32(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
