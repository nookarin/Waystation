package whistle

import (
	"bytes"
	"errors"
	"testing"
)

func TestNormalizeMAC(t *testing.T) {
	for in, want := range map[string]string{
		"AA:BB:CC:DD:EE:FF":    "aa:bb:cc:dd:ee:ff",
		"aa-bb-cc-dd-ee-f0":    "aa:bb:cc:dd:ee:f0",
		"  02:00:00:00:00:01 ": "02:00:00:00:00:01",
		"":                     "",
	} {
		if got, err := NormalizeMAC(in); err != nil || got != want {
			t.Errorf("NormalizeMAC(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"nonsense", "aa:bb:cc:dd:ee", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "aa:bb:cc:dd:ee:ff:00:11"} {
		if _, err := NormalizeMAC(bad); !errors.Is(err, ErrBadMAC) {
			t.Errorf("NormalizeMAC(%q) should fail, got %v", bad, err)
		}
	}
}

func TestMagicPacket(t *testing.T) {
	p, err := MagicPacket("02:11:22:33:44:55")
	if err != nil || len(p) != 102 {
		t.Fatalf("packet: %d %v", len(p), err)
	}
	if !bytes.Equal(p[:6], bytes.Repeat([]byte{0xff}, 6)) {
		t.Fatal("header is not 6x 0xFF")
	}
	mac := []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	for i := 0; i < 16; i++ {
		if !bytes.Equal(p[6+i*6:12+i*6], mac) {
			t.Fatalf("repetition %d wrong", i)
		}
	}
	if _, err := MagicPacket(""); err == nil {
		t.Fatal("empty MAC must not produce a packet")
	}
}
