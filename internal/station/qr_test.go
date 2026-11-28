package station_test

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"
)

// DEV-7: a ticket can also be shown as a QR code, rendered by the Station itself.
func TestTicketComesWithAQRCode(t *testing.T) {
	e := start(t)
	admin := e.setupAdmin()
	out := admin.mustOK("POST", "/api/tickets", map[string]string{})
	ticket, _ := out["ticket"].(string)
	if !strings.HasPrefix(ticket, "wst1.") {
		t.Fatalf("ticket = %q", ticket)
	}
	uri, _ := out["qr"].(string)
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(uri, prefix) {
		t.Fatalf("qr = %.40q, want a PNG data URI", uri)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, prefix))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("qr is not a valid PNG: %v", err)
	}
	if b := img.Bounds(); b.Dx() < 100 || b.Dx() != b.Dy() {
		t.Fatalf("unexpected QR size %v", b)
	}
	// Two tickets differ, so their codes differ too.
	other := admin.mustOK("POST", "/api/tickets", map[string]string{})
	if other["qr"] == uri {
		t.Fatal("two tickets produced the same QR code")
	}
}
