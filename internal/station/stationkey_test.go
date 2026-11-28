package station_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/identity"
	"github.com/nookarin/waystation/internal/signalbox"
)

// enrollRaw posts an enrollment with caller-chosen keys, like a hostile client.
func enrollRaw(t *testing.T, e *env, ticket string, wgPublic, signPublic string, sign ed25519.PrivateKey) (int, string) {
	t.Helper()
	p, err := decodeTicket(t, ticket)
	if err != nil {
		t.Fatal(err)
	}
	req := control.EnrollRequest{TicketID: p.ID, TicketSecret: p.Secret, Name: "intruder", WGPublic: wgPublic, SignPublic: signPublic}
	env, err := control.SignEnvelope(sign, "", control.TypeEnroll, req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(env)
	resp, err := http.Post(e.ctrl+"/control/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Error string `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out.Error
}

// A user with a valid ticket must not be able to enrol a device that carries the
// Station's own WireGuard key: it would take over the Station's identity on the
// Signal Box, cutting every device off from the Station and relaying as it.
func TestNoDeviceCanEnrolWithTheStationsKey(t *testing.T) {
	e := relayEnv(t)
	admin := e.setupAdmin()
	alice := e.newUser(admin, "alice")
	laptop := loadRider(t, e.join(alice, "laptop"))

	_, mine, _ := ed25519.GenerateKey(rand.Reader)
	minePub := identity.B64(mine.Public().(ed25519.PublicKey))
	stationWG := identity.B64(e.st.Keys().WGPublic[:])

	code, msg := enrollRaw(t, e, alice.ticket(), stationWG, minePub, mine)
	if code == http.StatusOK {
		t.Fatal("a device enrolled with the Station's WireGuard key (relay identity takeover)")
	}
	t.Logf("refused as expected: %d %s", code, msg)

	// The Station's signing key is just as reserved.
	code, _ = enrollRaw(t, e, alice.ticket(), identity.B64(laptop.keys.WGPublic[:]), identity.B64(e.st.Keys().SignPublic), mine)
	if code == http.StatusOK {
		t.Fatal("a device enrolled with the Station's signing key")
	}

	// Nothing about the Station's relay identity changed: a legitimate device
	// still reaches it, and the attacker's Hello (as the Station) is refused.
	if _, err := signalbox.DialWS(t.Context(), e.relayWS(), nil, mine, e.st.Keys().WGPublic); err == nil {
		t.Fatal("someone claimed the Station's relay identity")
	}
	laptop.dialUDP(t, e)
}
