package station_test

import (
	"testing"

	"github.com/nookarin/waystation/internal/tickets"
)

func decodeTicket(t *testing.T, s string) (tickets.Payload, error) {
	t.Helper()
	p, err := tickets.Decode(s)
	if err != nil {
		t.Fatal(err)
	}
	return p, nil
}
