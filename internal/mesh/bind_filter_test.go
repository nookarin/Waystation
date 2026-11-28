package mesh

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/nookarin/waystation/internal/signalbox"
)

// fakeInner records what the bind sends, so intercepted probes can be checked
// without a network.
type fakeInner struct {
	mu   sync.Mutex
	sent [][]byte
}

func (f *fakeInner) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (f *fakeInner) Close() error                                    { return nil }
func (f *fakeInner) SetMark(uint32) error                            { return nil }
func (f *fakeInner) BatchSize() int                                  { return 8 }
func (f *fakeInner) ParseEndpoint(string) (conn.Endpoint, error) {
	return relayEndpoint{signalbox.ID{1}}, nil
}
func (f *fakeInner) Send(bufs [][]byte, _ conn.Endpoint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range bufs {
		f.sent = append(f.sent, append([]byte(nil), b...))
	}
	return nil
}

// wgData builds a WireGuard transport message (type 4) whose receiver index
// equals the STUN magic cookie, the worst case for the STUN check.
func wgData(payload string) []byte {
	b := make([]byte, 16+len(payload))
	b[0] = 4
	binary.BigEndian.PutUint32(b[4:8], 0x2112A442)
	copy(b[16:], payload)
	return b
}

// wireguard-go reads packet i from its own buffer array, not from the slices it
// hands to the receive function. Compacting a batch must therefore move bytes
// into each slot's own buffer; swapping slice headers made WireGuard parse the
// intercepted probe and shared buffers between slots.
func TestFilterCompactsABatchByCopyingIntoEachSlot(t *testing.T) {
	inner := &fakeInner{}
	b := newBindOver(inner)

	const slots = 4
	var backing [slots][2048]byte // wireguard-go's per-slot buffers
	packets := make([][]byte, slots)
	for i := range packets {
		packets[i] = backing[i][:]
	}
	sizes := make([]int, slots)
	eps := make([]conn.Endpoint, slots)

	tok := NewToken()
	probe := append([]byte{probeByte}, tok[:]...)
	first, second := wgData("first"), wgData("second")
	fake := func(pk [][]byte, sz []int, ep []conn.Endpoint) (int, error) {
		in := [][]byte{probe, first, probe, second}
		for i, d := range in {
			sz[i] = copy(pk[i], d)
			ep[i] = relayEndpoint{signalbox.ID{byte(i + 1)}}
		}
		return len(in), nil
	}

	n, err := b.filter(fake)(packets, sizes, eps)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("kept %d packets, want the 2 WireGuard ones (probes removed, and a packet carrying the STUN cookie kept)", n)
	}
	// Each kept packet sits in its own slot's buffer, in order...
	for i, want := range [][]byte{first, second} {
		if &packets[i][0] != &backing[i][0] {
			t.Fatalf("slot %d no longer points at its own buffer (slice headers were swapped)", i)
		}
		if !bytes.Equal(packets[i][:sizes[i]], want) {
			t.Fatalf("slot %d holds %q, want %q", i, packets[i][:sizes[i]], want)
		}
	}
	// ...with the right sender attached.
	if eps[0].(relayEndpoint).id[0] != 2 || eps[1].(relayEndpoint).id[0] != 4 {
		t.Fatalf("endpoints did not follow their packets: %v %v", eps[0], eps[1])
	}
	// Both probes were answered, with an ack echoing the token.
	inner.mu.Lock()
	defer inner.mu.Unlock()
	if len(inner.sent) != 2 || inner.sent[0][0] != ackByte || !bytes.Equal(inner.sent[0][1:], tok[:]) {
		t.Fatalf("probes not acknowledged: %v", inner.sent)
	}
}

func TestWireGuardPacketsAreNeverMistakenForSTUN(t *testing.T) {
	b := newBindOver(&fakeInner{})
	if b.intercept(wgData("x"), relayEndpoint{}) {
		t.Fatal("a WireGuard data packet whose receiver index equals the STUN cookie was swallowed")
	}
	for typ := byte(1); typ <= 4; typ++ {
		p := make([]byte, 32)
		p[0] = typ
		binary.BigEndian.PutUint32(p[4:8], 0x2112A442)
		if b.intercept(p, relayEndpoint{}) {
			t.Fatalf("WireGuard message type %d swallowed", typ)
		}
	}
	if !isWireGuardMessage(wgData("x")) || isWireGuardMessage([]byte{0, 1, 0, 0}) || isWireGuardMessage([]byte{1, 1, 0, 0}) {
		t.Fatal("isWireGuardMessage misclassifies")
	}
}
