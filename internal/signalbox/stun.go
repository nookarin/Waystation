package signalbox

import (
	"net"
	"net/netip"

	"github.com/pion/stun/v3"
)

// STUNReply answers a STUN Binding request with the sender's public address
// (NET-5). Plug it into UDPServer.Other so the relay port doubles as the STUN
// server: devices learn their public address from the Station itself, with no
// third-party service involved. It returns nil for anything that is not a
// well-formed Binding request.
func STUNReply(pkt []byte, from netip.AddrPort) []byte {
	if !stun.IsMessage(pkt) {
		return nil
	}
	var req stun.Message
	req.Raw = append([]byte(nil), pkt...)
	if req.Decode() != nil || req.Type != stun.BindingRequest {
		return nil
	}
	resp, err := stun.Build(
		stun.NewTransactionIDSetter(req.TransactionID),
		stun.BindingSuccess,
		&stun.XORMappedAddress{IP: net.IP(from.Addr().Unmap().AsSlice()), Port: int(from.Port())},
		stun.Fingerprint,
	)
	if err != nil {
		return nil
	}
	return resp.Raw
}
