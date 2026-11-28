// Package whistle sends Wake-on-LAN magic packets (WOL-2). Broadcast packets
// only reach the LAN when the Station runs with host networking (or macvlan);
// from a bridged container they would go nowhere, so Available reports it.
package whistle

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// ErrBadMAC is returned for anything that is not a usable unicast MAC address.
var ErrBadMAC = errors.New("invalid MAC address")

// NormalizeMAC parses "aa:bb:cc:dd:ee:ff" (also "-" or "." separated, any case)
// and returns it lower-case with colons. An empty string is allowed and clears
// the address.
func NormalizeMAC(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return "", ErrBadMAC
	}
	allZero, allFF := true, true
	for _, b := range hw {
		allZero = allZero && b == 0
		allFF = allFF && b == 0xff
	}
	if allZero || allFF || hw[0]&1 == 1 { // zero, broadcast, or multicast
		return "", ErrBadMAC
	}
	return hw.String(), nil
}

// MagicPacket builds the 102-byte payload: six 0xFF bytes then the MAC 16 times.
func MagicPacket(mac string) ([]byte, error) {
	n, err := NormalizeMAC(mac)
	if err != nil || n == "" {
		return nil, ErrBadMAC
	}
	hw, _ := net.ParseMAC(n)
	pkt := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		pkt = append(pkt, 0xff)
	}
	for i := 0; i < 16; i++ {
		pkt = append(pkt, hw...)
	}
	return pkt, nil
}

// Target is a broadcast destination.
type Target struct {
	Iface string
	Addr  string // ip:port
}

// Broadcasts lists the directed-broadcast address of every usable IPv4 LAN
// interface, on UDP port 9 (the "discard" port WOL conventionally uses).
func Broadcasts() []Target {
	var out []Target
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagBroadcast == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			if ip4 == nil || ip4.IsLinkLocalUnicast() {
				continue
			}
			mask := net.IP(ipn.Mask).To4()
			if mask == nil {
				continue
			}
			b := make(net.IP, 4)
			for i := range b {
				b[i] = ip4[i] | ^mask[i]
			}
			out = append(out, Target{Iface: ifc.Name, Addr: net.JoinHostPort(b.String(), "9")})
		}
	}
	return out
}

// Available reports whether Whistle can reach a LAN, and if not, why. A
// container on a Docker bridge sees only its own 172.x address on eth0.
func Available() (bool, string) {
	ts := Broadcasts()
	if len(ts) == 0 {
		return false, "no LAN network interface found"
	}
	if len(ts) == 1 && ts[0].Iface == "eth0" {
		if ip, _, err := net.SplitHostPort(ts[0].Addr); err == nil {
			if p := net.ParseIP(ip); p != nil && p.To4() != nil && p.To4()[0] == 172 && p.To4()[1]&0xf0 == 16 {
				return false, "the Station looks like it is on a Docker bridge network; Wake-on-LAN needs host networking"
			}
		}
	}
	return true, ""
}

// Send broadcasts a magic packet for mac on every LAN interface and returns how
// many broadcasts went out.
func Send(mac string) (int, error) {
	pkt, err := MagicPacket(mac)
	if err != nil {
		return 0, err
	}
	targets := Broadcasts()
	if len(targets) == 0 {
		return 0, errors.New("no LAN network interface to send from")
	}
	sent := 0
	var last error
	for _, t := range targets {
		if err := sendTo(t.Addr, pkt); err != nil {
			last = err
			continue
		}
		sent++
	}
	if sent == 0 {
		return 0, fmt.Errorf("could not send: %w", last)
	}
	return sent, nil
}

func sendTo(addr string, pkt []byte) error {
	c, err := net.Dial("udp4", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write(pkt)
	return err
}
