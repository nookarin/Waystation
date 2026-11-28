// Package routes decides which devices may see (and so reach) each other (ACL-1).
//
// Isolation works at the key-distribution level: a device is only ever told
// about the WireGuard public keys of peers it is allowed to reach. WireGuard
// itself drops traffic from, and cannot route traffic to, any key it was never
// given. Until Rider-side enforcement (ACL-3) lands this is the only barrier,
// so this function is the security boundary and is tested accordingly.
package routes

import (
	"time"

	"github.com/nookarin/waystation/internal/devices"
)

// VisiblePeers returns the peers `self` may reach under the default policy:
// the other usable devices of the same user (not revoked, keys not expired).
// Cross-user devices are never included. A `self` that is revoked or whose
// keys expired (DEV-4, DEV-5) sees nothing. The callers already pass only
// active devices; this function enforces it too because it is the boundary.
func VisiblePeers(self *devices.Device, all []*devices.Device) []*devices.Device {
	out := []*devices.Device{}
	now := time.Now()
	if self == nil || !self.Usable(now) {
		return out
	}
	for _, d := range all {
		if d.ID == self.ID || !d.Usable(now) || d.UserID != self.UserID {
			continue
		}
		out = append(out, d)
	}
	return out
}
