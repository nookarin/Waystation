//go:build linux

package mesh

import "golang.org/x/sys/unix"

// unixSetNonblock makes a descriptor non-blocking, as the TUN reader expects.
func unixSetNonblock(fd int) error { return unix.SetNonblock(fd, true) }
