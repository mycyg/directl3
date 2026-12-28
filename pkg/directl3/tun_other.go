//go:build !linux

package directl3

import "fmt"

// OpenTUN is only supported natively on Linux (/dev/net/tun).
// Unit tests on macOS/other platforms use NewPipeTun directly.
func OpenTUN(name string, mtu int, cidr string) (TunDevice, error) {
	return nil, fmt.Errorf("native /dev/net/tun is only supported on Linux (requested %q)", name)
}
