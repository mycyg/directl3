//go:build !linux

package directl3

import "net"

// ReadTCPSample is unavailable on non-Linux platforms; callers fall back to
// application-layer health and queue signals.
func ReadTCPSample(_ net.Conn) (TCPSample, error) {
	return TCPSample{}, ErrTCPInfoUnavailable
}
