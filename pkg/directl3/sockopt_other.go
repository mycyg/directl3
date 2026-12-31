//go:build !linux

package directl3

import (
	"net"
	"time"
)

// tuneTCPPlatform applies non-Linux TCP socket defaults.
// TCP_NOTSENT_LOWAT and TCP_USER_TIMEOUT are Linux-only kernel socket options.
func tuneTCPPlatform(tc *net.TCPConn, _ SocketTuneConfig) {
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
}

func updateNotsentLowatPlatform(_ *net.TCPConn, _ int) error {
	return nil
}

func readTCPCongestionPlatform(_ *net.TCPConn) string {
	return ""
}
