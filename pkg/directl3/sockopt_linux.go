//go:build linux

package directl3

import (
	"encoding/binary"
	"log"
	"net"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// Linux TCP_USER_TIMEOUT = 18 (0x12)
	linuxTCPUserTimeout = 18
	// Linux TCP_NOTSENT_LOWAT = 25 (0x19)
	linuxTCPNotsentLowat = 25
	// Upstream apernet/tcp-brutal setsockopt optname.
	tcpBrutalParamsOpt = 23301
)

func tuneTCPPlatform(tc *net.TCPConn, cfg SocketTuneConfig) {
	_ = tc.SetKeepAlivePeriod(30 * time.Second)

	raw, err := tc.SyscallConn()
	if err != nil {
		return
	}

	_ = raw.Control(func(fd uintptr) {
		ifd := int(fd)

		// 1. TCP_NODELAY = 1
		_ = unix.SetsockoptInt(ifd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)

		lowat := cfg.EffectiveNotsentLowat()
		_ = unix.SetsockoptInt(ifd, unix.IPPROTO_TCP, linuxTCPNotsentLowat, lowat)

		// 3. TCP_USER_TIMEOUT (default 12000ms) as kernel-level safety net.
		if userTimeoutMs := cfg.EffectiveUserTimeoutMs(); userTimeoutMs > 0 {
			_ = unix.SetsockoptInt(ifd, unix.IPPROTO_TCP, linuxTCPUserTimeout, userTimeoutMs)
		}

		// 4. SO_KEEPALIVE fine-tuning (idle 30s, interval 10s, count 3)
		_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
		_ = unix.SetsockoptInt(ifd, unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 30)
		_ = unix.SetsockoptInt(ifd, unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 10)
		_ = unix.SetsockoptInt(ifd, unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3)

		// 5. TCP_CONGESTION: Express strictly BBR; Bulk lanes BBR or optional Brutal.
		cc := cfg.EffectiveCC()
		if err := unix.SetsockoptString(ifd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, cc); err != nil {
			if cc == "brutal" {
				log.Printf("lane %d: TCP_CONGESTION=brutal unavailable (%v), falling back to bbr", cfg.LaneID, err)
				_ = unix.SetsockoptString(ifd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
			}
			return
		}

		// 6. If tcp_brutal succeeded on a bulk lane and target Mbps > 0, pass packed 12-byte params.
		if cc == "brutal" && !cfg.express() && cfg.BrutalMbps > 0 {
			rateBytesPerSec := uint64(cfg.BrutalMbps) * 125000 // Mbps -> bytes/sec
			gain := cfg.BrutalCwndGain
			if gain == 0 {
				gain = DefaultBrutalCwndGain
			}
			// struct brutal_params { u64 rate; u32 cwnd_gain; } __packed; (12 bytes)
			var packed [12]byte
			binary.LittleEndian.PutUint64(packed[0:8], rateBytesPerSec)
			binary.LittleEndian.PutUint32(packed[8:12], gain)
			_, _, errno := unix.Syscall6(
				unix.SYS_SETSOCKOPT,
				uintptr(ifd),
				uintptr(unix.IPPROTO_TCP),
				uintptr(tcpBrutalParamsOpt),
				uintptr(unsafe.Pointer(&packed[0])),
				uintptr(len(packed)),
				0,
			)
			if errno != 0 {
				log.Printf("lane %d: TCP_BRUTAL_PARAMS(%dMbps, gain=%d) failed: %v, falling back to bbr", cfg.LaneID, cfg.BrutalMbps, gain, errno)
				_ = unix.SetsockoptString(ifd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
			}
		}
	})
}

func updateNotsentLowatPlatform(tc *net.TCPConn, lowat int) error {
	raw, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, linuxTCPNotsentLowat, lowat)
	}); err != nil {
		return err
	}
	return sockErr
}

func readTCPCongestionPlatform(tc *net.TCPConn) string {
	raw, err := tc.SyscallConn()
	if err != nil {
		return ""
	}
	var cc string
	_ = raw.Control(func(fd uintptr) {
		if s, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION); err == nil {
			cc = strings.TrimRight(s, "\x00")
		}
	})
	return cc
}
