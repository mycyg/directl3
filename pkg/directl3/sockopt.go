package directl3

import "net"

const (
	// ExpressNotsentLowatBytes is the low-latency TCP_NOTSENT_LOWAT budget (16 KiB)
	// locked onto Lane 0 ONLY in multi-lane configurations (TotalLanes > 1).
	ExpressNotsentLowatBytes = 16384

	// DefaultTCPUserTimeoutMs is the Linux TCP_USER_TIMEOUT safety net (12s).
	// It bounds kernel retransmission stalls when even TCP ACKs vanish, while
	// application-layer active-TX probing handles fast <=10s blackhole detection.
	DefaultTCPUserTimeoutMs = 12000
)

// SocketTuneConfig configures per-lane TCP socket tuning.
type SocketTuneConfig struct {
	LaneID         int
	TotalLanes     int    // Total configured lanes; 16 KiB express lock applies ONLY when TotalLanes > 1 && LaneID == 0
	CongestionCtrl string // "bbr" or "brutal" (Lane 0 is always forced to "bbr")
	BrutalMbps     int    // Target Mbps per lane if CongestionCtrl == "brutal"
	BrutalCwndGain uint32 // CWND gain in tenths, default 20 (2.0x)
	NotsentLowat   int    // Configured TCP_NOTSENT_LOWAT bytes (applied on bulk lanes and single-lane mode)
	UserTimeoutMs  int    // Linux TCP_USER_TIMEOUT in ms (0 -> default 12000ms; <0 -> disabled)
}

// EffectiveCC returns the congestion control algorithm to apply for this lane.
// Lane 0 Express is strictly kept on BBR for ultra-low-latency control/ACKs.
func (c SocketTuneConfig) EffectiveCC() string {
	if c.LaneID == 0 {
		return "bbr"
	}
	if c.CongestionCtrl == "" {
		return "bbr"
	}
	return c.CongestionCtrl
}

// EffectiveNotsentLowat returns the TCP_NOTSENT_LOWAT byte budget for this lane.
// To preserve single-lane throughput fairness, the 16 KiB express cap is locked
// ONLY when TotalLanes > 1 && LaneID == 0; when TotalLanes == 1 (or on bulk
// lanes), the configured NotsentLowat (or DefaultNotsentLowat) is applied.
func (c SocketTuneConfig) EffectiveNotsentLowat() int {
	if c.TotalLanes > 1 && c.LaneID == 0 {
		return ExpressNotsentLowatBytes
	}
	if c.NotsentLowat > 0 {
		return c.NotsentLowat
	}
	return DefaultNotsentLowat
}

// EffectiveUserTimeoutMs returns the Linux TCP_USER_TIMEOUT value in ms.
// A zero value defaults to DefaultTCPUserTimeoutMs (12000ms); negative disables it.
func (c SocketTuneConfig) EffectiveUserTimeoutMs() int {
	if c.UserTimeoutMs < 0 {
		return 0
	}
	if c.UserTimeoutMs == 0 {
		return DefaultTCPUserTimeoutMs
	}
	return c.UserTimeoutMs
}

// TuneTCPConn applies platform-appropriate TCP tuning to conn.
// Errors on optional kernel-specific options (like TCP_CONGESTION=brutal) are
// logged and gracefully degraded rather than failing the connection.
func TuneTCPConn(conn net.Conn, cfg SocketTuneConfig) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	tuneTCPPlatform(tc, cfg)
}
