package directl3

import (
	"net"
	"time"
)

const (
	// ExpressNotsentLowatBytes is the low-latency TCP_NOTSENT_LOWAT budget (16 KiB)
	// for an active Express with usable Bulk capacity.
	ExpressNotsentLowatBytes = 16384

	// DefaultTCPUserTimeoutMs is the Linux TCP_USER_TIMEOUT safety net (12s).
	// It bounds kernel retransmission stalls when even TCP ACKs vanish, while
	// application-layer active-TX probing handles fast <=10s blackhole detection.
	DefaultTCPUserTimeoutMs = 12000
)

// SocketTuneConfig configures per-lane TCP socket tuning.
type SocketTuneConfig struct {
	Role           LaneRole
	ActiveWithBulk bool
	LaneID         int
	TotalLanes     int    // Legacy callers without Role
	CongestionCtrl string // "bbr" or "brutal" (Express is always forced to "bbr")
	BrutalMbps     int    // Target Mbps per lane if CongestionCtrl == "brutal"
	BrutalCwndGain uint32 // CWND gain in tenths, default 20 (2.0x)
	NotsentLowat   int    // Configured TCP_NOTSENT_LOWAT bytes (applied on bulk lanes and single-lane mode)
	UserTimeoutMs  int    // Linux TCP_USER_TIMEOUT in ms (0 -> default 12000ms; <0 -> disabled)
}

func (c SocketTuneConfig) express() bool {
	return c.Role == RoleExpress || (c.Role == 0 && c.LaneID == 0)
}

// EffectiveCC returns the congestion control algorithm to apply for this lane.
// Express is strictly kept on BBR for ultra-low-latency control/ACKs.
func (c SocketTuneConfig) EffectiveCC() string {
	if c.express() {
		return "bbr"
	}
	if c.CongestionCtrl == "" {
		return "bbr"
	}
	return c.CongestionCtrl
}

// EffectiveNotsentLowat returns the TCP_NOTSENT_LOWAT byte budget for this lane.
func (c SocketTuneConfig) EffectiveNotsentLowat() int {
	if c.express() && (c.ActiveWithBulk || c.Role == 0 && c.TotalLanes > 1) {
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

func (cfg *Config) laneRole(id int, layered bool) LaneRole {
	role := RoleBulk
	if layered {
		role = cfg.layout.Lanes[id].Role
	} else if id == 0 {
		role = RoleExpress
	}
	return role
}
func (cfg *Config) tuneFor(id int, layered, withBulk bool) SocketTuneConfig {
	return SocketTuneConfig{
		Role: cfg.laneRole(id, layered), ActiveWithBulk: withBulk, LaneID: id,
		CongestionCtrl: cfg.BulkCC, BrutalMbps: cfg.BrutalMbps, BrutalCwndGain: cfg.BrutalCwndGain,
		NotsentLowat: cfg.NotsentLowat, UserTimeoutMs: cfg.UserTimeoutMs,
	}
}

// Publication, removal and path commits share the session lock. Only a
// changed role or low-water mark needs another setsockopt.
func refreshLanes(lanes []*laneSlot, cfg *Config, v RouteView, dormant bool, now time.Time) {
	for _, s := range lanes {
		lc := s.active.Load()
		s.health.SetDormant(dormant, now)
		if s.shaper != nil {
			s.shaper.SetDormant(dormant || !lc.Verified() || !v.contains(s))
		}
		if lc == nil {
			continue
		}
		tune := cfg.tuneFor(s.id, lc.pathID != 0, s == v.Express && len(v.Bulk) > 0)
		if tune != lc.tune {
			lc.tune = tune
			if lc.conn != nil {
				TuneTCPConn(lc.conn.RawConn(), tune)
			}
		}
	}
}
func (pc *PeerContext) refreshLocked(now time.Time) {
	refreshLanes(pc.lanes, &pc.cfg, pc.viewLocked(), pc.dormant.Load(), now)
}
func (e *Engine) refreshLocked(now time.Time) {
	refreshLanes(e.lanes, &e.cfg, e.viewLocked(), e.dormant.IsDormant(), now)
}
func (s *laneSlot) refreshLocked(now time.Time) {
	if s.peer != nil {
		s.peer.refreshLocked(now)
	} else if s.client != nil {
		s.client.refreshLocked(now)
	}
}
