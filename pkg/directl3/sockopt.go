package directl3

import (
	"fmt"
	"math"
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

	// Dynamic TCP_NOTSENT_LOWAT bounds for bulk lanes (v1.3 Section A4.3).
	MinDynamicNotsentLowatBytes     = 8 * 1024  // 8 KiB
	MaxDynamicNotsentLowatBytes     = 96 * 1024 // 96 KiB
	DefaultDynamicNotsentLowatBytes = 32 * 1024 // 32 KiB conservative initial value when unmeasured
	DynamicNotsentLowatTargetSec    = 0.020     // 20ms target kernel unsent backlog
	DynamicNotsentLowatHysteresis   = 0.25      // update only when delta > 25%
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

// DynamicNotsentLowat computes an adaptive bulk TCP_NOTSENT_LOWAT target from
// effectiveRateBps (bit/s): clamp(8 KiB, 96 KiB, rate*0.020/8), defaulting to
// 32 KiB when rate is unmeasured (<=0). It returns changed=true only when
// curLowat <= 0 or |target - curLowat| / curLowat > 25%.
func DynamicNotsentLowat(effectiveRateBps float64, curLowat int) (newLowat int, changed bool) {
	target := DefaultDynamicNotsentLowatBytes
	if effectiveRateBps > 0 && !math.IsNaN(effectiveRateBps) && !math.IsInf(effectiveRateBps, 0) {
		raw := effectiveRateBps * DynamicNotsentLowatTargetSec / 8.0
		switch {
		case raw <= float64(MinDynamicNotsentLowatBytes):
			target = MinDynamicNotsentLowatBytes
		case raw >= float64(MaxDynamicNotsentLowatBytes):
			target = MaxDynamicNotsentLowatBytes
		default:
			target = int(math.Round(raw))
		}
	}

	if curLowat <= 0 {
		return target, true
	}

	diff := target - curLowat
	if diff < 0 {
		diff = -diff
	}
	// Strictly > 25% hysteresis: diff / curLowat > 1/4 <=> diff * 4 > curLowat.
	if diff*4 > curLowat {
		return target, true
	}
	return curLowat, false
}

// UpdateNotsentLowat dynamically updates Linux TCP_NOTSENT_LOWAT on a live
// TCP connection. Non-TCP connections and non-Linux platforms are no-ops.
func UpdateNotsentLowat(conn net.Conn, lowat int) error {
	if lowat <= 0 {
		return fmt.Errorf("invalid TCP_NOTSENT_LOWAT value %d", lowat)
	}
	tc, ok := conn.(*net.TCPConn)
	if !ok || tc == nil {
		return nil
	}
	return updateNotsentLowatPlatform(tc, lowat)
}

// ReadTCPCongestion reads back the active kernel TCP_CONGESTION algorithm name
// for conn (e.g. "bbr", "cubic", "brutal"), or returns "" when unavailable.
func ReadTCPCongestion(conn net.Conn) string {
	tc, ok := conn.(*net.TCPConn)
	if !ok || tc == nil {
		return ""
	}
	return readTCPCongestionPlatform(tc)
}

func (cfg *Config) laneRole(id int, layered bool) LaneRole {
	return cfg.laneRoleForLayout(cfg.layout, id, layered)
}

func (cfg *Config) laneRoleForLayout(layout *PathLayout, id int, layered bool) LaneRole {
	role := RoleBulk
	if layered && layout != nil && id >= 0 && id < len(layout.Lanes) {
		role = layout.Lanes[id].Role
	} else if !layered && id == 0 {
		role = RoleExpress
	}
	return role
}

func (cfg *Config) tuneFor(id int, layered, withBulk bool) SocketTuneConfig {
	return cfg.tuneForLayout(cfg.layout, id, layered, withBulk)
}

func (cfg *Config) tuneForLayout(layout *PathLayout, id int, layered, withBulk bool) SocketTuneConfig {
	return SocketTuneConfig{
		Role: cfg.laneRoleForLayout(layout, id, layered), ActiveWithBulk: withBulk, LaneID: id,
		CongestionCtrl: cfg.BulkCC, BrutalMbps: cfg.BrutalMbps, BrutalCwndGain: cfg.BrutalCwndGain,
		NotsentLowat: cfg.NotsentLowat, UserTimeoutMs: cfg.UserTimeoutMs,
	}
}

// Publication, removal and path commits share the session lock. Only a
// changed role or low-water mark needs another setsockopt.
func refreshLanes(lanes []*laneSlot, cfg *Config, layout *PathLayout, v RouteView, dormant bool, now time.Time) {
	for _, s := range lanes {
		lc := s.active.Load()
		s.health.SetDormant(dormant, now)
		if s.shaper != nil {
			s.shaper.SetDormant(dormant || !lc.Verified() || !v.contains(s))
		}
		if lc == nil {
			continue
		}
		tune := cfg.tuneForLayout(layout, s.id, lc.pathID != 0, s == v.Express && len(v.Bulk) > 0)
		if tune != lc.tune {
			lc.tune = tune
			if lc.conn != nil {
				TuneTCPConn(lc.conn.RawConn(), tune)
				lc.syncSocketTelemetry(tune)
			}
		}
	}
}
func (pc *PeerContext) refreshLocked(now time.Time) {
	refreshLanes(pc.lanes, &pc.cfg, pc.layoutLocked(), pc.viewLocked(), pc.dormant.Load(), now)
}
func (e *Engine) refreshLocked(now time.Time) {
	refreshLanes(e.lanes, &e.cfg, e.cfg.layout, e.viewLocked(), e.dormant.IsDormant(), now)
}
func (s *laneSlot) refreshLocked(now time.Time) {
	if s.peer != nil {
		s.peer.refreshLocked(now)
	} else if s.client != nil {
		s.client.refreshLocked(now)
	}
}
