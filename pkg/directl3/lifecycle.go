package directl3

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DormantModeKeepLane0 (default): saves idle traffic while keeping Lane 0 on
	// low-frequency keepalive (60s-90s) so BOTH client-initiated and
	// server-initiated traffic wake the tunnel immediately.
	DormantModeKeepLane0 = "keep_lane0"

	// DormantModeCloseAll (optional): closes all outer TCP lanes when dormant for
	// true 0 B/s idle traffic; supports client-initiated cold wake only.
	DormantModeCloseAll = "close_all"

	// DormantModeDisabled (optional): keeps all lanes open indefinitely with zero
	// idle dormancy transitions (eliminates cold-wake stalls on interactive links).
	DormantModeDisabled = "disabled"

	// Default organic lifecycle parameters (Rev 2 / v1.1).
	DefaultLazyDialMin    = 400 * time.Millisecond
	DefaultLazyDialMax    = 3500 * time.Millisecond
	DefaultWakeDialMin    = time.Duration(0)
	DefaultWakeDialMax    = 50 * time.Millisecond
	DefaultRollAgeMin     = 6 * time.Minute
	DefaultRollAgeMax     = 15 * time.Minute
	DefaultRollBytesMin   = int64(150 << 20) // 150 MiB bidirectional (tx+rx)
	DefaultRollBytesMax   = int64(400 << 20) // 400 MiB bidirectional (tx+rx)
	DefaultDormantAfter   = 3 * time.Minute
	DefaultDormantKeepMin = 60 * time.Second
	DefaultDormantKeepMax = 90 * time.Second
)

// LifecycleConfig configures organic lane dialing, randomized Make-Before-Break
// rolling budgets, and dual-mode idle dormancy.
type LifecycleConfig struct {
	LazyDialMin         time.Duration // Default 400ms (cold process startup stagger)
	LazyDialMax         time.Duration // Default 3.5s (cold process startup stagger)
	WakeDialMin         time.Duration // Default 0ms (fast dormancy wakeup redial)
	WakeDialMax         time.Duration // Default 50ms (fast dormancy wakeup redial)
	RollAgeMin          time.Duration // Default 6m
	RollAgeMax          time.Duration // Default 15m
	RollBytesMin        int64         // Default 150 MiB (bidirectional tx+rx)
	RollBytesMax        int64         // Default 400 MiB (bidirectional tx+rx)
	DormantMode         string        // "keep_lane0" (default), "close_all", or "disabled"
	DormantAfter        time.Duration // Default 3m without real TUN traffic
	DormantKeepaliveMin time.Duration // Default 60s
	DormantKeepaliveMax time.Duration // Default 90s
}

// DefaultLifecycleConfig returns the Rev 2 default LifecycleConfig.
func DefaultLifecycleConfig() LifecycleConfig {
	return LifecycleConfig{
		LazyDialMin:         DefaultLazyDialMin,
		LazyDialMax:         DefaultLazyDialMax,
		WakeDialMin:         DefaultWakeDialMin,
		WakeDialMax:         DefaultWakeDialMax,
		RollAgeMin:          DefaultRollAgeMin,
		RollAgeMax:          DefaultRollAgeMax,
		RollBytesMin:        DefaultRollBytesMin,
		RollBytesMax:        DefaultRollBytesMax,
		DormantMode:         DormantModeKeepLane0,
		DormantAfter:        DefaultDormantAfter,
		DormantKeepaliveMin: DefaultDormantKeepMin,
		DormantKeepaliveMax: DefaultDormantKeepMax,
	}
}

// NormalizeAndValidate populates missing defaults and validates all bounds.
func (c *LifecycleConfig) NormalizeAndValidate() error {
	c.DormantMode = strings.ToLower(strings.TrimSpace(c.DormantMode))
	switch c.DormantMode {
	case "":
		c.DormantMode = DormantModeKeepLane0
	case "off", "none":
		c.DormantMode = DormantModeDisabled
	case DormantModeKeepLane0, DormantModeCloseAll, DormantModeDisabled:
	default:
		return fmt.Errorf("invalid dormant_mode %q: must be %q, %q, or %q",
			c.DormantMode, DormantModeKeepLane0, DormantModeCloseAll, DormantModeDisabled)
	}

	if c.LazyDialMin < 0 || c.LazyDialMax < 0 {
		return errorsInvalidRange("lazy_dial", c.LazyDialMin, c.LazyDialMax)
	}
	if c.LazyDialMin == 0 && c.LazyDialMax == 0 {
		c.LazyDialMin = DefaultLazyDialMin
		c.LazyDialMax = DefaultLazyDialMax
	} else if c.LazyDialMax == 0 {
		c.LazyDialMax = c.LazyDialMin
	}
	if c.LazyDialMin > c.LazyDialMax {
		return errorsInvalidRange("lazy_dial", c.LazyDialMin, c.LazyDialMax)
	}

	if c.WakeDialMin < 0 || c.WakeDialMax < 0 {
		return errorsInvalidRange("wake_dial", c.WakeDialMin, c.WakeDialMax)
	}
	if c.WakeDialMin == 0 && c.WakeDialMax == 0 {
		c.WakeDialMin = DefaultWakeDialMin
		c.WakeDialMax = DefaultWakeDialMax
	} else if c.WakeDialMax == 0 {
		c.WakeDialMax = c.WakeDialMin
	}
	if c.WakeDialMin > c.WakeDialMax {
		return errorsInvalidRange("wake_dial", c.WakeDialMin, c.WakeDialMax)
	}

	if c.RollAgeMin < 0 || c.RollAgeMax < 0 {
		return errorsInvalidRange("roll_age", c.RollAgeMin, c.RollAgeMax)
	}
	if c.RollAgeMin == 0 && c.RollAgeMax == 0 {
		c.RollAgeMin = DefaultRollAgeMin
		c.RollAgeMax = DefaultRollAgeMax
	} else if c.RollAgeMax == 0 {
		c.RollAgeMax = c.RollAgeMin
	}
	if c.RollAgeMin > c.RollAgeMax {
		return errorsInvalidRange("roll_age", c.RollAgeMin, c.RollAgeMax)
	}

	if c.RollBytesMin < 0 || c.RollBytesMax < 0 {
		return fmt.Errorf("lifecycle roll_bytes range invalid: min=%d max=%d", c.RollBytesMin, c.RollBytesMax)
	}
	if c.RollBytesMin == 0 && c.RollBytesMax == 0 {
		c.RollBytesMin = DefaultRollBytesMin
		c.RollBytesMax = DefaultRollBytesMax
	} else if c.RollBytesMax == 0 {
		c.RollBytesMax = c.RollBytesMin
	}
	if c.RollBytesMin > c.RollBytesMax {
		return fmt.Errorf("lifecycle roll_bytes_min %d > max %d", c.RollBytesMin, c.RollBytesMax)
	}

	if c.DormantAfter < 0 {
		return fmt.Errorf("lifecycle dormant_after %v must be >= 0", c.DormantAfter)
	}
	if c.DormantAfter == 0 {
		c.DormantAfter = DefaultDormantAfter
	}

	if c.DormantKeepaliveMin < 0 || c.DormantKeepaliveMax < 0 {
		return errorsInvalidRange("dormant_keepalive", c.DormantKeepaliveMin, c.DormantKeepaliveMax)
	}
	if c.DormantKeepaliveMin == 0 && c.DormantKeepaliveMax == 0 {
		c.DormantKeepaliveMin = DefaultDormantKeepMin
		c.DormantKeepaliveMax = DefaultDormantKeepMax
	} else if c.DormantKeepaliveMax == 0 {
		c.DormantKeepaliveMax = c.DormantKeepaliveMin
	}
	if c.DormantKeepaliveMin > c.DormantKeepaliveMax {
		return errorsInvalidRange("dormant_keepalive", c.DormantKeepaliveMin, c.DormantKeepaliveMax)
	}

	return nil
}

func errorsInvalidRange(name string, minD, maxD time.Duration) error {
	return fmt.Errorf("lifecycle %s range invalid: min=%v max=%v", name, minD, maxD)
}

// RollTarget holds the randomized Make-Before-Break rotation thresholds assigned
// to a single lane connection at dial time.
type RollTarget struct {
	MaxAge   time.Duration
	MaxBytes int64 // Bidirectional byte budget (txBytes + rxBytes)
}

// LaneLifecycle generates staggered lazy-dial schedules and randomized per-lane
// MBB roll targets.
type LaneLifecycle struct {
	cfg LifecycleConfig
}

// NewLaneLifecycle creates a validated LaneLifecycle controller.
func NewLaneLifecycle(cfg LifecycleConfig) (*LaneLifecycle, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &LaneLifecycle{cfg: cfg}, nil
}

// Config returns the normalized LifecycleConfig.
func (l *LaneLifecycle) Config() LifecycleConfig {
	return l.cfg
}

// NextLazyDialDelay returns the organic startup dial delay for laneID.
// Lane 0 always dials immediately (0); bulk lanes 1..N receive a crypto-random
// delay in [LazyDialMin, LazyDialMax] (default 400ms..3.5s).
func (l *LaneLifecycle) NextLazyDialDelay(laneID int) time.Duration {
	if laneID <= 0 {
		return 0
	}
	return cryptoRandDuration(l.cfg.LazyDialMin, l.cfg.LazyDialMax)
}

// NextWakeDialDelay returns the fast wakeup redial delay for laneID when waking
// from dormancy. Lane 0 always dials immediately (0); bulk lanes 1..N receive a
// crypto-random delay in [WakeDialMin, WakeDialMax] (default 0..50ms).
func (l *LaneLifecycle) NextWakeDialDelay(laneID int) time.Duration {
	if laneID <= 0 {
		return 0
	}
	return cryptoRandDuration(l.cfg.WakeDialMin, l.cfg.WakeDialMax)
}

// StaggeredDialDelays generates a full per-lane startup delay plan for totalLanes.
// Lane 0 is 0; bulk lanes 1..N are drawn from [LazyDialMin, LazyDialMax] and
// sorted ascending so connections stagger organically rather than opening in a burst.
func (l *LaneLifecycle) StaggeredDialDelays(totalLanes int) []time.Duration {
	if totalLanes <= 0 {
		return nil
	}
	delays := make([]time.Duration, totalLanes)
	if totalLanes == 1 {
		return delays
	}
	bulk := delays[1:]
	for i := range bulk {
		bulk[i] = cryptoRandDuration(l.cfg.LazyDialMin, l.cfg.LazyDialMax)
	}
	slices.Sort(bulk)
	return delays
}

// NewRollTarget draws a fresh crypto-random RollTarget for a lane connection
// with Age in [RollAgeMin, RollAgeMax] and bidirectional Bytes in [RollBytesMin, RollBytesMax].
func (l *LaneLifecycle) NewRollTarget() RollTarget {
	return RollTarget{
		MaxAge:   cryptoRandDuration(l.cfg.RollAgeMin, l.cfg.RollAgeMax),
		MaxBytes: cryptoRandInt64(l.cfg.RollBytesMin, l.cfg.RollBytesMax),
	}
}

// ShouldRoll evaluates whether a lane connection created at createdAt with
// bidirectional (txBytes + rxBytes) transferred has reached its MBB RollTarget.
func (l *LaneLifecycle) ShouldRoll(target RollTarget, createdAt, now time.Time, txBytes, rxBytes int64) (bool, string) {
	if target.MaxAge > 0 && now.Sub(createdAt) >= target.MaxAge {
		return true, "age"
	}
	totalBytes := txBytes + rxBytes
	if target.MaxBytes > 0 && totalBytes >= target.MaxBytes {
		return true, "bytes"
	}
	return false, ""
}

// NextDormantKeepalive draws a randomized keepalive delay in
// [DormantKeepaliveMin, DormantKeepaliveMax] (default 60s..90s).
func (l *LaneLifecycle) NextDormantKeepalive() time.Duration {
	return cryptoRandDuration(l.cfg.DormantKeepaliveMin, l.cfg.DormantKeepaliveMax)
}

// WakeDirection identifies which side woke a dormant tunnel.
type WakeDirection uint8

const (
	WakeNone WakeDirection = iota
	WakeClientTx
	WakeServerRx
)

func (w WakeDirection) String() string {
	switch w {
	case WakeClientTx:
		return "client_tx"
	case WakeServerRx:
		return "server_rx"
	default:
		return "none"
	}
}

// DormantTransition describes the exact actions the engine must take when
// transitioning into or out of dormant state.
type DormantTransition struct {
	Changed           bool
	Dormant           bool
	Mode              string
	WakeDir           WakeDirection
	CloseBulkLanes    bool // Close bulk lanes 1..N when entering dormant
	CloseLane0        bool // Close Lane 0 ONLY when entering dormant in "close_all" mode
	PauseChaff        bool // Suppress all TFC chaff while dormant
	PauseStandby      bool // Pause standby entry probes while dormant
	RedialLane0       bool // Cold-dial Lane 0 when waking from "close_all" mode
	RedialBulkLanes   bool // Lazy-redial bulk lanes 1..N when waking from either mode
	ServerWakeBlocked bool // True if server-initiated wake was attempted during "close_all" sleep
}

// DormantSnapshot is a point-in-time diagnostic view of DormantController.
type DormantSnapshot struct {
	Mode          string        `json:"mode"`
	Dormant       bool          `json:"dormant"`
	LastTrafficAt time.Time     `json:"last_traffic_at"`
	DormantSince  time.Time     `json:"dormant_since"`
	SleepCount    uint64        `json:"sleep_count"`
	WakeCount     uint64        `json:"wake_count"`
	LastWakeDir   WakeDirection `json:"last_wake_dir"`
}

// DormantController coordinates idle sleep and traffic-driven wakeup for both
// "keep_lane0" (default, bidirectional wake) and "close_all" (0 B/s, client-only wake).
type DormantController struct {
	mu            sync.Mutex
	cfg           LifecycleConfig
	dormant       bool
	lastTrafficAt time.Time
	dormantSince  time.Time
	sleepCount    uint64
	wakeCount     uint64
	lastWakeDir   WakeDirection
}

// NewDormantController creates a validated DormantController initialized as active at now.
func NewDormantController(cfg LifecycleConfig, now time.Time) (*DormantController, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	return &DormantController{
		cfg:           cfg,
		dormant:       false,
		lastTrafficAt: now,
	}, nil
}

// Mode returns the configured dormant mode ("keep_lane0" or "close_all").
func (d *DormantController) Mode() string {
	return d.cfg.DormantMode
}

// IsDormant reports whether the tunnel is currently dormant.
func (d *DormantController) IsDormant() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dormant
}

// ChaffAllowed reports whether TFC chaff emission is permitted (false when dormant).
func (d *DormantController) ChaffAllowed() bool {
	if d.cfg.DormantMode == DormantModeDisabled {
		return true
	}
	return !d.IsDormant()
}

// StandbyProbesAllowed reports whether standby entry probes are permitted (false when dormant).
func (d *DormantController) StandbyProbesAllowed() bool {
	if d.cfg.DormantMode == DormantModeDisabled {
		return true
	}
	return !d.IsDormant()
}

// Lane0Active reports whether Lane 0 should stay connected in the current state.
func (d *DormantController) Lane0Active() bool {
	if d.cfg.DormantMode == DormantModeDisabled {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.dormant || d.cfg.DormantMode == DormantModeKeepLane0
}

// BulkLanesActive reports whether bulk lanes 1..N should be active in the current state.
func (d *DormantController) BulkLanesActive() bool {
	if d.cfg.DormantMode == DormantModeDisabled {
		return true
	}
	return !d.IsDormant()
}

// NextDormantKeepaliveDelay returns a randomized keepalive interval in [60s..90s] (default).
func (d *DormantController) NextDormantKeepaliveDelay() time.Duration {
	return cryptoRandDuration(d.cfg.DormantKeepaliveMin, d.cfg.DormantKeepaliveMax)
}

// Evaluate checks whether real TUN traffic has been idle for >= DormantAfter
// and, if so, transitions into dormant mode.
func (d *DormantController) Evaluate(now time.Time) DormantTransition {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.cfg.DormantMode == DormantModeDisabled {
		return DormantTransition{
			Changed: false,
			Dormant: false,
			Mode:    d.cfg.DormantMode,
		}
	}

	if d.dormant {
		return DormantTransition{
			Changed:      false,
			Dormant:      true,
			Mode:         d.cfg.DormantMode,
			PauseChaff:   true,
			PauseStandby: true,
		}
	}

	if now.Sub(d.lastTrafficAt) >= d.cfg.DormantAfter {
		d.dormant = true
		d.dormantSince = now
		d.sleepCount++
		return DormantTransition{
			Changed:        true,
			Dormant:        true,
			Mode:           d.cfg.DormantMode,
			CloseBulkLanes: true,
			CloseLane0:     d.cfg.DormantMode == DormantModeCloseAll,
			PauseChaff:     true,
			PauseStandby:   true,
		}
	}

	return DormantTransition{
		Changed: false,
		Dormant: false,
		Mode:    d.cfg.DormantMode,
	}
}

// RecordClientTraffic records real outbound local TUN traffic.
// Wakes the tunnel immediately from BOTH "keep_lane0" (instant, Lane 0 already open)
// and "close_all" (cold wake, RedialLane0=true).
func (d *DormantController) RecordClientTraffic(now time.Time) DormantTransition {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.lastTrafficAt = now
	if !d.dormant {
		return DormantTransition{
			Changed: false,
			Dormant: false,
			Mode:    d.cfg.DormantMode,
		}
	}

	d.dormant = false
	d.wakeCount++
	d.lastWakeDir = WakeClientTx
	return DormantTransition{
		Changed:         true,
		Dormant:         false,
		Mode:            d.cfg.DormantMode,
		WakeDir:         WakeClientTx,
		RedialLane0:     d.cfg.DormantMode == DormantModeCloseAll,
		RedialBulkLanes: true,
	}
}

// RecordServerTraffic records real inbound peer TUN traffic.
//   - In "keep_lane0" mode: Lane 0 remained open, so server-initiated traffic wakes
//     the tunnel instantaneously (RedialLane0=false, RedialBulkLanes=true).
//   - In "close_all" mode: all TCP lanes are closed while dormant, so server-initiated
//     wake is impossible (remains dormant with ServerWakeBlocked=true).
func (d *DormantController) RecordServerTraffic(now time.Time) DormantTransition {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.dormant {
		d.lastTrafficAt = now
		return DormantTransition{
			Changed: false,
			Dormant: false,
			Mode:    d.cfg.DormantMode,
		}
	}

	if d.cfg.DormantMode == DormantModeCloseAll {
		return DormantTransition{
			Changed:           false,
			Dormant:           true,
			Mode:              d.cfg.DormantMode,
			PauseChaff:        true,
			PauseStandby:      true,
			ServerWakeBlocked: true,
		}
	}

	d.lastTrafficAt = now
	d.dormant = false
	d.wakeCount++
	d.lastWakeDir = WakeServerRx
	return DormantTransition{
		Changed:         true,
		Dormant:         false,
		Mode:            d.cfg.DormantMode,
		WakeDir:         WakeServerRx,
		RedialLane0:     false,
		RedialBulkLanes: true,
	}
}

// Snapshot returns a thread-safe snapshot of DormantController state.
func (d *DormantController) Snapshot() DormantSnapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return DormantSnapshot{
		Mode:          d.cfg.DormantMode,
		Dormant:       d.dormant,
		LastTrafficAt: d.lastTrafficAt,
		DormantSince:  d.dormantSince,
		SleepCount:    d.sleepCount,
		WakeCount:     d.wakeCount,
		LastWakeDir:   d.lastWakeDir,
	}
}

// EstimateDormant24hBytes computes the expected 24-hour bidirectional wire byte
// overhead during sustained idle dormancy.
//   - In "close_all": returns 0 bytes (true 0 B/s idle).
//   - In "keep_lane0": computes floor(24h / avgKeepaliveInterval) * (pingWireBytes + pongWireBytes).
func EstimateDormant24hBytes(mode string, avgKeepaliveInterval time.Duration, pingWireBytes, pongWireBytes int) int64 {
	if strings.ToLower(strings.TrimSpace(mode)) == DormantModeCloseAll {
		return 0
	}
	if avgKeepaliveInterval <= 0 || pingWireBytes < 0 || pongWireBytes < 0 {
		return 0
	}
	probesPerDay := int64((24 * time.Hour) / avgKeepaliveInterval)
	return probesPerDay * int64(pingWireBytes+pongWireBytes)
}
