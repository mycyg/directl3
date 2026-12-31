package directl3

import (
	"math"
	"sync"
	"time"
)

// PathQualityState classifies the rolling transport quality of a single path
// independently of lane-level connectivity.
type PathQualityState uint8

const (
	PathUnknown PathQualityState = iota
	PathHealthy
	PathSuspect
	PathSoftDegraded
	PathUnavailable
	PathRecovering

	DefaultTelemetryExpiry = 6 * time.Second
)

func (s PathQualityState) String() string {
	switch s {
	case PathUnknown:
		return "unknown"
	case PathHealthy:
		return "healthy"
	case PathSuspect:
		return "suspect"
	case PathSoftDegraded:
		return "soft_degraded"
	case PathUnavailable:
		return "unavailable"
	case PathRecovering:
		return "recovering"
	default:
		return "unknown"
	}
}

// PathTelemetrySample is one per-path aggregated metric sample fed into
// PathQualityTracker (typically every ~1s). Wave 2 integration bridges local
// TCP_INFO / LaneHealth and remote CtrlPathTelemetry into this struct.
type PathTelemetrySample struct {
	At               time.Time
	PathID           uint8
	SRTT             time.Duration
	MinRTT           time.Duration
	RTTVar           time.Duration
	QueueP95         time.Duration
	DeltaRetrans     uint64
	DeltaDataSegs    uint64
	RetransRatioHint float64 // Optional direct ratio [0,1] when segment counters are unavailable
	DeliveryBps      float64
	GoodputBps       float64
	StalledLanes     int
	HealthyBulk      int
	TotalBulk        int
	ActiveDemand     bool
	AppLimited       bool
	Verified         bool
	Unavailable      bool
}

// PathQuality is the evaluated rolling quality snapshot of a single path.
type PathQuality struct {
	PathID uint8
	State  PathQualityState

	SRTT   time.Duration
	MinRTT time.Duration
	RTTVar time.Duration

	Retrans10s  float64
	Retrans30s  float64
	DeliveryBps float64
	GoodputBps  float64

	QueueP95     time.Duration
	StalledLanes int
	HealthyBulk  int
	TotalBulk    int

	Blackholes60s int
	Reconnects60s int
	LatePongs60s  int

	AppLimited            bool
	ActiveDemand          bool
	HasCapacityEvidence   bool
	Verified              bool
	ConsecutiveProbeFails int
	TopologyConflict      bool

	RefRateBps   float64
	SoftSince    time.Time
	LastVerified time.Time
	LastSwitch   time.Time
	RecoveredAt  time.Time
	EvaluatedAt  time.Time
}

// PathQualityConfig tunes rolling windows, Grey Failure thresholds, and
// anti-flapping promotion guards (B1.1, B1.2, B1.5).
type PathQualityConfig struct {
	ShortWindow        time.Duration // default 10s
	MediumWindow       time.Duration // default 30s
	EventWindow        time.Duration // default 60s
	MinRetransSegments uint64        // default 100 segments before computing segment ratio

	SuspectHoldDuration         time.Duration // default 3s (2+ primary signals)
	SoftDegradedHoldDuration    time.Duration // default 5s (2+ severe signals)
	RetransDeliveryHoldDuration time.Duration // default 10s (retrans>=2% + demand + <50% delivery)
	SuspectRecoverDuration      time.Duration // default 5s
	RecoverToHealthyDuration    time.Duration // default 10s

	StandbyFreshness     time.Duration // default 15s
	SoftSwitchHold       time.Duration // default 30s
	RecoveryStableWindow time.Duration // default 60s
	PromoteCostRatio     float64       // default 0.75 (candCost <= activeCost*0.75)
	PromoteMinCostDelta  float64       // default 30.0 (activeCost - candCost >= 30)
	PromoteMinRateRatio  float64       // default 1.50 (candRate >= 1.5 * activeRate)
	PromoteConfirmEvals  int           // default 3
	TelemetryExpiry      time.Duration // default 6s (B1.3 downlink telemetry freshness)
}

// DefaultPathQualityConfig returns the DirectL3 v1.3 B1 defaults.
func DefaultPathQualityConfig() PathQualityConfig {
	return PathQualityConfig{
		ShortWindow:                 10 * time.Second,
		MediumWindow:                30 * time.Second,
		EventWindow:                 60 * time.Second,
		MinRetransSegments:          100,
		SuspectHoldDuration:         3 * time.Second,
		SoftDegradedHoldDuration:    5 * time.Second,
		RetransDeliveryHoldDuration: 10 * time.Second,
		SuspectRecoverDuration:      5 * time.Second,
		RecoverToHealthyDuration:    10 * time.Second,
		StandbyFreshness:            DefaultRTTProbeInterval,
		SoftSwitchHold:              30 * time.Second,
		RecoveryStableWindow:        60 * time.Second,
		PromoteCostRatio:            0.75,
		PromoteMinCostDelta:         30.0,
		PromoteMinRateRatio:         1.50,
		PromoteConfirmEvals:         3,
		TelemetryExpiry:             DefaultTelemetryExpiry,
	}
}

func (c *PathQualityConfig) normalize() {
	def := DefaultPathQualityConfig()
	if c.ShortWindow <= 0 {
		c.ShortWindow = def.ShortWindow
	}
	if c.MediumWindow <= 0 {
		c.MediumWindow = def.MediumWindow
	}
	if c.EventWindow <= 0 {
		c.EventWindow = def.EventWindow
	}
	if c.MinRetransSegments == 0 {
		c.MinRetransSegments = def.MinRetransSegments
	}
	if c.SuspectHoldDuration <= 0 {
		c.SuspectHoldDuration = def.SuspectHoldDuration
	}
	if c.SoftDegradedHoldDuration <= 0 {
		c.SoftDegradedHoldDuration = def.SoftDegradedHoldDuration
	}
	if c.RetransDeliveryHoldDuration <= 0 {
		c.RetransDeliveryHoldDuration = def.RetransDeliveryHoldDuration
	}
	if c.SuspectRecoverDuration <= 0 {
		c.SuspectRecoverDuration = def.SuspectRecoverDuration
	}
	if c.RecoverToHealthyDuration <= 0 {
		c.RecoverToHealthyDuration = def.RecoverToHealthyDuration
	}
	if c.StandbyFreshness <= 0 {
		c.StandbyFreshness = def.StandbyFreshness
	}
	if c.SoftSwitchHold <= 0 {
		c.SoftSwitchHold = def.SoftSwitchHold
	}
	if c.RecoveryStableWindow <= 0 {
		c.RecoveryStableWindow = def.RecoveryStableWindow
	}
	if c.PromoteCostRatio <= 0 || c.PromoteCostRatio >= 1.0 {
		c.PromoteCostRatio = def.PromoteCostRatio
	}
	if c.PromoteMinCostDelta <= 0 {
		c.PromoteMinCostDelta = def.PromoteMinCostDelta
	}
	if c.PromoteMinRateRatio <= 1.0 {
		c.PromoteMinRateRatio = def.PromoteMinRateRatio
	}
	if c.PromoteConfirmEvals <= 0 {
		c.PromoteConfirmEvals = def.PromoteConfirmEvals
	}
	if c.TelemetryExpiry <= 0 {
		c.TelemetryExpiry = def.TelemetryExpiry
	}
}

const maxPathSamplesRetained = 128

type downlinkTelemetryRecord struct {
	receivedAt   time.Time
	generation   uint32
	sampleSeq    uint32
	retransRatio float64
	deliveryBps  float64
	goodputBps   float64
	queueP95     time.Duration
	stalledLanes int
	healthyBulk  int
	appLimited   bool
	softDegraded bool
}

type pathWindowState struct {
	samples    []PathTelemetrySample
	dlSamples  []downlinkTelemetryRecord
	blackholes []time.Time
	reconnects []time.Time
	latePongs  []time.Time

	state                 PathQualityState
	minRTT                time.Duration
	refRateBps            float64
	dlRefRateBps          float64
	manualRefRateBps      float64
	probeDeliveryBps      float64
	probeRetransRatio     float64
	probePassedAt         time.Time
	probeRejectedAt       time.Time
	lastVerified          time.Time
	lastSwitch            time.Time
	switchedAwayAt        time.Time
	softSince             time.Time
	recoveredAt           time.Time
	consecutiveProbeFails int
	topologyConflict      bool

	primaryBadSince   time.Time
	severeBadSince    time.Time
	retransDelivSince time.Time
	cleanSince        time.Time
	lastSnapshot      PathQuality
}

type promotePairKey struct {
	activePath uint8
	candPath   uint8
}

// PathQualityTracker maintains strictly per-path 10s/30s/60s rolling telemetry
// and event windows, evaluates Grey Failure states, scores candidate costs, and
// enforces anti-flapping promotion rules.
type PathQualityTracker struct {
	mu           sync.Mutex
	cfg          PathQualityConfig
	paths        map[uint8]*pathWindowState
	promoteCount map[promotePairKey]int
	lastSwitchAt time.Time
}

// NewPathQualityTracker creates a PathQualityTracker with normalized defaults.
func NewPathQualityTracker(cfg PathQualityConfig) *PathQualityTracker {
	cfg.normalize()
	return &PathQualityTracker{
		cfg:          cfg,
		paths:        make(map[uint8]*pathWindowState),
		promoteCount: make(map[promotePairKey]int),
	}
}

// Reset clears all tracked per-path windows and promotion streaks.
func (t *PathQualityTracker) Reset() {
	t.mu.Lock()
	clear(t.paths)
	clear(t.promoteCount)
	t.lastSwitchAt = time.Time{}
	t.mu.Unlock()
}

func (t *PathQualityTracker) getOrCreateLocked(pathID uint8) *pathWindowState {
	ps, ok := t.paths[pathID]
	if !ok {
		ps = &pathWindowState{state: PathUnknown}
		t.paths[pathID] = ps
	}
	return ps
}

// RecordSample appends a per-path telemetry sample into the path's rolling window.
func (t *PathQualityTracker) RecordSample(sample PathTelemetrySample) {
	if sample.PathID == 0 {
		return
	}
	if sample.At.IsZero() {
		sample.At = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ps := t.getOrCreateLocked(sample.PathID)
	ps.samples = append(ps.samples, sample)
	ps.samples = pruneSamples(ps.samples, sample.At, t.cfg.EventWindow)
	if len(ps.samples) > maxPathSamplesRetained {
		drop := len(ps.samples) - maxPathSamplesRetained
		copy(ps.samples, ps.samples[drop:])
		ps.samples = ps.samples[:maxPathSamplesRetained]
	}

	if sample.MinRTT > 0 && (ps.minRTT == 0 || sample.MinRTT < ps.minRTT) {
		ps.minRTT = sample.MinRTT
	} else if sample.MinRTT == 0 && sample.SRTT > 0 && (ps.minRTT == 0 || sample.SRTT < ps.minRTT) {
		ps.minRTT = sample.SRTT
	}

	if sample.Verified {
		ps.lastVerified = sample.At
		if ps.probeRejectedAt.IsZero() || sample.At.Sub(ps.probeRejectedAt) > max(t.cfg.StandbyFreshness, DefaultCapacityProbeCooldown) {
			ps.consecutiveProbeFails = 0
		}
	}

	// Learn reliable non-app-limited historical reference capacity while healthy/unknown.
	if !sample.AppLimited && sample.ActiveDemand && sample.DeliveryBps > 0 {
		if ps.state == PathUnknown || ps.state == PathHealthy {
			if ps.refRateBps <= 0 {
				ps.refRateBps = sample.DeliveryBps
			} else if sample.DeliveryBps > ps.refRateBps {
				ps.refRateBps = 0.7*ps.refRateBps + 0.3*sample.DeliveryBps
			} else {
				// Slow downward tracking when healthy prevents stale peak lock-in
				// while preserving sudden degradation visibility.
				ps.refRateBps = 0.95*ps.refRateBps + 0.05*sample.DeliveryBps
			}
		}
	}
}

// RecordBlackhole records a per-path blackhole event in the 60s rolling window.
func (t *PathQualityTracker) RecordBlackhole(pathID uint8, now time.Time) {
	if pathID == 0 {
		return
	}
	t.mu.Lock()
	ps := t.getOrCreateLocked(pathID)
	ps.blackholes = appendAndPruneTimes(ps.blackholes, now, t.cfg.EventWindow)
	t.mu.Unlock()
}

// RecordReconnect records an unplanned per-path reconnect in the 60s window.
func (t *PathQualityTracker) RecordReconnect(pathID uint8, now time.Time) {
	if pathID == 0 {
		return
	}
	t.mu.Lock()
	ps := t.getOrCreateLocked(pathID)
	ps.reconnects = appendAndPruneTimes(ps.reconnects, now, t.cfg.EventWindow)
	t.mu.Unlock()
}

// RecordLatePong records a per-path late pong in the 60s rolling window.
func (t *PathQualityTracker) RecordLatePong(pathID uint8, now time.Time) {
	if pathID == 0 {
		return
	}
	t.mu.Lock()
	ps := t.getOrCreateLocked(pathID)
	ps.latePongs = appendAndPruneTimes(ps.latePongs, now, t.cfg.EventWindow)
	t.mu.Unlock()
}

// RecordVerified marks pathID freshly verified at now and resets probe failures
// unless a Level 3 capacity probe rejection is still within its cooldown window.
func (t *PathQualityTracker) RecordVerified(pathID uint8, now time.Time) {
	if pathID == 0 {
		return
	}
	t.mu.Lock()
	ps := t.getOrCreateLocked(pathID)
	ps.lastVerified = now
	if ps.probeRejectedAt.IsZero() || now.Sub(ps.probeRejectedAt) > max(t.cfg.StandbyFreshness, DefaultCapacityProbeCooldown) {
		ps.consecutiveProbeFails = 0
	}
	if ps.state == PathUnknown {
		ps.state = PathHealthy
	}
	t.mu.Unlock()
}

// RecordProbeFailure increments consecutive probe failures on pathID.
func (t *PathQualityTracker) RecordProbeFailure(pathID uint8, now time.Time) {
	if pathID == 0 {
		return
	}
	t.mu.Lock()
	ps := t.getOrCreateLocked(pathID)
	ps.consecutiveProbeFails++
	t.mu.Unlock()
}

// RecordProbeSuccess resets consecutive probe failures and refreshes verification.
func (t *PathQualityTracker) RecordProbeSuccess(pathID uint8, now time.Time) {
	t.RecordVerified(pathID, now)
}

// RecordTopologyConflict sets or clears the topology conflict flag for pathID.
func (t *PathQualityTracker) RecordTopologyConflict(pathID uint8, conflict bool) {
	if pathID == 0 {
		return
	}
	t.mu.Lock()
	ps := t.getOrCreateLocked(pathID)
	ps.topologyConflict = conflict
	t.mu.Unlock()
}

// RecordSwitch records a committed path switch from fromPathID to toPathID for
// SoftSwitchHold (30s) and RecoveryStableWindow (60s) anti-flapping enforcement.
func (t *PathQualityTracker) RecordSwitch(fromPathID, toPathID uint8, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastSwitchAt = now
	clear(t.promoteCount)
	if toPathID != 0 {
		dst := t.getOrCreateLocked(toPathID)
		dst.lastSwitch = now
	}
	if fromPathID != 0 && fromPathID != toPathID {
		src := t.getOrCreateLocked(fromPathID)
		src.switchedAwayAt = now
	}
}

// SetReferenceRate sets an explicit reference delivery capacity (bps) for pathID.
func (t *PathQualityTracker) SetReferenceRate(pathID uint8, rateBps float64) {
	if pathID == 0 {
		return
	}
	t.mu.Lock()
	ps := t.getOrCreateLocked(pathID)
	ps.manualRefRateBps = max(0, rateBps)
	t.mu.Unlock()
}

// RecordDownlinkTelemetry merges a validated server-originated CtrlPathTelemetry
// report into pathID's rolling downlink window. Reports older than TelemetryExpiry
// (default 6s) automatically expire during Evaluate without failing the path.
func (t *PathQualityTracker) RecordDownlinkTelemetry(msg CtrlPathTelemetryMsg, now time.Time) {
	if msg.PathID == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	rec := downlinkTelemetryRecord{
		receivedAt:   now,
		generation:   msg.Generation,
		sampleSeq:    msg.SampleSeq,
		retransRatio: clampFloat(float64(msg.RetransPermille)/1000.0, 0, 1),
		deliveryBps:  float64(msg.DeliveryKbps) * 1000.0,
		goodputBps:   float64(msg.GoodputKbps) * 1000.0,
		queueP95:     time.Duration(msg.QueueP95Ms) * time.Millisecond,
		stalledLanes: int(msg.StalledLanes),
		healthyBulk:  int(msg.HealthyBulk),
		appLimited:   (msg.Flags & TelemetryFlagAppLimited) != 0,
		softDegraded: (msg.Flags & TelemetryFlagSoftDegraded) != 0,
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ps := t.getOrCreateLocked(msg.PathID)
	ps.dlSamples = append(ps.dlSamples, rec)
	ps.dlSamples = pruneDownlinkSamples(ps.dlSamples, now, t.cfg.EventWindow)
	if len(ps.dlSamples) > maxPathSamplesRetained {
		drop := len(ps.dlSamples) - maxPathSamplesRetained
		copy(ps.dlSamples, ps.dlSamples[drop:])
		ps.dlSamples = ps.dlSamples[:maxPathSamplesRetained]
	}

	// Learn reliable non-app-limited downlink reference capacity while healthy/unknown.
	if !rec.appLimited && !rec.softDegraded && rec.retransRatio < 0.01 && rec.deliveryBps > 0 {
		if ps.state == PathUnknown || ps.state == PathHealthy {
			if ps.dlRefRateBps <= 0 {
				ps.dlRefRateBps = rec.deliveryBps
			} else if rec.deliveryBps > ps.dlRefRateBps {
				ps.dlRefRateBps = 0.7*ps.dlRefRateBps + 0.3*rec.deliveryBps
			} else {
				ps.dlRefRateBps = 0.95*ps.dlRefRateBps + 0.05*rec.deliveryBps
			}
		}
	}
}

// RecordCapacityProbeResult records the outcome of a Level 3 authenticated
// capacity probe without distorting the path's baseline minRTT or refRateBps.
func (t *PathQualityTracker) RecordCapacityProbeResult(pathID uint8, passed bool, deliveryBps, retransRatio float64, now time.Time) {
	if pathID == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ps := t.getOrCreateLocked(pathID)
	if passed {
		ps.consecutiveProbeFails = 0
		ps.lastVerified = now
		ps.probeDeliveryBps = max(0, deliveryBps)
		ps.probeRetransRatio = clampFloat(retransRatio, 0, 1)
		ps.probePassedAt = now
		ps.probeRejectedAt = time.Time{}
		if ps.state == PathUnknown {
			ps.state = PathHealthy
		}
		return
	}

	ps.consecutiveProbeFails++
	ps.probeDeliveryBps = 0
	ps.probeRetransRatio = clampFloat(retransRatio, 0, 1)
	ps.probePassedAt = time.Time{}
	ps.probeRejectedAt = now
	ps.samples = append(ps.samples, PathTelemetrySample{
		At:               now,
		PathID:           pathID,
		RetransRatioHint: clampFloat(retransRatio, 0, 1),
		DeliveryBps:      max(0, deliveryBps),
		GoodputBps:       max(0, deliveryBps),
		ActiveDemand:     true,
		AppLimited:       false,
		Verified:         false,
	})
	ps.samples = pruneSamples(ps.samples, now, t.cfg.EventWindow)
}

// Snapshot returns the last evaluated PathQuality for pathID.
func (t *PathQualityTracker) Snapshot(pathID uint8) (PathQuality, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ps, ok := t.paths[pathID]
	if !ok {
		return PathQuality{PathID: pathID, State: PathUnknown}, false
	}
	return ps.lastSnapshot, true
}

// Evaluate aggregates the 10s, 30s, and 60s rolling windows for pathID at time
// now, updates its Grey Failure state machine, and returns the resulting PathQuality.
func (t *PathQualityTracker) Evaluate(pathID uint8, now time.Time) PathQuality {
	if pathID == 0 {
		return PathQuality{State: PathUnknown, EvaluatedAt: now}
	}
	if now.IsZero() {
		now = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ps, exists := t.paths[pathID]
	if !exists {
		return PathQuality{PathID: pathID, State: PathUnknown, EvaluatedAt: now}
	}

	ps.samples = pruneSamples(ps.samples, now, t.cfg.EventWindow)
	ps.dlSamples = pruneDownlinkSamples(ps.dlSamples, now, t.cfg.EventWindow)
	ps.blackholes = pruneTimes(ps.blackholes, now, t.cfg.EventWindow)
	ps.reconnects = pruneTimes(ps.reconnects, now, t.cfg.EventWindow)
	ps.latePongs = pruneTimes(ps.latePongs, now, t.cfg.EventWindow)

	q := PathQuality{
		PathID:                pathID,
		State:                 ps.state,
		MinRTT:                ps.minRTT,
		Blackholes60s:         len(ps.blackholes),
		Reconnects60s:         len(ps.reconnects),
		LatePongs60s:          len(ps.latePongs),
		ConsecutiveProbeFails: ps.consecutiveProbeFails,
		TopologyConflict:      ps.topologyConflict,
		LastVerified:          ps.lastVerified,
		LastSwitch:            ps.lastSwitch,
		SoftSince:             ps.softSince,
		RecoveredAt:           ps.recoveredAt,
		EvaluatedAt:           now,
	}

	refRate := ps.refRateBps
	if ps.dlRefRateBps > refRate {
		refRate = ps.dlRefRateBps
	}
	if ps.manualRefRateBps > 0 {
		refRate = ps.manualRefRateBps
	}
	q.RefRateBps = refRate

	if len(ps.samples) == 0 && len(ps.dlSamples) == 0 && ps.lastVerified.IsZero() && q.Blackholes60s == 0 && q.Reconnects60s == 0 && q.LatePongs60s == 0 {
		q.State = PathUnknown
		ps.state = PathUnknown
		ps.lastSnapshot = q
		return q
	}

	// Aggregate 10s and 30s sample windows.
	var (
		retrans10, segs10       uint64
		retrans30, segs30       uint64
		hint10Sum, hint30Sum    float64
		hint10Cnt, hint30Cnt    int
		delivSum, goodputSum    float64
		delivCnt, goodputCnt    int
		srttSum, rttVarSum      float64
		rttCnt                  int
		queueP95Max             time.Duration
		latest                  PathTelemetrySample
		hasLatest               bool
	)

	for _, s := range ps.samples {
		age := now.Sub(s.At)
		if age < 0 {
			age = 0
		}
		if !hasLatest || !s.At.Before(latest.At) {
			latest = s
			hasLatest = true
		}
		if age <= t.cfg.MediumWindow {
			retrans30 += s.DeltaRetrans
			segs30 += s.DeltaDataSegs
			if s.DeltaDataSegs == 0 && s.RetransRatioHint > 0 {
				hint30Sum += clampFloat(s.RetransRatioHint, 0, 1)
				hint30Cnt++
			}
		}
		if age <= t.cfg.ShortWindow {
			retrans10 += s.DeltaRetrans
			segs10 += s.DeltaDataSegs
			if s.DeltaDataSegs == 0 && s.RetransRatioHint > 0 {
				hint10Sum += clampFloat(s.RetransRatioHint, 0, 1)
				hint10Cnt++
			}
			if s.DeliveryBps > 0 {
				delivSum += s.DeliveryBps
				delivCnt++
			}
			if s.GoodputBps > 0 {
				goodputSum += s.GoodputBps
				goodputCnt++
			}
			if s.SRTT > 0 {
				srttSum += float64(s.SRTT)
				rttVarSum += float64(max(time.Duration(0), s.RTTVar))
				rttCnt++
			}
			if s.QueueP95 > queueP95Max {
				queueP95Max = s.QueueP95
			}
		}
	}

	if segs30 >= t.cfg.MinRetransSegments {
		q.Retrans30s = clampFloat(float64(retrans30)/float64(segs30), 0, 1)
	} else if segs30 == 0 && hint30Cnt > 0 {
		q.Retrans30s = hint30Sum / float64(hint30Cnt)
	}

	if segs10 >= t.cfg.MinRetransSegments {
		q.Retrans10s = clampFloat(float64(retrans10)/float64(segs10), 0, 1)
	} else if segs10 > 0 && segs30 >= t.cfg.MinRetransSegments {
		// Small-sample guard (A0.3): merge <100-segment 10s window into 30s window.
		q.Retrans10s = q.Retrans30s
	} else if segs10 == 0 && hint10Cnt > 0 {
		q.Retrans10s = hint10Sum / float64(hint10Cnt)
	}

	if delivCnt > 0 {
		q.DeliveryBps = delivSum / float64(delivCnt)
	}
	if goodputCnt > 0 {
		q.GoodputBps = goodputSum / float64(goodputCnt)
	}
	if rttCnt > 0 {
		q.SRTT = time.Duration(srttSum / float64(rttCnt))
		q.RTTVar = time.Duration(rttVarSum / float64(rttCnt))
	}
	q.QueueP95 = queueP95Max

	if hasLatest {
		if q.SRTT == 0 && latest.SRTT > 0 {
			q.SRTT = latest.SRTT
			q.RTTVar = latest.RTTVar
		}
		if q.QueueP95 == 0 && latest.QueueP95 > 0 {
			q.QueueP95 = latest.QueueP95
		}
		q.StalledLanes = latest.StalledLanes
		q.HealthyBulk = latest.HealthyBulk
		q.TotalBulk = latest.TotalBulk
		q.ActiveDemand = latest.ActiveDemand
		q.AppLimited = latest.AppLimited || !latest.ActiveDemand
		q.Verified = latest.Verified || (!ps.lastVerified.IsZero() && now.Sub(ps.lastVerified) <= t.cfg.StandbyFreshness)
	} else {
		q.AppLimited = true
		q.Verified = !ps.lastVerified.IsZero() && now.Sub(ps.lastVerified) <= t.cfg.StandbyFreshness
	}

	if q.MinRTT == 0 && q.SRTT > 0 {
		q.MinRTT = q.SRTT
	}

	// Merge fresh Exit-reported downlink telemetry (CtrlPathTelemetry, 0x09).
	// Reports older than TelemetryExpiry (default 6s) expire cleanly so missing
	// telemetry falls back to local metrics without false path failures.
	dlRemoteSoftDegraded := false
	if len(ps.dlSamples) > 0 {
		latestDL := ps.dlSamples[len(ps.dlSamples)-1]
		if now.Sub(latestDL.receivedAt) <= t.cfg.TelemetryExpiry {
			var (
				dlRetransSum  float64
				dlRetransCnt  int
				dlDelivSum    float64
				dlDelivCnt    int
				dlGoodputSum  float64
				dlGoodputCnt  int
				dlQueueP95Max time.Duration
			)
			// Average samples within ShortWindow so sudden transitions are not diluted
			// by stale pre-degradation samples; if ShortWindow is shorter than the
			// telemetry cadence (2s) and contains no frames yet, fall back to latestDL
			// while it remains fresh within TelemetryExpiry (6s).
			for _, dl := range ps.dlSamples {
				if now.Sub(dl.receivedAt) <= t.cfg.ShortWindow {
					dlRetransSum += dl.retransRatio
					dlRetransCnt++
					if dl.deliveryBps > 0 {
						dlDelivSum += dl.deliveryBps
						dlDelivCnt++
					}
					if dl.goodputBps > 0 {
						dlGoodputSum += dl.goodputBps
						dlGoodputCnt++
					}
					if dl.queueP95 > dlQueueP95Max {
						dlQueueP95Max = dl.queueP95
					}
				}
			}
			if dlRetransCnt == 0 {
				dlRetransSum = latestDL.retransRatio
				dlRetransCnt = 1
				if latestDL.deliveryBps > 0 {
					dlDelivSum = latestDL.deliveryBps
					dlDelivCnt = 1
				}
				if latestDL.goodputBps > 0 {
					dlGoodputSum = latestDL.goodputBps
					dlGoodputCnt = 1
				}
				dlQueueP95Max = latestDL.queueP95
			}
			if dlRetransCnt > 0 {
				dlRetrans := dlRetransSum / float64(dlRetransCnt)
				if dlRetrans > q.Retrans10s {
					q.Retrans10s = dlRetrans
				}
				if dlRetrans > q.Retrans30s {
					q.Retrans30s = dlRetrans
				}
			}
			if dlQueueP95Max > q.QueueP95 {
				q.QueueP95 = dlQueueP95Max
			}
			if latestDL.stalledLanes > q.StalledLanes {
				q.StalledLanes = latestDL.stalledLanes
			}
			if q.TotalBulk > 0 && latestDL.healthyBulk < q.HealthyBulk {
				q.HealthyBulk = latestDL.healthyBulk
			}
			if !latestDL.appLimited && dlDelivCnt > 0 {
				dlDeliv := dlDelivSum / float64(dlDelivCnt)
				dlGoodput := 0.0
				if dlGoodputCnt > 0 {
					dlGoodput = dlGoodputSum / float64(dlGoodputCnt)
				}
				// Downlink is active & non-app-limited: if client uplink was app-limited
				// (e.g. ACK-only download) or downlink throughput is lower, use downlink!
				if q.AppLimited || !q.ActiveDemand || q.DeliveryBps <= 0 || dlDeliv < q.DeliveryBps {
					q.DeliveryBps = dlDeliv
					if dlGoodput > 0 {
						q.GoodputBps = dlGoodput
					}
					q.AppLimited = false
					q.ActiveDemand = true
				}
			}
			dlRemoteSoftDegraded = latestDL.softDegraded &&
				(q.Retrans10s >= 0.02 || q.QueueP95 >= 120*time.Millisecond || q.StalledLanes >= 1)
		}
	}

	probeRejectTTL := max(t.cfg.StandbyFreshness, DefaultCapacityProbeCooldown)
	if !ps.probeRejectedAt.IsZero() && now.Sub(ps.probeRejectedAt) <= probeRejectTTL {
		if q.ConsecutiveProbeFails == 0 {
			q.ConsecutiveProbeFails = 1
		}
	}

	// Surface fresh passing Level 3 capacity probe evidence for idle standbys so
	// PathCost and ShouldPromote can verify throughput without polluting minRTT.
	probeTTL := max(t.cfg.StandbyFreshness, 30*time.Second)
	if ps.probeDeliveryBps > 0 && !ps.probePassedAt.IsZero() && now.Sub(ps.probePassedAt) <= probeTTL {
		if q.AppLimited || q.DeliveryBps <= 0 {
			q.DeliveryBps = ps.probeDeliveryBps
			if q.GoodputBps <= 0 {
				q.GoodputBps = ps.probeDeliveryBps
			}
			q.AppLimited = false
			q.ActiveDemand = true
		}
	}

	// Capacity evidence is ONLY valid when active demand is present, TCP is not
	// app-limited, we have a reliable historical reference rate, and a live rate.
	effRate := effectivePathRate(q)
	q.HasCapacityEvidence = !q.AppLimited && q.ActiveDemand && refRate > 0 && effRate > 0

	// Hard unavailability overrides Grey Failure scoring.
	if hasLatest && latest.Unavailable {
		ps.state = PathUnavailable
		ps.primaryBadSince = time.Time{}
		ps.severeBadSince = time.Time{}
		ps.retransDelivSince = time.Time{}
		ps.cleanSince = time.Time{}
		ps.softSince = time.Time{}
		q.State = PathUnavailable
		q.SoftSince = time.Time{}
		ps.lastSnapshot = q
		return q
	}

	// Initial known state when path becomes available/verified.
	if ps.state == PathUnknown {
		ps.state = PathHealthy
	} else if ps.state == PathUnavailable {
		ps.state = PathRecovering
		ps.cleanSince = now
	}

	// Evaluate primary (Suspect) and severe (SoftDegraded) signals per B1.2.
	primarySignals, severeSignals := countQualitySignals(q, refRate)
	if dlRemoteSoftDegraded {
		primarySignals++
		severeSignals++
	}

	if primarySignals >= 2 {
		if ps.primaryBadSince.IsZero() {
			ps.primaryBadSince = now
		}
	} else {
		ps.primaryBadSince = time.Time{}
	}

	if severeSignals >= 2 {
		if ps.severeBadSince.IsZero() {
			ps.severeBadSince = now
		}
	} else {
		ps.severeBadSince = time.Time{}
	}

	retransDelivDegraded := q.Retrans10s >= 0.02 && q.HasCapacityEvidence && effRate < 0.50*refRate
	if retransDelivDegraded {
		if ps.retransDelivSince.IsZero() {
			ps.retransDelivSince = now
		}
	} else {
		ps.retransDelivSince = time.Time{}
	}

	// Check SoftDegraded triggers (B1.2):
	// 1) >=2 severe signals sustained for >=5s
	// 2) retrans>=2% with active non-app-limited demand & <50% delivery for >=10s
	// 3) >=2 blackholes/60s with ongoing degradation (primarySignals >= 2)
	severeHeld := !ps.severeBadSince.IsZero() && now.Sub(ps.severeBadSince) >= t.cfg.SoftDegradedHoldDuration
	retransDelivHeld := !ps.retransDelivSince.IsZero() && now.Sub(ps.retransDelivSince) >= t.cfg.RetransDeliveryHoldDuration
	blackholeDegraded := q.Blackholes60s >= 2 && primarySignals >= 2
	shouldSoftDegrade := severeHeld || retransDelivHeld || blackholeDegraded
	shouldSuspect := !ps.primaryBadSince.IsZero() && now.Sub(ps.primaryBadSince) >= t.cfg.SuspectHoldDuration

	switch ps.state {
	case PathHealthy:
		ps.cleanSince = time.Time{}
		if shouldSoftDegrade {
			ps.state = PathSoftDegraded
			ps.softSince = now
		} else if shouldSuspect {
			ps.state = PathSuspect
		}

	case PathSuspect:
		if shouldSoftDegrade {
			ps.state = PathSoftDegraded
			ps.softSince = now
			ps.cleanSince = time.Time{}
		} else if primarySignals == 0 && severeSignals == 0 {
			if ps.cleanSince.IsZero() {
				ps.cleanSince = now
			} else if now.Sub(ps.cleanSince) >= t.cfg.SuspectRecoverDuration {
				ps.state = PathHealthy
				ps.cleanSince = time.Time{}
			}
		} else {
			ps.cleanSince = time.Time{}
		}

	case PathSoftDegraded:
		if shouldSoftDegrade {
			ps.cleanSince = time.Time{}
		} else if primarySignals == 0 && severeSignals == 0 {
			ps.state = PathRecovering
			ps.softSince = time.Time{}
			ps.cleanSince = now
		}

	case PathRecovering:
		if shouldSoftDegrade {
			ps.state = PathSoftDegraded
			ps.softSince = now
			ps.cleanSince = time.Time{}
		} else if shouldSuspect {
			ps.state = PathSuspect
			ps.cleanSince = time.Time{}
		} else if primarySignals == 0 && severeSignals == 0 {
			if ps.cleanSince.IsZero() {
				ps.cleanSince = now
			} else if now.Sub(ps.cleanSince) >= t.cfg.RecoverToHealthyDuration {
				ps.state = PathHealthy
				ps.recoveredAt = now
				ps.cleanSince = time.Time{}
			}
		} else {
			ps.cleanSince = time.Time{}
		}
	}

	q.State = ps.state
	q.SoftSince = ps.softSince
	q.RecoveredAt = ps.recoveredAt
	ps.lastSnapshot = q
	return q
}

func countQualitySignals(q PathQuality, refRate float64) (primary, severe int) {
	// 1. Weighted retransmission ratio (10s window, merged to 30s on small sample).
	if q.Retrans10s >= 0.01 {
		primary++
	}
	if q.Retrans10s >= 0.02 {
		severe++
	}

	// 2. Delivery capacity vs reliable history (ONLY when not AppLimited & active demand).
	if q.HasCapacityEvidence && refRate > 0 {
		ratio := effectivePathRate(q) / refRate
		if ratio < 0.70 {
			primary++
		}
		if ratio < 0.40 {
			severe++
		}
	}

	// 3. RTT inflation (SRTT / MinRTT).
	if q.MinRTT > 0 && q.SRTT > 0 {
		rttRatio := float64(q.SRTT) / float64(q.MinRTT)
		if rttRatio >= 1.5 {
			primary++
		}
		if rttRatio >= 2.0 {
			severe++
		}
	}

	// 4. Sustained send queue P95.
	if q.QueueP95 >= 50*time.Millisecond {
		primary++
	}
	if q.QueueP95 >= 120*time.Millisecond {
		severe++
	}

	// 5. Stalled bulk lanes.
	if q.StalledLanes >= 1 {
		primary++
		if (q.TotalBulk > 0 && q.StalledLanes*2 >= q.TotalBulk) || (q.TotalBulk == 0 && q.HealthyBulk == 0) {
			severe++
		}
	}

	// 6. Blackholes / 60s.
	if q.Blackholes60s >= 1 {
		primary++
	}
	if q.Blackholes60s >= 2 {
		severe++
	}

	// 7. Unplanned reconnects / 60s.
	if q.Reconnects60s >= 2 {
		primary++
	}
	if q.Reconnects60s >= 4 {
		severe++
	}

	// 8. Late pongs / 60s.
	if q.LatePongs60s >= 2 {
		primary++
	}
	if q.LatePongs60s >= 4 {
		severe++
	}

	return primary, severe
}

// PathCost computes the explainable Grey Failure cost score (lower is better):
//
//	SRTT_ms + 2*RTTVar_ms + QueueP95_ms + 4000*Retrans + 80*min(BH60,5)
//	  + 20*min(Reconn60,10) + 10*min(Late60,10) + CapPenalty
//
// CapPenalty = 200 * max(0, 1 - CandidateRate/refRateBps) is applied only when
// refRateBps > 0, !q.AppLimited, and the path has a positive measured rate.
func PathCost(q PathQuality, refRateBps float64) float64 {
	srttMs := float64(max(time.Duration(0), q.SRTT)) / float64(time.Millisecond)
	rttVarMs := float64(max(time.Duration(0), q.RTTVar)) / float64(time.Millisecond)
	queueMs := float64(max(time.Duration(0), q.QueueP95)) / float64(time.Millisecond)

	retrans := clampFloat(q.Retrans10s, 0, 1)
	bh := min(max(0, q.Blackholes60s), 5)
	reconn := min(max(0, q.Reconnects60s), 10)
	late := min(max(0, q.LatePongs60s), 10)

	var capPenalty float64
	candRate := effectivePathRate(q)
	if !q.AppLimited && refRateBps > 0 && candRate > 0 {
		ratio := candRate / refRateBps
		if ratio < 1.0 {
			capPenalty = 200.0 * (1.0 - ratio)
		}
	}

	return srttMs +
		2.0*rttVarMs +
		queueMs +
		4000.0*retrans +
		80.0*float64(bh) +
		20.0*float64(reconn) +
		10.0*float64(late) +
		capPenalty
}

// ShouldPromote determines whether cand should replace active via a soft switch.
// Requires:
//   - active.State == PathSoftDegraded
//   - cand.State == PathHealthy with fresh verification, no probe failures, no topology conflict
//   - SoftSwitchHold (30s) elapsed since last switch
//   - RecoveryStableWindow (60s) elapsed if cand previously recovered or was switched away from
//   - candCost <= activeCost*0.75 && activeCost-candCost >= 30, OR
//     candRate >= 1.5*activeRate with acceptable RTT/stability
//   - 3 consecutive passing evaluations for the (active, cand) pair
func (t *PathQualityTracker) ShouldPromote(active, cand PathQuality, refRateBps float64, now time.Time) (promote bool, consecutive int) {
	if now.IsZero() {
		now = time.Now()
	}
	pair := promotePairKey{activePath: active.PathID, candPath: cand.PathID}

	t.mu.Lock()
	defer t.mu.Unlock()

	reset := func() (bool, int) {
		delete(t.promoteCount, pair)
		return false, 0
	}

	if active.PathID == 0 || cand.PathID == 0 || active.PathID == cand.PathID {
		return reset()
	}
	if active.State != PathSoftDegraded || cand.State != PathHealthy {
		return reset()
	}
	if cand.ConsecutiveProbeFails > 0 || cand.TopologyConflict {
		return reset()
	}
	if cand.LastVerified.IsZero() || now.Sub(cand.LastVerified) > t.cfg.StandbyFreshness {
		return reset()
	}

	// SoftSwitchHold (30s) suppresses rapid back-to-back soft switches.
	if !active.LastSwitch.IsZero() && now.Sub(active.LastSwitch) < t.cfg.SoftSwitchHold {
		return reset()
	}
	if !t.lastSwitchAt.IsZero() && now.Sub(t.lastSwitchAt) < t.cfg.SoftSwitchHold {
		return reset()
	}

	// RecoveryStableWindow (60s) prevents a recently recovered or recently
	// abandoned path from immediately reclaiming primary status.
	if !cand.RecoveredAt.IsZero() && now.Sub(cand.RecoveredAt) < t.cfg.RecoveryStableWindow {
		return reset()
	}
	if !cand.LastSwitch.IsZero() && now.Sub(cand.LastSwitch) < t.cfg.RecoveryStableWindow {
		return reset()
	}
	if ps, ok := t.paths[cand.PathID]; ok {
		if !ps.switchedAwayAt.IsZero() && now.Sub(ps.switchedAwayAt) < t.cfg.RecoveryStableWindow {
			return reset()
		}
		if !ps.recoveredAt.IsZero() && now.Sub(ps.recoveredAt) < t.cfg.RecoveryStableWindow {
			return reset()
		}
	}

	activeCost := PathCost(active, refRateBps)
	candCost := PathCost(cand, refRateBps)
	costBetter := candCost <= activeCost*t.cfg.PromoteCostRatio && (activeCost-candCost) >= t.cfg.PromoteMinCostDelta

	rateBetter := false
	activeRate := effectivePathRate(active)
	candRate := effectivePathRate(cand)
	if !active.AppLimited && !cand.AppLimited && activeRate > 0 && candRate >= t.cfg.PromoteMinRateRatio*activeRate {
		acceptableStability := cand.Retrans10s < 0.01 && cand.Blackholes60s == 0
		acceptableRTT := cand.SRTT <= 0 || active.SRTT <= 0 || cand.SRTT <= time.Duration(1.5*float64(active.SRTT))+30*time.Millisecond
		rateBetter = acceptableStability && acceptableRTT
	}

	if !costBetter && !rateBetter {
		return reset()
	}

	streak := t.promoteCount[pair] + 1
	t.promoteCount[pair] = streak
	if streak >= t.cfg.PromoteConfirmEvals {
		return true, streak
	}
	return false, streak
}

// CanFailback reports whether targetPathID satisfies Adaptive Primary quality
// and stability gates to reclaim active status from activePathID:
//   - targetPathID is evaluated as PathHealthy with 0 probe failures and no topology conflict
//   - SoftSwitchHold (30s) has elapsed since the last path switch
//   - RecoveryStableWindow (60s) has elapsed since targetPathID recovered or was switched away from
func (t *PathQualityTracker) CanFailback(activePathID, targetPathID uint8, now time.Time) bool {
	if activePathID == 0 || targetPathID == 0 || activePathID == targetPathID {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	targetQ := t.Evaluate(targetPathID, now)
	if targetQ.State != PathHealthy || targetQ.ConsecutiveProbeFails > 0 || targetQ.TopologyConflict {
		return false
	}
	if targetQ.LastVerified.IsZero() || now.Sub(targetQ.LastVerified) > t.cfg.StandbyFreshness {
		return false
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.lastSwitchAt.IsZero() && now.Sub(t.lastSwitchAt) < t.cfg.SoftSwitchHold {
		return false
	}
	if ps, ok := t.paths[targetPathID]; ok {
		if !ps.switchedAwayAt.IsZero() && now.Sub(ps.switchedAwayAt) < t.cfg.RecoveryStableWindow {
			return false
		}
		if !ps.recoveredAt.IsZero() && now.Sub(ps.recoveredAt) < t.cfg.RecoveryStableWindow {
			return false
		}
	}
	return true
}

func effectivePathRate(q PathQuality) float64 {
	if q.DeliveryBps > 0 {
		return q.DeliveryBps
	}
	if q.GoodputBps > 0 {
		return q.GoodputBps
	}
	return 0
}

func clampFloat(v, lo, hi float64) float64 {
	if math.IsNaN(v) || v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func pruneSamples(samples []PathTelemetrySample, now time.Time, window time.Duration) []PathTelemetrySample {
	cutoff := now.Add(-window)
	keep := 0
	for _, s := range samples {
		if !s.At.Before(cutoff) {
			samples[keep] = s
			keep++
		}
	}
	return samples[:keep]
}

func pruneDownlinkSamples(samples []downlinkTelemetryRecord, now time.Time, window time.Duration) []downlinkTelemetryRecord {
	cutoff := now.Add(-window)
	keep := 0
	for _, s := range samples {
		if !s.receivedAt.Before(cutoff) {
			samples[keep] = s
			keep++
		}
	}
	return samples[:keep]
}

func pruneTimes(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	keep := 0
	for _, at := range ts {
		if !at.Before(cutoff) {
			ts[keep] = at
			keep++
		}
	}
	return ts[:keep]
}

func appendAndPruneTimes(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	if now.IsZero() {
		now = time.Now()
	}
	ts = append(ts, now)
	return pruneTimes(ts, now, window)
}
