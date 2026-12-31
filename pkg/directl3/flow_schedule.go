package directl3

import (
	"math"
	"sync"
	"time"
)

const (
	// DefaultUnmeasuredRateBps is a conservative baseline rate (4 Mbps) used
	// when a lane has not yet produced a valid TCP_INFO delivery/ACK rate sample.
	DefaultUnmeasuredRateBps = 4_000_000.0

	// maxQueueDrainEstimate caps extreme drain durations to prevent int64
	// time.Duration overflow when a stalled lane reports a near-zero rate.
	maxQueueDrainEstimate = 30 * time.Second

	maxLossPenaltyETA = 200 * time.Millisecond

	// FlowFairQueueBuckets is the fixed bucket count for lightweight 64-bucket DRR.
	FlowFairQueueBuckets = 64

	defaultTargetQueueMinBytes = 8 * 1024
	defaultTargetQueueMaxBytes = 192 * 1024
	defaultHardQueueMinBytes   = 32 * 1024
	defaultHardQueueMaxBytes   = 384 * 1024
	defaultLowatMinBytes       = 8 * 1024
	defaultLowatMaxBytes       = 96 * 1024
	defaultLowatUnmeasured     = 32 * 1024
)

// LaneScheduleSample is a self-contained per-lane telemetry input snapshot for
// ETA estimation and same-path flow migration decisions. Wave 2 integration
// bridges live TCP_INFO / LaneHealth / payloadQueue state into this struct.
type LaneScheduleSample struct {
	LaneID              int
	PathID              uint8
	Generation          uint32
	SRTT                time.Duration
	RTTVar              time.Duration
	OldestQueueWait     time.Duration
	WriteAge            time.Duration
	PendingPayloadBytes uint64
	NotsentBytes        uint64
	EffectiveRateBps    float64
	RetransRatio        float64
	AckStallAge         time.Duration
	Stalled             bool
	Congested           bool
	Healthy             bool
	HasInflightOrQueued bool
}

// EstimateArrival estimates the one-way arrival time for a packet of packetBytes
// sent on the lane described by s:
//
//	SRTT/2 + max(OldestQueueWait, AppQueueDrain) + KernelQueueDrain + 2*RTTVar + min(200ms, 4*RetransRatio*SRTT)
func EstimateArrival(s LaneScheduleSample, packetBytes int) time.Duration {
	if packetBytes < 0 {
		packetBytes = 0
	}
	srtt := max(time.Duration(0), s.SRTT)
	rttVar := max(time.Duration(0), s.RTTVar)
	oldestWait := max(time.Duration(0), s.OldestQueueWait)

	rateBps := s.EffectiveRateBps
	if rateBps <= 0 || math.IsNaN(rateBps) || math.IsInf(rateBps, 0) {
		rateBps = DefaultUnmeasuredRateBps
	}

	appBytes := s.PendingPayloadBytes + uint64(packetBytes)
	appDrain := bytesToDrainDuration(appBytes, rateBps)
	kernelDrain := bytesToDrainDuration(s.NotsentBytes, rateBps)

	retrans := s.RetransRatio
	if retrans < 0 || math.IsNaN(retrans) {
		retrans = 0
	} else if retrans > 1 {
		retrans = 1
	}
	lossPenalty := time.Duration(4.0 * retrans * float64(srtt))
	if lossPenalty > maxLossPenaltyETA {
		lossPenalty = maxLossPenaltyETA
	}

	return srtt/2 + max(oldestWait, appDrain) + kernelDrain + 2*rttVar + lossPenalty
}

func bytesToDrainDuration(bytes uint64, rateBps float64) time.Duration {
	if bytes == 0 {
		return 0
	}
	secs := (float64(bytes) * 8.0) / rateBps
	if secs <= 0 || math.IsNaN(secs) {
		return 0
	}
	maxSecs := maxQueueDrainEstimate.Seconds()
	if secs >= maxSecs {
		return maxQueueDrainEstimate
	}
	return time.Duration(secs * float64(time.Second))
}

// ComputeQueueBudgets computes the dynamic non-ECT target and hard queue byte
// budgets for a bulk lane based on its effective delivery/ACK rate (A4.3).
func ComputeQueueBudgets(effectiveRateBps float64) (targetBytes, hardBytes int) {
	if effectiveRateBps <= 0 || math.IsNaN(effectiveRateBps) || math.IsInf(effectiveRateBps, 0) {
		return 32 * 1024, 128 * 1024
	}
	target := int((effectiveRateBps * 0.025) / 8.0)
	hard := int((effectiveRateBps * 0.075) / 8.0)
	target = clampInt(target, defaultTargetQueueMinBytes, defaultTargetQueueMaxBytes)
	hard = clampInt(hard, defaultHardQueueMinBytes, defaultHardQueueMaxBytes)
	if hard < target {
		hard = target
	}
	return target, hard
}

// ComputeDynamicNotsentLowat computes the rate-scaled TCP_NOTSENT_LOWAT value
// in [8 KiB, 96 KiB] (defaulting to 32 KiB when unmeasured) per A4.3.
func ComputeDynamicNotsentLowat(effectiveRateBps float64) int {
	if effectiveRateBps <= 0 || math.IsNaN(effectiveRateBps) || math.IsInf(effectiveRateBps, 0) {
		return defaultLowatUnmeasured
	}
	lowat := int((effectiveRateBps * 0.020) / 8.0)
	return clampInt(lowat, defaultLowatMinBytes, defaultLowatMaxBytes)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// MigrationReason identifies why a graduated bulk flow should migrate lanes.
type MigrationReason uint8

const (
	MigrationNone MigrationReason = iota
	MigrationFlowletETA
	MigrationEmergencyAckStall
	MigrationEmergencyWriteStall
	MigrationEmergencySevereETA
)

func (r MigrationReason) String() string {
	switch r {
	case MigrationNone:
		return "none"
	case MigrationFlowletETA:
		return "flowlet_eta"
	case MigrationEmergencyAckStall:
		return "emergency_ack_stall"
	case MigrationEmergencyWriteStall:
		return "emergency_write_stall"
	case MigrationEmergencySevereETA:
		return "emergency_severe_eta"
	default:
		return "unknown"
	}
}

// FlowScheduleConfig tunes same-path Flowlet ETA migration and Emergency Stall
// migration for graduated TCP bulk flows.
type FlowScheduleConfig struct {
	NormalMinDeltaETA     time.Duration // default 25ms
	NormalMinETARatio     float64       // default 1.35
	NormalConfirmSamples  int           // default 3
	NormalMinCooldown     time.Duration // default 1s (effective = max(1s, 4*SRTT))
	NormalCooldownRTTMult float64       // default 4.0
	MinFlowletGap         time.Duration // default 5ms
	MaxBoundedDrainWait   time.Duration // default 10ms

	EmergencyAckStallMin   time.Duration // default 250ms (effective = max(250ms, 3*SRTT))
	EmergencyAckStallRTT   float64       // default 3.0
	EmergencyWriteStallMin time.Duration // default 200ms (effective = max(200ms, 2*SRTT))
	EmergencyWriteStallRTT float64       // default 2.0
	EmergencyETARatio      float64       // default 3.0
	EmergencyETASustain    time.Duration // default 1s

	FlowStateTTL    time.Duration // default 30s
	MaxTrackedFlows int           // default 4096
}

// DefaultFlowScheduleConfig returns the DirectL3 v1.3 A2.2 defaults.
func DefaultFlowScheduleConfig() FlowScheduleConfig {
	return FlowScheduleConfig{
		NormalMinDeltaETA:      25 * time.Millisecond,
		NormalMinETARatio:      1.35,
		NormalConfirmSamples:   3,
		NormalMinCooldown:      time.Second,
		NormalCooldownRTTMult:  4.0,
		MinFlowletGap:          5 * time.Millisecond,
		MaxBoundedDrainWait:    10 * time.Millisecond,
		EmergencyAckStallMin:   250 * time.Millisecond,
		EmergencyAckStallRTT:   3.0,
		EmergencyWriteStallMin: 200 * time.Millisecond,
		EmergencyWriteStallRTT: 2.0,
		EmergencyETARatio:      3.0,
		EmergencyETASustain:    time.Second,
		FlowStateTTL:           30 * time.Second,
		MaxTrackedFlows:        4096,
	}
}

func (c *FlowScheduleConfig) normalize() {
	def := DefaultFlowScheduleConfig()
	if c.NormalMinDeltaETA <= 0 {
		c.NormalMinDeltaETA = def.NormalMinDeltaETA
	}
	if c.NormalMinETARatio <= 1.0 {
		c.NormalMinETARatio = def.NormalMinETARatio
	}
	if c.NormalConfirmSamples <= 0 {
		c.NormalConfirmSamples = def.NormalConfirmSamples
	}
	if c.NormalMinCooldown <= 0 {
		c.NormalMinCooldown = def.NormalMinCooldown
	}
	if c.NormalCooldownRTTMult <= 0 {
		c.NormalCooldownRTTMult = def.NormalCooldownRTTMult
	}
	if c.MinFlowletGap <= 0 {
		c.MinFlowletGap = def.MinFlowletGap
	}
	if c.MaxBoundedDrainWait <= 0 {
		c.MaxBoundedDrainWait = def.MaxBoundedDrainWait
	}
	if c.EmergencyAckStallMin <= 0 {
		c.EmergencyAckStallMin = def.EmergencyAckStallMin
	}
	if c.EmergencyAckStallRTT <= 0 {
		c.EmergencyAckStallRTT = def.EmergencyAckStallRTT
	}
	if c.EmergencyWriteStallMin <= 0 {
		c.EmergencyWriteStallMin = def.EmergencyWriteStallMin
	}
	if c.EmergencyWriteStallRTT <= 0 {
		c.EmergencyWriteStallRTT = def.EmergencyWriteStallRTT
	}
	if c.EmergencyETARatio <= 1.0 {
		c.EmergencyETARatio = def.EmergencyETARatio
	}
	if c.EmergencyETASustain <= 0 {
		c.EmergencyETASustain = def.EmergencyETASustain
	}
	if c.FlowStateTTL <= 0 {
		c.FlowStateTTL = def.FlowStateTTL
	}
	if c.MaxTrackedFlows <= 0 {
		c.MaxTrackedFlows = def.MaxTrackedFlows
	}
}

// FlowletGap computes the inter-packet gap needed to migrate a flow from oldETA
// to newETA without causing inner-TCP packet reordering:
//
//	max(5ms, oldETA - newETA + 2*oldRTTVar)
func FlowletGap(oldETA, newETA, oldRTTVar time.Duration) time.Duration {
	return flowletGapWithMin(5*time.Millisecond, oldETA, newETA, oldRTTVar)
}

func flowletGapWithMin(minGap, oldETA, newETA, oldRTTVar time.Duration) time.Duration {
	if oldRTTVar < 0 {
		oldRTTVar = 0
	}
	gap := (oldETA - newETA) + 2*oldRTTVar
	if gap < minGap {
		return minGap
	}
	return gap
}

// FlowMigrationInput supplies the flow-specific state for a single migration check.
type FlowMigrationInput struct {
	Key             FlowKey
	PathID          uint8
	Generation      uint32
	Graduated       bool
	CurrentLaneID   int
	LastDataTx      time.Time
	LastMigration   time.Time
	PacketBytes     int
	FragInProgress  bool // Must never split an in-progress AGGFRAG chain
	AppQueueDrained bool // Old lane has no queued app packets for this flow (bounded drain)
	OldLaneProgress bool // Old lane has observed forward ACK progress (bounded drain)
}

// FlowMigrationDecision is the outcome of FlowMigrationEvaluator.Evaluate.
type FlowMigrationDecision struct {
	ShouldMigrate  bool
	Reason         MigrationReason
	FromLaneID     int
	ToLaneID       int
	CurrentETA     time.Duration
	CandidateETA   time.Duration
	FlowletGap     time.Duration
	ConsecutiveHit int
	PendingDrain   bool
}

type flowEvalState struct {
	lastSeen               time.Time
	normalConsecutive      int
	severeETASince         time.Time
	severeETABaselineBytes uint64
	severeETAPeakBytes     uint64
	backlogGrowing         bool
	drainWaitSince         time.Time
}

// FlowMigrationEvaluator evaluates same-path Normal Flowlet ETA migrations and
// Emergency Stall migrations for graduated bulk flows.
type FlowMigrationEvaluator struct {
	mu    sync.Mutex
	cfg   FlowScheduleConfig
	flows map[FlowKey]*flowEvalState
}

// NewFlowMigrationEvaluator creates a bounded FlowMigrationEvaluator.
func NewFlowMigrationEvaluator(cfg FlowScheduleConfig) *FlowMigrationEvaluator {
	cfg.normalize()
	return &FlowMigrationEvaluator{
		cfg:   cfg,
		flows: make(map[FlowKey]*flowEvalState),
	}
}

// Reset clears all tracked per-flow confirmation and stall state.
func (e *FlowMigrationEvaluator) Reset() {
	e.mu.Lock()
	clear(e.flows)
	e.mu.Unlock()
}

// Forget removes tracked evaluator state for key.
func (e *FlowMigrationEvaluator) Forget(key FlowKey) {
	e.mu.Lock()
	delete(e.flows, key)
	e.mu.Unlock()
}

func (e *FlowMigrationEvaluator) stateLocked(key FlowKey, now time.Time) *flowEvalState {
	if st, ok := e.flows[key]; ok {
		if !st.lastSeen.IsZero() && now.Sub(st.lastSeen) > e.cfg.FlowStateTTL {
			*st = flowEvalState{lastSeen: now}
			return st
		}
		st.lastSeen = now
		return st
	}
	if len(e.flows) >= e.cfg.MaxTrackedFlows {
		var oldestKey FlowKey
		var oldestTime time.Time
		for k, st := range e.flows {
			if now.Sub(st.lastSeen) > e.cfg.FlowStateTTL {
				delete(e.flows, k)
				continue
			}
			if oldestTime.IsZero() || st.lastSeen.Before(oldestTime) {
				oldestTime = st.lastSeen
				oldestKey = k
			}
		}
		if len(e.flows) >= e.cfg.MaxTrackedFlows && !oldestTime.IsZero() {
			delete(e.flows, oldestKey)
		}
	}
	st := &flowEvalState{lastSeen: now}
	e.flows[key] = st
	return st
}

// Evaluate decides whether the graduated flow described by in should migrate to
// a better healthy, non-stalled Bulk lane on the exact same PathID & Generation.
func (e *FlowMigrationEvaluator) Evaluate(in FlowMigrationInput, samples []LaneScheduleSample, now time.Time) FlowMigrationDecision {
	if !in.Graduated || in.FragInProgress || in.CurrentLaneID < 0 {
		return FlowMigrationDecision{}
	}

	var (
		curSample LaneScheduleSample
		foundCur  bool
		bestCand  LaneScheduleSample
		bestETA   time.Duration
		foundCand bool
	)

	for _, s := range samples {
		if s.PathID != in.PathID {
			continue
		}
		if in.Generation != 0 && s.Generation != 0 && s.Generation != in.Generation {
			continue
		}
		if s.LaneID == in.CurrentLaneID {
			curSample = s
			foundCur = true
			continue
		}
		if !s.Healthy || s.Stalled {
			continue
		}
		eta := EstimateArrival(s, in.PacketBytes)
		if !foundCand || eta < bestETA || (eta == bestETA && s.LaneID < bestCand.LaneID) {
			bestCand = s
			bestETA = eta
			foundCand = true
		}
	}

	if !foundCur || !foundCand {
		e.mu.Lock()
		if st, ok := e.flows[in.Key]; ok {
			st.normalConsecutive = 0
			st.severeETASince = time.Time{}
			st.backlogGrowing = false
			st.drainWaitSince = time.Time{}
		}
		e.mu.Unlock()
		return FlowMigrationDecision{}
	}

	curETA := EstimateArrival(curSample, in.PacketBytes)
	candETA := bestETA
	gap := flowletGapWithMin(e.cfg.MinFlowletGap, curETA, candETA, curSample.RTTVar)

	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.stateLocked(in.Key, now)

	// 1. Emergency Stall Migration (highest priority, immediate on healthy same-path Bulk).
	srtt := max(time.Duration(0), curSample.SRTT)
	ackThresh := max(e.cfg.EmergencyAckStallMin, time.Duration(e.cfg.EmergencyAckStallRTT*float64(srtt)))
	writeThresh := max(e.cfg.EmergencyWriteStallMin, time.Duration(e.cfg.EmergencyWriteStallRTT*float64(srtt)))

	hasPendingOrInflight := curSample.HasInflightOrQueued || curSample.PendingPayloadBytes > 0 || curSample.NotsentBytes > 0 || curSample.AckStallAge > 0
	if curSample.AckStallAge >= ackThresh && hasPendingOrInflight {
		e.resetFlowStreakLocked(st)
		return FlowMigrationDecision{
			ShouldMigrate: true,
			Reason:        MigrationEmergencyAckStall,
			FromLaneID:    in.CurrentLaneID,
			ToLaneID:      bestCand.LaneID,
			CurrentETA:    curETA,
			CandidateETA:  candETA,
			FlowletGap:    gap,
		}
	}
	if curSample.WriteAge >= writeThresh {
		e.resetFlowStreakLocked(st)
		return FlowMigrationDecision{
			ShouldMigrate: true,
			Reason:        MigrationEmergencyWriteStall,
			FromLaneID:    in.CurrentLaneID,
			ToLaneID:      bestCand.LaneID,
			CurrentETA:    curETA,
			CandidateETA:  candETA,
			FlowletGap:    gap,
		}
	}

	backlog := curSample.PendingPayloadBytes + curSample.NotsentBytes
	severeRatio := (candETA > 0 && float64(curETA) >= e.cfg.EmergencyETARatio*float64(candETA)) || (candETA == 0 && curETA > 0)
	if severeRatio && backlog > 0 {
		if st.severeETASince.IsZero() {
			st.severeETASince = now
			st.severeETABaselineBytes = backlog
			st.severeETAPeakBytes = backlog
			st.backlogGrowing = false
		} else {
			if backlog > st.severeETAPeakBytes {
				st.severeETAPeakBytes = backlog
				st.backlogGrowing = true
			} else if backlog*4 < st.severeETABaselineBytes*3 && backlog*4 < st.severeETAPeakBytes*3 {
				// Backlog drained meaningfully (< 75% of baseline and peak): reset timer.
				st.severeETASince = now
				st.severeETABaselineBytes = backlog
				st.severeETAPeakBytes = backlog
				st.backlogGrowing = false
			} else if backlog >= st.severeETABaselineBytes {
				// Sustained saturated backlog (resilient to 1-packet dequeue ripples).
				st.backlogGrowing = true
			}
		}
		if st.backlogGrowing && now.Sub(st.severeETASince) >= e.cfg.EmergencyETASustain {
			e.resetFlowStreakLocked(st)
			return FlowMigrationDecision{
				ShouldMigrate: true,
				Reason:        MigrationEmergencySevereETA,
				FromLaneID:    in.CurrentLaneID,
				ToLaneID:      bestCand.LaneID,
				CurrentETA:    curETA,
				CandidateETA:  candETA,
				FlowletGap:    gap,
			}
		}
	} else {
		st.severeETASince = time.Time{}
		st.severeETABaselineBytes = backlog
		st.severeETAPeakBytes = backlog
		st.backlogGrowing = false
	}

	// 2. Normal Flowlet Migration.
	cooldown := max(e.cfg.NormalMinCooldown, time.Duration(e.cfg.NormalCooldownRTTMult*float64(srtt)))
	if !in.LastMigration.IsZero() && now.Sub(in.LastMigration) < cooldown {
		st.normalConsecutive = 0
		st.drainWaitSince = time.Time{}
		return FlowMigrationDecision{
			CurrentETA:   curETA,
			CandidateETA: candETA,
			FlowletGap:   gap,
		}
	}

	deltaETA := curETA - candETA
	meetsAdvantage := deltaETA >= e.cfg.NormalMinDeltaETA &&
		((candETA > 0 && float64(curETA) >= e.cfg.NormalMinETARatio*float64(candETA)) || (candETA == 0 && curETA >= e.cfg.NormalMinDeltaETA))
	if !meetsAdvantage {
		st.normalConsecutive = 0
		st.drainWaitSince = time.Time{}
		return FlowMigrationDecision{
			CurrentETA:   curETA,
			CandidateETA: candETA,
			FlowletGap:   gap,
		}
	}

	st.normalConsecutive++
	hits := st.normalConsecutive
	if hits < e.cfg.NormalConfirmSamples {
		return FlowMigrationDecision{
			CurrentETA:     curETA,
			CandidateETA:   candETA,
			FlowletGap:     gap,
			ConsecutiveHit: hits,
		}
	}

	// Confirmed 3+ consecutive samples: prefer natural flowlet gap, or bounded drain
	// when the old lane has drained this flow's app queue and still shows ACK progress.
	gapReached := in.LastDataTx.IsZero() || now.Sub(in.LastDataTx) >= gap
	if gapReached || (in.AppQueueDrained && in.OldLaneProgress) {
		e.resetFlowStreakLocked(st)
		return FlowMigrationDecision{
			ShouldMigrate:  true,
			Reason:         MigrationFlowletETA,
			FromLaneID:     in.CurrentLaneID,
			ToLaneID:       bestCand.LaneID,
			CurrentETA:     curETA,
			CandidateETA:   candETA,
			FlowletGap:     gap,
			ConsecutiveHit: hits,
		}
	}

	if st.drainWaitSince.IsZero() {
		st.drainWaitSince = now
	}
	if now.Sub(st.drainWaitSince) > e.cfg.MaxBoundedDrainWait {
		// Bounded wait expired without confirmed drain while old lane is not stalled:
		// cancel normal migration rather than inducing needless reordering.
		st.normalConsecutive = 0
		st.drainWaitSince = time.Time{}
		return FlowMigrationDecision{
			CurrentETA:   curETA,
			CandidateETA: candETA,
			FlowletGap:   gap,
		}
	}

	return FlowMigrationDecision{
		CurrentETA:     curETA,
		CandidateETA:   candETA,
		FlowletGap:     gap,
		ConsecutiveHit: hits,
		PendingDrain:   true,
	}
}

func (e *FlowMigrationEvaluator) resetFlowStreakLocked(st *flowEvalState) {
	st.normalConsecutive = 0
	st.severeETASince = time.Time{}
	st.severeETABaselineBytes = 0
	st.severeETAPeakBytes = 0
	st.backlogGrowing = false
	st.drainWaitSince = time.Time{}
}

// FlowFairQueueConfig configures the 64-bucket non-ECT DRR fairness scheduler.
type FlowFairQueueConfig struct {
	QuantumBytes  int // Default 2 * DefaultTunMTU (2760 B)
	HardByteCap   int // Default 384 KiB
	HardPacketCap int // Default DefaultBulkQueueCap (112 packets)
}

// DefaultFlowFairQueueConfig returns the DirectL3 v1.3 A4.3 DRR defaults.
func DefaultFlowFairQueueConfig() FlowFairQueueConfig {
	return FlowFairQueueConfig{
		QuantumBytes:  2 * DefaultTunMTU,
		HardByteCap:   defaultHardQueueMaxBytes,
		HardPacketCap: DefaultBulkQueueCap,
	}
}

// FairQueueItem is one queued non-ECT bulk packet managed by FlowFairQueue.
type FairQueueItem struct {
	Key        FlowKey
	FlowHash   uint32
	Data       []byte
	Size       int
	EnqueuedAt time.Time
	Meta       any
}

// FairQueueStats captures point-in-time occupancy and drop counters.
type FairQueueStats struct {
	TotalPackets   int
	TotalBytes     int
	ActiveBuckets  int
	Enqueued       uint64
	Dequeued       uint64
	DroppedSelf    uint64
	DroppedEvicted uint64
}

type drrBucket struct {
	items    []FairQueueItem
	head     int
	bytes    int
	deficit  int
	active   bool
	credited bool
}

func (b *drrBucket) len() int {
	return len(b.items) - b.head
}

func (b *drrBucket) peek() FairQueueItem {
	return b.items[b.head]
}

func (b *drrBucket) push(item FairQueueItem) {
	b.items = append(b.items, item)
	b.bytes += item.Size
}

func (b *drrBucket) popFront() FairQueueItem {
	item := b.items[b.head]
	b.items[b.head] = FairQueueItem{}
	b.head++
	b.bytes -= item.Size
	if b.head == len(b.items) {
		b.items = b.items[:0]
		b.head = 0
	} else if b.head >= 32 && b.head*2 >= len(b.items) {
		n := copy(b.items, b.items[b.head:])
		clear(b.items[n:])
		b.items = b.items[:n]
		b.head = 0
	}
	return item
}

func (b *drrBucket) popBack() FairQueueItem {
	last := len(b.items) - 1
	item := b.items[last]
	b.items[last] = FairQueueItem{}
	b.items = b.items[:last]
	b.bytes -= item.Size
	if b.head == len(b.items) {
		b.items = b.items[:0]
		b.head = 0
	}
	return item
}

// FlowFairQueue is a non-blocking, lightweight 64-bucket Deficit Round Robin
// (DRR) queue with hard byte and packet caps and heaviest-bucket eviction so a
// single aggressive non-ECT flow cannot starve well-behaved flows sharing a lane.
type FlowFairQueue struct {
	mu             sync.Mutex
	cfg            FlowFairQueueConfig
	buckets        [FlowFairQueueBuckets]drrBucket
	activeList     []int
	totalPackets   int
	totalBytes     int
	enqueued       uint64
	dequeued       uint64
	droppedSelf    uint64
	droppedEvicted uint64
}

// NewFlowFairQueue constructs a FlowFairQueue with normalized defaults.
func NewFlowFairQueue(cfg FlowFairQueueConfig) *FlowFairQueue {
	def := DefaultFlowFairQueueConfig()
	if cfg.QuantumBytes <= 0 {
		cfg.QuantumBytes = def.QuantumBytes
	}
	if cfg.HardByteCap <= 0 {
		cfg.HardByteCap = def.HardByteCap
	}
	if cfg.HardPacketCap <= 0 {
		cfg.HardPacketCap = def.HardPacketCap
	}
	return &FlowFairQueue{
		cfg:        cfg,
		activeList: make([]int, 0, FlowFairQueueBuckets),
	}
}

// UpdateCaps dynamically adjusts hard byte and packet limits (e.g. from
// ComputeQueueBudgets) without dropping already-queued packets.
func (q *FlowFairQueue) UpdateCaps(hardByteCap, hardPacketCap int) {
	q.mu.Lock()
	if hardByteCap > 0 {
		q.cfg.HardByteCap = hardByteCap
	}
	if hardPacketCap > 0 {
		q.cfg.HardPacketCap = hardPacketCap
	}
	q.mu.Unlock()
}

// Enqueue inserts item into its directional 5-tuple DRR bucket without blocking.
// Under overload, it evicts tail packet(s) from the heaviest competing bucket
// to protect smaller flows; if the incoming flow's bucket is itself the heaviest,
// the incoming packet is dropped and accepted=false is returned. Any evicted items
// are returned so callers can release associated tickets or buffers cleanly.
func (q *FlowFairQueue) Enqueue(item FairQueueItem) (accepted bool, evicted []FairQueueItem) {
	if item.Size <= 0 {
		item.Size = len(item.Data)
	}
	if item.Size <= 0 {
		return false, nil
	}

	h := item.FlowHash
	if h == 0 && !item.Key.IsZero() {
		h = item.Key.Hash()
	}
	idx := int(h & (FlowFairQueueBuckets - 1))

	q.mu.Lock()
	defer q.mu.Unlock()

	if item.Size > q.cfg.HardByteCap || q.cfg.HardPacketCap <= 0 {
		q.droppedSelf++
		return false, nil
	}

	// Atomic admission feasibility check before evicting any competing bucket:
	// never evict a peer's packets if the incoming item still could not fit.
	if q.totalPackets+1 > q.cfg.HardPacketCap || q.totalBytes+item.Size > q.cfg.HardByteCap {
		if q.buckets[idx].bytes+item.Size > q.cfg.HardByteCap {
			q.droppedSelf++
			return false, nil
		}
		if !q.canFitByEvictingHeavierLocked(idx, item.Size) {
			q.droppedSelf++
			return false, nil
		}
	}

	for q.totalPackets+1 > q.cfg.HardPacketCap || q.totalBytes+item.Size > q.cfg.HardByteCap {
		hIdx := q.heaviestBucketLocked()
		if hIdx < 0 || hIdx == idx || q.buckets[hIdx].bytes <= q.buckets[idx].bytes {
			q.droppedSelf++
			return false, evicted
		}
		victim := q.buckets[hIdx].popBack()
		q.totalPackets--
		q.totalBytes -= victim.Size
		q.droppedEvicted++
		evicted = append(evicted, victim)
		if q.buckets[hIdx].len() == 0 {
			q.deactivateBucketLocked(hIdx)
		}
	}

	b := &q.buckets[idx]
	b.push(item)
	q.totalPackets++
	q.totalBytes += item.Size
	q.enqueued++
	if !b.active {
		b.active = true
		b.deficit = 0
		b.credited = false
		q.activeList = append(q.activeList, idx)
	}
	return true, evicted
}

// Dequeue pops the next packet according to Deficit Round Robin without blocking.
func (q *FlowFairQueue) Dequeue() (FairQueueItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	for len(q.activeList) > 0 {
		idx := q.activeList[0]
		b := &q.buckets[idx]
		if b.len() == 0 {
			q.popActiveFrontLocked()
			b.active = false
			b.deficit = 0
			b.credited = false
			continue
		}
		if !b.credited {
			b.deficit += q.cfg.QuantumBytes
			b.credited = true
		}
		front := b.peek()
		if front.Size <= b.deficit {
			item := b.popFront()
			b.deficit -= item.Size
			q.totalPackets--
			q.totalBytes -= item.Size
			q.dequeued++
			if b.len() == 0 {
				q.popActiveFrontLocked()
				b.active = false
				b.deficit = 0
				b.credited = false
			} else if b.peek().Size > b.deficit {
				q.rotateActiveFrontLocked()
				b.credited = false
			}
			return item, true
		}
		// Front packet exceeds remaining deficit; rotate to back for next round.
		q.rotateActiveFrontLocked()
		b.credited = false
	}
	return FairQueueItem{}, false
}

// Drain removes and returns all queued packets across all buckets.
func (q *FlowFairQueue) Drain() []FairQueueItem {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.totalPackets == 0 {
		return nil
	}
	out := make([]FairQueueItem, 0, q.totalPackets)
	for _, idx := range q.activeList {
		b := &q.buckets[idx]
		for b.len() > 0 {
			out = append(out, b.popFront())
		}
		b.active = false
		b.deficit = 0
		b.credited = false
	}
	q.activeList = q.activeList[:0]
	q.totalPackets = 0
	q.totalBytes = 0
	return out
}

// Len returns the current number of queued packets.
func (q *FlowFairQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.totalPackets
}

// Bytes returns the current total queued payload bytes.
func (q *FlowFairQueue) Bytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.totalBytes
}

// Stats returns a point-in-time snapshot of FlowFairQueue counters.
func (q *FlowFairQueue) Stats() FairQueueStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	return FairQueueStats{
		TotalPackets:   q.totalPackets,
		TotalBytes:     q.totalBytes,
		ActiveBuckets:  len(q.activeList),
		Enqueued:       q.enqueued,
		Dequeued:       q.dequeued,
		DroppedSelf:    q.droppedSelf,
		DroppedEvicted: q.droppedEvicted,
	}
}

func (q *FlowFairQueue) canFitByEvictingHeavierLocked(incomingIdx, incomingSize int) bool {
	inBytes := q.buckets[incomingIdx].bytes
	reclaimablePkts := 0
	reclaimableBytes := 0
	for _, idx := range q.activeList {
		if idx == incomingIdx {
			continue
		}
		b := &q.buckets[idx]
		curBytes := b.bytes
		for pos := len(b.items) - 1; pos >= b.head && curBytes > inBytes; pos-- {
			sz := b.items[pos].Size
			curBytes -= sz
			reclaimableBytes += sz
			reclaimablePkts++
		}
	}
	return q.totalPackets-reclaimablePkts+1 <= q.cfg.HardPacketCap &&
		q.totalBytes-reclaimableBytes+incomingSize <= q.cfg.HardByteCap
}

func (q *FlowFairQueue) heaviestBucketLocked() int {
	bestIdx := -1
	bestBytes := -1
	bestPkts := -1
	for _, idx := range q.activeList {
		b := &q.buckets[idx]
		pkts := b.len()
		if pkts == 0 {
			continue
		}
		if b.bytes > bestBytes || (b.bytes == bestBytes && pkts > bestPkts) {
			bestIdx = idx
			bestBytes = b.bytes
			bestPkts = pkts
		}
	}
	return bestIdx
}

func (q *FlowFairQueue) popActiveFrontLocked() {
	if len(q.activeList) <= 1 {
		q.activeList = q.activeList[:0]
		return
	}
	copy(q.activeList, q.activeList[1:])
	q.activeList = q.activeList[:len(q.activeList)-1]
}

func (q *FlowFairQueue) rotateActiveFrontLocked() {
	if len(q.activeList) <= 1 {
		return
	}
	first := q.activeList[0]
	copy(q.activeList, q.activeList[1:])
	q.activeList[len(q.activeList)-1] = first
}

func (q *FlowFairQueue) deactivateBucketLocked(idx int) {
	b := &q.buckets[idx]
	b.active = false
	b.deficit = 0
	b.credited = false
	for i, id := range q.activeList {
		if id == idx {
			copy(q.activeList[i:], q.activeList[i+1:])
			q.activeList = q.activeList[:len(q.activeList)-1]
			return
		}
	}
}
