package directl3

import (
	"math"
	"sync"
	"time"
)

const (
	// DefaultHandshakeCoherentBytes is the per-direction byte budget (24 KiB)
	// during which a TCP flow stays pinned to a single coherent low-RTT lane
	// (covering SYN, 2-segment PQ ClientHello, ServerHello + Cert, Finished,
	// and initial HTTP request/response).
	DefaultHandshakeCoherentBytes = 24576

	// DefaultHandshakeCoherentTTL is the idle expiration duration for a flow's
	// coherent lane pin.
	DefaultHandshakeCoherentTTL = 8 * time.Second

	// flowCoherencyFinTTL shortens entry lifetime once FIN/RST is observed so
	// closed flows free slots quickly while still keeping FIN/RST ordered.
	flowCoherencyFinTTL = 2 * time.Second

	flowCoherencyNumSets = 1024
	flowCoherencyWays    = 4

	coherentUnmeasuredPenaltyMs = 40.0
	coherentFallbackUnmeasMs    = 50.0

	coherentBulkPreferMarginMs = 20.0
	coherentFastTierMarginMs   = 15.0
)

type flowPinEntry struct {
	valid          bool
	symHash        uint32
	laneID         int
	txBytes        int
	rxBytes        int
	lastSeen       time.Time
	fromInboundSYN bool
	finSeen        bool
}

// FlowCoherencyTable maintains bounded (4096-slot, 4-way set-associative)
// bidirectional TCP handshake-phase lane pinning and RTT-aware lane selection.
type FlowCoherencyTable struct {
	mu       sync.Mutex
	maxBytes int
	ttl      time.Duration
	sets     [flowCoherencyNumSets][flowCoherencyWays]flowPinEntry
}

// NewFlowCoherencyTable creates a bounded FlowCoherencyTable.
func NewFlowCoherencyTable(maxBytes int, ttl time.Duration) *FlowCoherencyTable {
	if maxBytes <= 0 {
		maxBytes = DefaultHandshakeCoherentBytes
	}
	if ttl <= 0 {
		ttl = DefaultHandshakeCoherentTTL
	}
	return &FlowCoherencyTable{
		maxBytes: maxBytes,
		ttl:      ttl,
	}
}

// Reset clears all pinned entries (e.g. when a peer rotates to a brand-new session).
func (t *FlowCoherencyTable) Reset() {
	t.mu.Lock()
	clear(t.sets[:])
	t.mu.Unlock()
}

func (t *FlowCoherencyTable) isExpiredLocked(e *flowPinEntry, now time.Time) bool {
	if !e.valid {
		return true
	}
	effTTL := t.ttl
	if e.finSeen && flowCoherencyFinTTL < effTTL {
		effTTL = flowCoherencyFinTTL
	}
	return now.Sub(e.lastSeen) > effTTL
}

func (t *FlowCoherencyTable) findLocked(symHash uint32, now time.Time) (*flowPinEntry, int) {
	setIdx := symHash & (flowCoherencyNumSets - 1)
	bucket := &t.sets[setIdx]
	for i := range bucket {
		if bucket[i].valid && bucket[i].symHash == symHash {
			if t.isExpiredLocked(&bucket[i], now) {
				bucket[i] = flowPinEntry{}
				return nil, -1
			}
			return &bucket[i], i
		}
	}
	return nil, -1
}

func (t *FlowCoherencyTable) allocLocked(symHash uint32, now time.Time) *flowPinEntry {
	setIdx := symHash & (flowCoherencyNumSets - 1)
	bucket := &t.sets[setIdx]
	oldestIdx := 0
	var oldestTime time.Time

	for i := range bucket {
		if bucket[i].valid && bucket[i].symHash == symHash {
			return &bucket[i]
		}
		if t.isExpiredLocked(&bucket[i], now) {
			bucket[i] = flowPinEntry{}
			return &bucket[i]
		}
		if oldestTime.IsZero() || bucket[i].lastSeen.Before(oldestTime) {
			oldestTime = bucket[i].lastSeen
			oldestIdx = i
		}
	}
	return &bucket[oldestIdx]
}

// PickOrPin returns the coherent pinned lane for an outbound TCP packet while
// the flow is in its handshake/initial-exchange phase (< maxBytes per direction).
// Returns (nil, false) once the flow has graduated to bulk streaming or when
// multi-lane coherency is inapplicable (len(lanes) <= 1).
func (t *FlowCoherencyTable) PickOrPin(
	symHash uint32,
	pktBytes int,
	isSYN bool,
	isFINRST bool,
	now time.Time,
	lanes []*laneSlot,
) (slot *laneSlot, inHandshake bool) {
	return t.pickOrPin(symHash, pktBytes, isSYN, isFINRST, now, lanes, legacyView(lanes))
}
func (t *FlowCoherencyTable) pickOrPin(
	symHash uint32,
	pktBytes int,
	isSYN bool,
	isFINRST bool,
	now time.Time,
	lanes []*laneSlot,
	view RouteView,
) (slot *laneSlot, inHandshake bool) {
	if len(lanes) <= 1 {
		return nil, false
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findLocked(symHash, now)

	// FIN/RST: if we have an active entry, keep routing FIN/RST on the pinned lane
	// so it never races ahead of prior data on a different outer TCP socket, and
	// mark the entry short-lived.
	if isFINRST {
		if entry != nil {
			entry.finSeen = true
			entry.lastSeen = now
			if entry.laneID >= 0 && entry.laneID < len(lanes) && view.contains(lanes[entry.laneID]) {
				return lanes[entry.laneID], true
			}
		}
		return nil, false
	}

	// Active non-expired entry:
	if entry != nil && !isSYN {
		if entry.txBytes >= t.maxBytes || entry.rxBytes >= t.maxBytes {
			// Flow has graduated to bulk streaming.
			return nil, false
		}
		if entry.laneID >= 0 && entry.laneID < len(lanes) && view.contains(lanes[entry.laneID]) {
			entry.txBytes += pktBytes
			entry.lastSeen = now
			return lanes[entry.laneID], true
		}
		// Pinned lane is dead/blackholed: re-select best healthy lane immediately.
		chosen := selectBestCoherentLane(view.Eligible, symHash)
		if chosen == nil {
			return nil, false
		}
		entry.laneID = chosen.id
		entry.txBytes += pktBytes
		entry.lastSeen = now
		return chosen, true
	}

	// Server responding with SYN-ACK right after ObserveInbound pinned the winning
	// client SYN lane: honor the inbound-pinned lane instead of re-selecting!
	if entry != nil && isSYN && entry.fromInboundSYN && entry.txBytes == 0 {
		if entry.laneID >= 0 && entry.laneID < len(lanes) && view.contains(lanes[entry.laneID]) {
			entry.fromInboundSYN = false
			entry.txBytes = pktBytes
			entry.lastSeen = now
			return lanes[entry.laneID], true
		}
	}

	// Fresh SYN or no active entry: select the best healthy RTT-aware lane.
	chosen := selectBestCoherentLane(view.Eligible, symHash)
	if chosen == nil {
		return nil, false
	}
	dst := t.allocLocked(symHash, now)
	*dst = flowPinEntry{
		valid:          true,
		symHash:        symHash,
		laneID:         chosen.id,
		txBytes:        pktBytes,
		rxBytes:        0,
		lastSeen:       now,
		fromInboundSYN: false,
		finSeen:        false,
	}
	return chosen, true
}

// ObserveInbound records an inbound TCP packet arriving on laneID (called AFTER
// dedup.Check succeeds). On winning SYN / SYN-ACK, immediately pins symHash to
// laneID so outbound and return traffic lock onto the exact same fastest lane.
func (t *FlowCoherencyTable) ObserveInbound(
	symHash uint32,
	laneID int,
	pktBytes int,
	isSYN bool,
	now time.Time,
	lanes []*laneSlot,
) {
	t.observeInboundInternal(symHash, laneID, pktBytes, isSYN, false, now, lanes, legacyView(lanes))
}

// ObserveInboundWithDual behaves like ObserveInbound while distinguishing
// dual-sent packets (whose redundancy copy could arrive on an alt lane) from
// authoritative single-lane coherent packets (SubIPComplete).
func (t *FlowCoherencyTable) ObserveInboundWithDual(
	symHash uint32,
	laneID int,
	pktBytes int,
	isSYN bool,
	isDual bool,
	now time.Time,
	lanes []*laneSlot,
) {
	t.observeInboundInternal(symHash, laneID, pktBytes, isSYN, isDual, now, lanes, legacyView(lanes))
}

func (t *FlowCoherencyTable) observeInboundInternal(
	symHash uint32,
	laneID int,
	pktBytes int,
	isSYN bool,
	isDual bool,
	now time.Time,
	lanes []*laneSlot,
	view RouteView,
) {
	if len(lanes) <= 1 || laneID < 0 || laneID >= len(lanes) || !view.contains(lanes[laneID]) {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if isSYN {
		// Distinguish inbound SYN-ACK replying to our own active outbound SYN from
		// a brand-new inbound SYN: preserve existing.txBytes so client/server
		// graduation counters stay aligned (avoiding 40-60B lag on client upload),
		// keep fromInboundSYN=false, and cap rxBytes at max(existing.rxBytes, pktBytes)
		// so retransmitted SYN-ACK cannot inflate rxBytes past peer's txBytes.
		if existing, _ := t.findLocked(symHash, now); existing != nil &&
			!existing.fromInboundSYN &&
			existing.txBytes > 0 &&
			!existing.finSeen &&
			existing.txBytes < t.maxBytes &&
			existing.rxBytes < t.maxBytes {
			existing.laneID = laneID
			if pktBytes > existing.rxBytes {
				existing.rxBytes = pktBytes
			}
			existing.lastSeen = now
			return
		}
		dst := t.allocLocked(symHash, now)
		*dst = flowPinEntry{
			valid:          true,
			symHash:        symHash,
			laneID:         laneID,
			txBytes:        0,
			rxBytes:        pktBytes,
			lastSeen:       now,
			fromInboundSYN: true,
			finSeen:        false,
		}
		return
	}

	entry, _ := t.findLocked(symHash, now)
	if entry == nil {
		return
	}
	entry.rxBytes += pktBytes
	entry.lastSeen = now
	// Align return-path lane with peer's authoritative non-dual coherent packets
	// while still in the handshake phase (resolves any SYN-ACK dual-send race so
	// ClientHello Seg 2 and ServerHello+Cert strictly share the exact same lane).
	// Defense-in-depth: once past initial handshake alignment (>4 KiB), never let
	// an inbound Express packet (e.g. a graduated peer's Express ACK) overwrite an
	// already-healthy Bulk pin onto Express.
	if !isDual && entry.txBytes < t.maxBytes && entry.rxBytes < t.maxBytes {
		allowLaneUpdate := true
		if view.expressID(laneID) && entry.laneID >= 0 && entry.laneID < len(lanes) && !view.expressID(entry.laneID) && view.contains(lanes[entry.laneID]) {
			if entry.txBytes > 4096 || entry.rxBytes > 4096 {
				allowLaneUpdate = false
			}
		}
		if allowLaneUpdate {
			entry.laneID = laneID
			entry.fromInboundSYN = false
		}
	}
}

// GraduatedBulkLane returns the previously pinned Bulk lane for a
// graduated flow if it is still healthy, avoiding any mid-flow lane jump when
// crossing HandshakeCoherentBytes. Returns nil if the flow was pinned to Express,
// has no entry, or the lane is unhealthy.
func (t *FlowCoherencyTable) GraduatedBulkLane(symHash uint32, now time.Time, lanes []*laneSlot) *laneSlot {
	return t.graduatedBulkLane(symHash, now, lanes, legacyView(lanes))
}
func (t *FlowCoherencyTable) graduatedBulkLane(symHash uint32, now time.Time, lanes []*laneSlot, view RouteView) *laneSlot {
	if len(lanes) <= 1 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findLocked(symHash, now)
	if entry == nil || view.expressID(entry.laneID) || entry.laneID < 0 || entry.laneID >= len(lanes) {
		return nil
	}
	if !view.contains(lanes[entry.laneID]) {
		return nil
	}
	entry.lastSeen = now
	return lanes[entry.laneID]
}

type scoredLane struct {
	slot  *laneSlot
	score float64
}

// selectBestCoherentLane selects the best healthy RTT-aware lane for a new
// coherent flow:
//   - Strongly prefers LaneHealthy over LaneDegraded (falls back to LaneDegraded
//     only when zero LaneHealthy exist).
//   - Uses smoothed RTT, weighted jitter, and the larger of cached P95
//     and actual oldest wait. Unmeasured lanes use min RTT + 40ms.
//   - Prefers Bulk within 20ms of the best candidate.
//   - Among eligible candidates within +15ms of the best eligible score, picks
//     deterministically via symHash % len(fastTier).
func selectBestCoherentLane(lanes []*laneSlot, symHash uint32) *laneSlot {
	return scoredChoice(lanes, nil, symHash)
}
func scoredChoice(lanes []*laneSlot, exclude *laneSlot, symHash uint32) *laneSlot {
	if len(lanes) == 0 {
		return nil
	}

	var healthy []*laneSlot
	var degraded []*laneSlot
	for _, s := range lanes {
		if s == nil || s == exclude || !s.isHealthyForSend() {
			continue
		}
		if s.health.State() == LaneHealthy {
			healthy = append(healthy, s)
		} else {
			degraded = append(degraded, s)
		}
	}

	pool := healthy
	if len(pool) == 0 {
		pool = degraded
	}
	if len(pool) == 0 {
		return nil
	}

	minKnownRTT := math.Inf(1)
	hasAnyRTT := false
	for _, s := range pool {
		if s.health.HasRTT() {
			ms := float64(s.health.RTT()) / float64(time.Millisecond)
			if ms < minKnownRTT {
				minKnownRTT = ms
			}
			hasAnyRTT = true
		}
	}

	unmeasuredMs := coherentFallbackUnmeasMs
	if hasAnyRTT {
		unmeasuredMs = minKnownRTT + coherentUnmeasuredPenaltyMs
	}

	scored := make([]scoredLane, 0, len(pool))
	globalBest := math.Inf(1)
	bestBulk := math.Inf(1)
	hasBulk := false

	for _, s := range pool {
		sc := s.health.networkScoreMs(unmeasuredMs) + max(s.health.SojournP95Ms(), s.queue.Load().oldestWaitMs(time.Now()))
		scored = append(scored, scoredLane{slot: s, score: sc})
		if sc < globalBest {
			globalBest = sc
		}
		if s.isBulkForSend() {
			hasBulk = true
			if sc < bestBulk {
				bestBulk = sc
			}
		}
	}

	useBulkOnly := hasBulk && bestBulk <= globalBest+coherentBulkPreferMarginMs
	bestEligible := globalBest
	if useBulkOnly {
		bestEligible = bestBulk
	}

	fastTier := make([]*laneSlot, 0, len(scored))
	threshold := bestEligible + coherentFastTierMarginMs
	for _, item := range scored {
		if useBulkOnly && !item.slot.isBulkForSend() {
			continue
		}
		if item.score <= threshold {
			fastTier = append(fastTier, item.slot)
		}
	}
	if len(fastTier) == 0 {
		return pool[0]
	}
	return fastTier[symHash%uint32(len(fastTier))]
}
