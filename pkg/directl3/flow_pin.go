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

// FlowKey is an exact directional IPv4 5-tuple used to eliminate 32-bit hash
// collision ambiguity for graduated bulk flow pinning, migration, and DRR queuing.
type FlowKey struct {
	SrcIP   [4]byte
	DstIP   [4]byte
	SrcPort uint16
	DstPort uint16
	Proto   uint8
}

// FlowKeyFromMeta extracts an exact directional IPv4 FlowKey from PacketMeta.
// Returns (FlowKey{}, false) for non-IPv4 or fragmented packets.
func FlowKeyFromMeta(m PacketMeta) (FlowKey, bool) {
	if m.Version != 4 || m.Fragmented {
		return FlowKey{}, false
	}
	return FlowKey{
		SrcIP:   m.SrcIP,
		DstIP:   m.DstIP,
		SrcPort: m.SrcPort,
		DstPort: m.DstPort,
		Proto:   m.Proto,
	}, true
}

// IsZero reports whether k is the unset zero FlowKey.
func (k FlowKey) IsZero() bool {
	return k == (FlowKey{})
}

// Canonical returns the direction-invariant canonical 5-tuple by ordering
// (SrcIP, SrcPort) <= (DstIP, DstPort) lexicographically.
func (k FlowKey) Canonical() FlowKey {
	return CanonicalFlowKey(k)
}

// CanonicalFlowKey returns the direction-invariant canonical 5-tuple of k.
func CanonicalFlowKey(k FlowKey) FlowKey {
	if k.IsZero() {
		return k
	}
	swap := false
	for i := 0; i < 4; i++ {
		if k.SrcIP[i] != k.DstIP[i] {
			swap = k.SrcIP[i] > k.DstIP[i]
			break
		}
		if i == 3 && k.SrcPort > k.DstPort {
			swap = true
		}
	}
	if swap {
		return FlowKey{
			SrcIP:   k.DstIP,
			DstIP:   k.SrcIP,
			SrcPort: k.DstPort,
			DstPort: k.SrcPort,
			Proto:   k.Proto,
		}
	}
	return k
}

// Reverse returns the opposite-direction FlowKey.
func (k FlowKey) Reverse() FlowKey {
	return FlowKey{
		SrcIP:   k.DstIP,
		DstIP:   k.SrcIP,
		SrcPort: k.DstPort,
		DstPort: k.SrcPort,
		Proto:   k.Proto,
	}
}

// Hash returns the directional 32-bit FNV-1a hash of k.
func (k FlowKey) Hash() uint32 {
	return fnv1a5TupleV4(k.SrcIP, k.DstIP, k.Proto, k.SrcPort, k.DstPort)
}

// SymHash returns the direction-invariant canonical 32-bit FNV-1a hash of k.
func (k FlowKey) SymHash() uint32 {
	return symFnv1a5TupleV4(k.SrcIP, k.DstIP, k.Proto, k.SrcPort, k.DstPort)
}

// FlowPinSnapshot exposes a read-only point-in-time view of a flow's handshake
// and graduated bulk pin state for diagnostics and Wave 2 scheduler integration.
type FlowPinSnapshot struct {
	HandshakeLaneID int
	BulkLaneID      int
	Graduated       bool
	TxBytes         int
	RxBytes         int
	LastSeen        time.Time
	LastDataTx      time.Time
	LastMigration   time.Time
	MigrationCount  uint16
	BulkOwnerKey    FlowKey
	FinSeen         bool
}

type flowPinEntry struct {
	valid          bool
	symHash        uint32
	symKey         FlowKey // canonical symmetric 5-tuple when known (zero for legacy hash-only callers)
	laneID         int     // handshake coherency lane (24 KiB / 8s)
	bulkLaneID     int     // graduated bulk lane (-1 when unset)
	graduated      bool
	txBytes        int
	rxBytes        int
	lastSeen       time.Time
	lastDataTx     time.Time
	lastMigration  time.Time
	migrationCount uint16
	bulkOwnerKey   FlowKey // exact directional 5-tuple owning bulkLaneID
	fromInboundSYN bool
	finSeen        bool
}

// FlowCoherencyTable maintains bounded (4096-slot, 4-way set-associative)
// bidirectional TCP handshake-phase lane pinning, RTT-aware lane selection,
// and separated graduated bulk-lane ownership with exact 5-tuple disambiguation.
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

func (t *FlowCoherencyTable) isGraduatedLocked(e *flowPinEntry) bool {
	return e.graduated || e.txBytes >= t.maxBytes || e.rxBytes >= t.maxBytes
}

func normalizeSymHash(key FlowKey, symHash uint32) uint32 {
	if symHash == 0 && !key.IsZero() {
		return key.SymHash()
	}
	return symHash
}

func (t *FlowCoherencyTable) findLocked(symHash uint32, now time.Time) (*flowPinEntry, int) {
	return t.findKeyLocked(FlowKey{}, symHash, now)
}

func (t *FlowCoherencyTable) findKeyLocked(key FlowKey, symHash uint32, now time.Time) (*flowPinEntry, int) {
	symHash = normalizeSymHash(key, symHash)
	canon := key.Canonical()
	setIdx := symHash & (flowCoherencyNumSets - 1)
	bucket := &t.sets[setIdx]

	var legacyMatch *flowPinEntry
	legacyIdx := -1

	for i := range bucket {
		if !bucket[i].valid {
			continue
		}
		if t.isExpiredLocked(&bucket[i], now) {
			bucket[i] = flowPinEntry{}
			continue
		}
		if bucket[i].symHash != symHash {
			continue
		}
		if canon.IsZero() {
			return &bucket[i], i
		}
		if !bucket[i].symKey.IsZero() {
			if bucket[i].symKey == canon {
				return &bucket[i], i
			}
			// Different canonical 5-tuple colliding on the same 32-bit symHash: skip.
			continue
		}
		if legacyMatch == nil {
			legacyMatch = &bucket[i]
			legacyIdx = i
		}
	}
	if legacyMatch != nil {
		return legacyMatch, legacyIdx
	}
	return nil, -1
}

func (t *FlowCoherencyTable) allocLocked(symHash uint32, now time.Time) *flowPinEntry {
	return t.allocKeyLocked(FlowKey{}, symHash, now)
}

func (t *FlowCoherencyTable) allocKeyLocked(key FlowKey, symHash uint32, now time.Time) *flowPinEntry {
	symHash = normalizeSymHash(key, symHash)
	canon := key.Canonical()
	setIdx := symHash & (flowCoherencyNumSets - 1)
	bucket := &t.sets[setIdx]

	oldestIdx := 0
	var oldestTime time.Time
	emptyIdx := -1
	legacyIdx := -1

	for i := range bucket {
		if t.isExpiredLocked(&bucket[i], now) {
			bucket[i] = flowPinEntry{}
			if emptyIdx < 0 {
				emptyIdx = i
			}
			continue
		}
		if bucket[i].symHash == symHash {
			if canon.IsZero() {
				return &bucket[i]
			}
			if !bucket[i].symKey.IsZero() {
				if bucket[i].symKey == canon {
					return &bucket[i]
				}
			} else if legacyIdx < 0 {
				legacyIdx = i
			}
		}
		if oldestTime.IsZero() || bucket[i].lastSeen.Before(oldestTime) {
			oldestTime = bucket[i].lastSeen
			oldestIdx = i
		}
	}
	if legacyIdx >= 0 {
		return &bucket[legacyIdx]
	}
	if emptyIdx >= 0 {
		return &bucket[emptyIdx]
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
	return t.pickOrPinKey(FlowKey{}, symHash, pktBytes, isSYN, isFINRST, false, now, lanes, legacyView(lanes))
}

// PickOrPinKey is the exact-5-tuple-aware counterpart of PickOrPin.
func (t *FlowCoherencyTable) PickOrPinKey(
	key FlowKey,
	symHash uint32,
	pktBytes int,
	isSYN bool,
	isFINRST bool,
	now time.Time,
	lanes []*laneSlot,
) (slot *laneSlot, inHandshake bool) {
	return t.pickOrPinKey(key, symHash, pktBytes, isSYN, isFINRST, false, now, lanes, legacyView(lanes))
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
	return t.pickOrPinKey(FlowKey{}, symHash, pktBytes, isSYN, isFINRST, false, now, lanes, view)
}

func (t *FlowCoherencyTable) maybeGraduateLocked(entry *flowPinEntry, key FlowKey, now time.Time, lanes []*laneSlot, view RouteView, outbound bool) {
	if !t.isGraduatedLocked(entry) {
		return
	}
	entry.graduated = true
	if entry.bulkLaneID < 0 && entry.laneID >= 0 && entry.laneID < len(lanes) && !view.expressID(entry.laneID) {
		entry.bulkLaneID = entry.laneID
		if outbound && !now.IsZero() {
			entry.lastDataTx = now
		}
		if outbound && !key.IsZero() && entry.bulkOwnerKey.IsZero() {
			entry.bulkOwnerKey = key
		}
	}
}

func (t *FlowCoherencyTable) pickOrPinKey(
	key FlowKey,
	symHash uint32,
	pktBytes int,
	isSYN bool,
	isFINRST bool,
	isRSTOnly bool,
	now time.Time,
	lanes []*laneSlot,
	view RouteView,
) (slot *laneSlot, inHandshake bool) {
	if len(lanes) <= 1 {
		return nil, false
	}
	symHash = normalizeSymHash(key, symHash)

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findKeyLocked(key, symHash, now)

	// FIN/RST: keep FIN ordered behind the flow's active lane (graduated bulkLaneID
	// when set and still in RouteView, otherwise the handshake laneID), and shorten
	// entry lifetime. For graduated pure RST, allow fast-path Express handling.
	if isFINRST {
		if entry != nil {
			entry.finSeen = true
			entry.lastSeen = now
			if isRSTOnly && t.isGraduatedLocked(entry) {
				return nil, false
			}
			if entry.bulkLaneID >= 0 && entry.bulkLaneID < len(lanes) && view.contains(lanes[entry.bulkLaneID]) {
				if key.IsZero() || entry.bulkOwnerKey.IsZero() || entry.bulkOwnerKey == key {
					return lanes[entry.bulkLaneID], true
				}
			}
			if entry.laneID >= 0 && entry.laneID < len(lanes) && view.contains(lanes[entry.laneID]) {
				return lanes[entry.laneID], true
			}
		}
		return nil, false
	}

	// Active non-expired entry:
	if entry != nil && !isSYN {
		if !key.IsZero() && entry.symKey.IsZero() {
			entry.symKey = key.Canonical()
		}
		if t.isGraduatedLocked(entry) {
			// Flow has graduated to bulk streaming.
			t.maybeGraduateLocked(entry, key, now, lanes, view, true)
			return nil, false
		}
		if entry.laneID >= 0 && entry.laneID < len(lanes) && view.contains(lanes[entry.laneID]) {
			entry.txBytes += pktBytes
			entry.lastSeen = now
			entry.lastDataTx = now
			t.maybeGraduateLocked(entry, key, now, lanes, view, true)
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
		entry.lastDataTx = now
		t.maybeGraduateLocked(entry, key, now, lanes, view, true)
		return chosen, true
	}

	// Server responding with SYN-ACK right after ObserveInbound pinned the winning
	// client SYN lane: honor the inbound-pinned lane instead of re-selecting!
	if entry != nil && isSYN && entry.fromInboundSYN && entry.txBytes == 0 {
		if !key.IsZero() && entry.symKey.IsZero() {
			entry.symKey = key.Canonical()
		}
		if entry.laneID >= 0 && entry.laneID < len(lanes) && view.contains(lanes[entry.laneID]) {
			entry.fromInboundSYN = false
			entry.txBytes = pktBytes
			entry.lastSeen = now
			entry.lastDataTx = now
			t.maybeGraduateLocked(entry, key, now, lanes, view, true)
			return lanes[entry.laneID], true
		}
	}

	// Fresh SYN or no active entry: select the best healthy RTT-aware lane.
	chosen := selectBestCoherentLane(view.Eligible, symHash)
	if chosen == nil {
		return nil, false
	}
	dst := t.allocKeyLocked(key, symHash, now)
	*dst = flowPinEntry{
		valid:          true,
		symHash:        symHash,
		symKey:         key.Canonical(),
		laneID:         chosen.id,
		bulkLaneID:     -1,
		graduated:      false,
		txBytes:        pktBytes,
		rxBytes:        0,
		lastSeen:       now,
		lastDataTx:     now,
		fromInboundSYN: false,
		finSeen:        false,
	}
	t.maybeGraduateLocked(dst, key, now, lanes, view, true)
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
	t.observeInboundKey(FlowKey{}, symHash, laneID, pktBytes, isSYN, false, now, lanes, legacyView(lanes))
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
	t.observeInboundKey(FlowKey{}, symHash, laneID, pktBytes, isSYN, isDual, now, lanes, legacyView(lanes))
}

// ObserveInboundKey is the exact-5-tuple-aware counterpart of ObserveInboundWithDual.
func (t *FlowCoherencyTable) ObserveInboundKey(
	key FlowKey,
	symHash uint32,
	laneID int,
	pktBytes int,
	isSYN bool,
	isDual bool,
	now time.Time,
	lanes []*laneSlot,
) {
	t.observeInboundKey(key, symHash, laneID, pktBytes, isSYN, isDual, now, lanes, legacyView(lanes))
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
	t.observeInboundKey(FlowKey{}, symHash, laneID, pktBytes, isSYN, isDual, now, lanes, view)
}

func (t *FlowCoherencyTable) observeInboundKey(
	key FlowKey,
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
	symHash = normalizeSymHash(key, symHash)

	t.mu.Lock()
	defer t.mu.Unlock()

	if isSYN {
		// Distinguish inbound SYN-ACK replying to our own active outbound SYN from
		// a brand-new inbound SYN: preserve existing.txBytes so client/server
		// graduation counters stay aligned (avoiding 40-60B lag on client upload),
		// keep fromInboundSYN=false, and cap rxBytes at max(existing.rxBytes, pktBytes)
		// so retransmitted SYN-ACK cannot inflate rxBytes past peer's txBytes.
		if existing, _ := t.findKeyLocked(key, symHash, now); existing != nil &&
			!existing.fromInboundSYN &&
			existing.txBytes > 0 &&
			!existing.finSeen &&
			!t.isGraduatedLocked(existing) {
			if !key.IsZero() && existing.symKey.IsZero() {
				existing.symKey = key.Canonical()
			}
			existing.laneID = laneID
			if pktBytes > existing.rxBytes {
				existing.rxBytes = pktBytes
			}
			existing.lastSeen = now
			t.maybeGraduateLocked(existing, FlowKey{}, now, lanes, view, false)
			return
		}
		dst := t.allocKeyLocked(key, symHash, now)
		*dst = flowPinEntry{
			valid:          true,
			symHash:        symHash,
			symKey:         key.Canonical(),
			laneID:         laneID,
			bulkLaneID:     -1,
			graduated:      false,
			txBytes:        0,
			rxBytes:        pktBytes,
			lastSeen:       now,
			fromInboundSYN: true,
			finSeen:        false,
		}
		t.maybeGraduateLocked(dst, FlowKey{}, now, lanes, view, false)
		return
	}

	entry, _ := t.findKeyLocked(key, symHash, now)
	if entry == nil {
		return
	}
	if !key.IsZero() && entry.symKey.IsZero() {
		entry.symKey = key.Canonical()
	}
	entry.rxBytes += pktBytes
	entry.lastSeen = now

	// Once graduated (or bulkLaneID already assigned), reverse-direction inbound
	// packets (including pure ACKs on Express or another lane) MUST NEVER overwrite
	// bulkLaneID, bulkOwnerKey, or handshake laneID.
	if t.isGraduatedLocked(entry) || entry.bulkLaneID >= 0 {
		t.maybeGraduateLocked(entry, FlowKey{}, now, lanes, view, false)
		return
	}

	// Align return-path lane with peer's authoritative non-dual coherent packets
	// while still in the handshake phase (resolves any SYN-ACK dual-send race so
	// ClientHello Seg 2 and ServerHello+Cert strictly share the exact same lane).
	// Defense-in-depth: once past initial handshake alignment (>4 KiB), never let
	// an inbound Express packet (e.g. a graduated peer's Express ACK) overwrite an
	// already-healthy Bulk pin onto Express.
	if !isDual {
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
	return t.graduatedBulkLaneKey(FlowKey{}, symHash, now, lanes, legacyView(lanes))
}

// GraduatedBulkLaneKey is the exact-5-tuple-aware counterpart of GraduatedBulkLane.
func (t *FlowCoherencyTable) GraduatedBulkLaneKey(key FlowKey, symHash uint32, now time.Time, lanes []*laneSlot) *laneSlot {
	return t.graduatedBulkLaneKey(key, symHash, now, lanes, legacyView(lanes))
}

func (t *FlowCoherencyTable) graduatedBulkLane(symHash uint32, now time.Time, lanes []*laneSlot, view RouteView) *laneSlot {
	return t.graduatedBulkLaneKey(FlowKey{}, symHash, now, lanes, view)
}

func (t *FlowCoherencyTable) graduatedBulkLaneKey(key FlowKey, symHash uint32, now time.Time, lanes []*laneSlot, view RouteView) *laneSlot {
	if len(lanes) <= 1 {
		return nil
	}
	symHash = normalizeSymHash(key, symHash)

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findKeyLocked(key, symHash, now)
	if entry == nil {
		return nil
	}
	if !key.IsZero() && !entry.bulkOwnerKey.IsZero() && entry.bulkOwnerKey != key {
		return nil
	}
	if entry.bulkLaneID >= 0 {
		if view.expressID(entry.bulkLaneID) || entry.bulkLaneID >= len(lanes) || !view.contains(lanes[entry.bulkLaneID]) {
			return nil
		}
		if !key.IsZero() && entry.bulkOwnerKey.IsZero() {
			entry.bulkOwnerKey = key
		}
		entry.lastSeen = now
		entry.lastDataTx = now
		return lanes[entry.bulkLaneID]
	}

	// Bulk lane not yet separately assigned: inherit handshake lane if it is a
	// valid Bulk lane in the current RouteView.
	if entry.laneID < 0 || entry.laneID >= len(lanes) || view.expressID(entry.laneID) {
		return nil
	}
	if !view.contains(lanes[entry.laneID]) {
		return nil
	}
	entry.bulkLaneID = entry.laneID
	entry.graduated = true
	if !key.IsZero() {
		if entry.symKey.IsZero() {
			entry.symKey = key.Canonical()
		}
		if entry.bulkOwnerKey.IsZero() {
			entry.bulkOwnerKey = key
		}
	}
	entry.lastSeen = now
	entry.lastDataTx = now
	return lanes[entry.bulkLaneID]
}

// bindGraduatedBulk records the selected Bulk lane on an already-graduated flow
// whose bulkLaneID was unset (e.g. graduated from Express) or whose prior bulk
// lane left RouteView, keeping subsequent data packets and FIN on that lane.
func (t *FlowCoherencyTable) bindGraduatedBulk(key FlowKey, symHash uint32, laneID int, now time.Time) bool {
	if laneID < 0 {
		return false
	}
	symHash = normalizeSymHash(key, symHash)

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findKeyLocked(key, symHash, now)
	if entry == nil || !t.isGraduatedLocked(entry) {
		return false
	}
	if !key.IsZero() && !entry.bulkOwnerKey.IsZero() && entry.bulkOwnerKey != key {
		return false
	}
	entry.graduated = true
	entry.bulkLaneID = laneID
	entry.lastSeen = now
	entry.lastDataTx = now
	if !key.IsZero() {
		if entry.symKey.IsZero() {
			entry.symKey = key.Canonical()
		}
		entry.bulkOwnerKey = key
	}
	return true
}

// RecordBulkTx records an outbound graduated bulk transmission on laneID and
// binds bulkLaneID if the graduated flow did not yet have one assigned.
func (t *FlowCoherencyTable) RecordBulkTx(key FlowKey, symHash uint32, laneID int, now time.Time) bool {
	return t.bindGraduatedBulk(key, symHash, laneID, now)
}

// MigrateBulk atomically moves an already-graduated flow from fromLane to toLane
// without altering its handshake laneID. It validates exact directional FlowKey
// ownership to prevent hash-collision hijacking and refuses non-graduated flows.
func (t *FlowCoherencyTable) MigrateBulk(key FlowKey, symHash uint32, fromLane, toLane int, now time.Time) bool {
	if toLane < 0 || fromLane == toLane {
		return false
	}
	symHash = normalizeSymHash(key, symHash)

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findKeyLocked(key, symHash, now)
	if entry == nil || !t.isGraduatedLocked(entry) {
		return false
	}
	if !key.IsZero() && !entry.bulkOwnerKey.IsZero() && entry.bulkOwnerKey != key {
		return false
	}
	cur := entry.bulkLaneID
	if cur < 0 {
		if fromLane >= 0 && entry.laneID != fromLane {
			return false
		}
	} else if cur != fromLane {
		return false
	}

	entry.graduated = true
	entry.bulkLaneID = toLane
	entry.lastMigration = now
	entry.lastSeen = now
	entry.migrationCount++
	if !key.IsZero() {
		if entry.symKey.IsZero() {
			entry.symKey = key.Canonical()
		}
		entry.bulkOwnerKey = key
	}
	return true
}

// LookupGraduated returns the active graduated bulk lane ID, last outbound bulk
// transmission timestamp, and last migration timestamp for the directional flow.
// Returns ok=false if the flow does not exist, has not graduated, has no bulk
// lane assigned yet, or does not match the directional bulkOwnerKey.
func (t *FlowCoherencyTable) LookupGraduated(key FlowKey, symHash uint32, now time.Time) (laneID int, lastDataTx, lastMigration time.Time, ok bool) {
	symHash = normalizeSymHash(key, symHash)

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findKeyLocked(key, symHash, now)
	if entry == nil || !t.isGraduatedLocked(entry) {
		return -1, time.Time{}, time.Time{}, false
	}
	if !key.IsZero() && !entry.bulkOwnerKey.IsZero() && entry.bulkOwnerKey != key {
		return -1, time.Time{}, time.Time{}, false
	}
	if entry.bulkLaneID < 0 {
		return -1, time.Time{}, time.Time{}, false
	}
	return entry.bulkLaneID, entry.lastDataTx, entry.lastMigration, true
}

// SnapshotFlow returns a diagnostic snapshot of the entry matching (key, symHash).
func (t *FlowCoherencyTable) SnapshotFlow(key FlowKey, symHash uint32, now time.Time) (FlowPinSnapshot, bool) {
	symHash = normalizeSymHash(key, symHash)

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, _ := t.findKeyLocked(key, symHash, now)
	if entry == nil {
		return FlowPinSnapshot{}, false
	}
	return FlowPinSnapshot{
		HandshakeLaneID: entry.laneID,
		BulkLaneID:      entry.bulkLaneID,
		Graduated:       t.isGraduatedLocked(entry),
		TxBytes:         entry.txBytes,
		RxBytes:         entry.rxBytes,
		LastSeen:        entry.lastSeen,
		LastDataTx:      entry.lastDataTx,
		LastMigration:   entry.lastMigration,
		MigrationCount:  entry.migrationCount,
		BulkOwnerKey:    entry.bulkOwnerKey,
		FinSeen:         entry.finSeen,
	}, true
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
