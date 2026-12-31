package directl3

import (
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// Dynamic outer MSS block alignment modes (Section A1.2).
	MSSAlignmentPreserveIP = "preserve-ip"
	MSSAlignmentUnifiedMTU = "unified-mtu"
	MSSAlignmentOff        = "off"

	// Per-block outer framing overheads (Section A1.1):
	//   reality-std: 2B length prefix + 5B TLS 1.3 record hdr + 1B inner type + 16B AEAD tag = 24 B.
	//   lowentropy:  2B encrypted length + 1B chunk flag + 16B ChaCha20-Poly1305 tag = 19 B.
	RealityStdOuterOverhead = 24
	LowEntropyOuterOverhead = 19

	// Hysteresis defaults for PathBlockBudget (Section A1.3).
	DefaultBudgetShrinkConfirmSamples = 2
	DefaultBudgetRaiseStableWindow    = 30 * time.Second
	MinAlignedBlockCap                = 256
)

// TransportOuterOverhead returns the exact outer framing overhead (in bytes)
// for a TFC-carrying transport and ok=true.
//
// For "connect-ip" (pure RFC 9484, bypasses TFC) or unknown transports, it
// returns (0, false) so callers never guess framing overhead.
func TransportOuterOverhead(transport string) (overhead int, ok bool) {
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "", FramerReality, TransportRealityStd:
		return RealityStdOuterOverhead, true
	case TransportLowEntropy:
		return LowEntropyOuterOverhead, true
	case TransportConnectIP:
		return 0, false
	default:
		return 0, false
	}
}

// NormalizeMSSAlignmentMode canonicalizes an alignment mode string.
// Empty defaults to MSSAlignmentPreserveIP.
func NormalizeMSSAlignmentMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", MSSAlignmentPreserveIP:
		return MSSAlignmentPreserveIP
	case MSSAlignmentUnifiedMTU:
		return MSSAlignmentUnifiedMTU
	case MSSAlignmentOff:
		return MSSAlignmentOff
	default:
		return MSSAlignmentOff
	}
}

// BlockBudget describes the active outer-MSS-aligned TFC quantization caps and
// buckets for a path and send direction (Section A1.1).
type BlockBudget struct {
	MSS                 int
	Overhead            int
	AlignedCap          int
	LegacyCap           int
	Buckets             []int
	Revision            uint32
	Mode                string // "preserve-ip", "unified-mtu", or "off"
	AlignmentUnverified bool
}

// Clone returns a deep copy of b with an independent Buckets slice.
func (b BlockBudget) Clone() BlockBudget {
	out := b
	if len(b.Buckets) > 0 {
		out.Buckets = make([]int, len(b.Buckets))
		copy(out.Buckets, b.Buckets)
	}
	return out
}

// EffectiveMaxCap returns the largest outer block size permitted by this budget.
func (b BlockBudget) EffectiveMaxCap() int {
	if b.LegacyCap > b.AlignedCap {
		return b.LegacyCap
	}
	return b.AlignedCap
}

// MaxAlignedIPPayload returns the maximum raw IP packet length that fits inside
// a single AlignedCap block as SubIPComplete (3B header).
func (b BlockBudget) MaxAlignedIPPayload() int {
	if b.AlignedCap <= SubEntryHeaderLen {
		return 0
	}
	return b.AlignedCap - SubEntryHeaderLen
}

// MaxSingleBlockIPPayload returns the maximum raw IP packet length that fits
// without AGGFRAG fragmentation under this budget.
func (b BlockBudget) MaxSingleBlockIPPayload() int {
	maxCap := b.EffectiveMaxCap()
	if maxCap <= SubEntryHeaderLen {
		return 0
	}
	return maxCap - SubEntryHeaderLen
}

// MaxDualIPPayload returns the maximum raw IP packet length that fits inside a
// single block as SubDualIP (3B sub-entry header + 2B dedup_id).
func (b BlockBudget) MaxDualIPPayload() int {
	maxCap := b.EffectiveMaxCap()
	const dualHdr = SubEntryHeaderLen + 2
	if maxCap <= dualHdr {
		return 0
	}
	return maxCap - dualHdr
}

// ShouldPreserveOversize reports whether an item of wireLen bytes should be
// emitted intact in LegacyCap rather than fragmented into AlignedCap.
func (b BlockBudget) ShouldPreserveOversize(wireLen int) bool {
	return b.Mode == MSSAlignmentPreserveIP &&
		b.LegacyCap > b.AlignedCap &&
		wireLen > b.AlignedCap &&
		wireLen <= b.LegacyCap
}

func (b BlockBudget) sameLayout(other BlockBudget) bool {
	return b.MSS == other.MSS &&
		b.Overhead == other.Overhead &&
		b.AlignedCap == other.AlignedCap &&
		b.LegacyCap == other.LegacyCap &&
		b.Mode == other.Mode &&
		b.AlignmentUnverified == other.AlignmentUnverified &&
		slices.Equal(b.Buckets, other.Buckets)
}

// ComputeBlockBudget derives a BlockBudget for the given transport, alignment
// mode, observed outer MSS, and configured TFC max_block / buckets.
//
// In "preserve-ip" mode with MSS=1368, transport="reality-std" (overhead=24) or
// "lowentropy" (overhead=19), and configuredCap=1424:
//   - AlignedCap = min(1424, mss-overhead) &^ 7 = 1344
//   - LegacyCap  = 1424
//   - Buckets    = [256, 512, 1024, 1344, 1424]
// so <=1341B IP packets align to 1344 while 1380B full IP packets stay intact
// in 1424 without triggering AGGFRAG 256B tail fragments.
func ComputeBlockBudget(transport, mode string, mss, configuredCap int, configuredBuckets []int) BlockBudget {
	normMode := NormalizeMSSAlignmentMode(mode)
	normTr := strings.ToLower(strings.TrimSpace(transport))

	if configuredCap <= 0 {
		if len(configuredBuckets) > 0 {
			configuredCap = configuredBuckets[len(configuredBuckets)-1]
		} else {
			configuredCap = DefaultTFCMaxBlock
		}
	}
	baseBuckets := normalizeConfiguredBuckets(configuredCap, configuredBuckets)

	// connect-ip carries raw IP over RFC 9484 and does not use TFC block quantization.
	if normTr == TransportConnectIP {
		return BlockBudget{
			MSS:                 max(0, mss),
			Overhead:            0,
			AlignedCap:          configuredCap,
			LegacyCap:           configuredCap,
			Buckets:             baseBuckets,
			Mode:                MSSAlignmentOff,
			AlignmentUnverified: false,
		}
	}

	if normMode == MSSAlignmentOff {
		overhead, _ := TransportOuterOverhead(normTr)
		return BlockBudget{
			MSS:                 max(0, mss),
			Overhead:            overhead,
			AlignedCap:          configuredCap,
			LegacyCap:           configuredCap,
			Buckets:             baseBuckets,
			Mode:                MSSAlignmentOff,
			AlignmentUnverified: false,
		}
	}

	overhead, ok := TransportOuterOverhead(normTr)
	if !ok {
		// Unverified transport overhead: preserve original config and flag unverified.
		return BlockBudget{
			MSS:                 max(0, mss),
			Overhead:            0,
			AlignedCap:          configuredCap,
			LegacyCap:           configuredCap,
			Buckets:             baseBuckets,
			Mode:                normMode,
			AlignmentUnverified: true,
		}
	}

	if mss <= 0 {
		return BlockBudget{
			MSS:                 0,
			Overhead:            overhead,
			AlignedCap:          configuredCap,
			LegacyCap:           configuredCap,
			Buckets:             baseBuckets,
			Mode:                normMode,
			AlignmentUnverified: true,
		}
	}

	avail := mss - overhead
	rawCap := configuredCap
	if avail < rawCap {
		rawCap = avail
	}
	aligned := rawCap &^ 7
	minFloor := MinAlignedBlockCap
	if configuredCap < minFloor {
		minFloor = configuredCap &^ 7
		if minFloor < 64 {
			minFloor = configuredCap
		}
	}
	if aligned < minFloor {
		aligned = minFloor
	}
	if aligned > configuredCap {
		aligned = configuredCap
	}

	legacyCap := aligned
	if normMode == MSSAlignmentPreserveIP && configuredCap > aligned {
		legacyCap = configuredCap
	}

	buckets := buildBudgetBuckets(baseBuckets, aligned, legacyCap)

	return BlockBudget{
		MSS:                 mss,
		Overhead:            overhead,
		AlignedCap:          aligned,
		LegacyCap:           legacyCap,
		Buckets:             buckets,
		Mode:                normMode,
		AlignmentUnverified: false,
	}
}

func normalizeConfiguredBuckets(configuredCap int, configuredBuckets []int) []int {
	if len(configuredBuckets) == 0 {
		if configuredCap == DefaultTFCMaxBlock {
			return DefaultStealthBuckets()
		}
		out := make([]int, 0, 4)
		for _, b := range []int{256, 512, 1024} {
			if b < configuredCap {
				out = append(out, b)
			}
		}
		out = append(out, configuredCap)
		return out
	}
	out := make([]int, 0, len(configuredBuckets)+1)
	for _, b := range configuredBuckets {
		if b >= 32 && b <= configuredCap {
			if len(out) == 0 || b > out[len(out)-1] {
				out = append(out, b)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, configuredCap)
	}
	return out
}

func buildBudgetBuckets(baseBuckets []int, alignedCap, legacyCap int) []int {
	out := make([]int, 0, len(baseBuckets)+2)
	for _, b := range baseBuckets {
		if b < alignedCap {
			if len(out) == 0 || b > out[len(out)-1] {
				out = append(out, b)
			}
		}
	}
	if len(out) == 0 || alignedCap > out[len(out)-1] {
		out = append(out, alignedCap)
	}
	if legacyCap > alignedCap && legacyCap > out[len(out)-1] {
		out = append(out, legacyCap)
	}
	return out
}

type laneMSSState struct {
	confirmedMSS       int
	hasConfirmed       bool
	pendingShrinkMSS   int
	pendingShrinkCount int
}

// PathBlockBudget maintains a hysteresis-protected BlockBudget for a single
// PathID and send direction using the minimum confirmed MSS across active lanes.
//
// Invariants (Section A1.3):
//   - Shrinks below the current budget require 2 consecutive confirming samples
//     from the same lane before lowering the path budget.
//   - Raises above the current budget require 30s of sustained stability before
//     increasing the path budget.
//   - Revision monotonically increments whenever the active budget changes.
type PathBlockBudget struct {
	mu sync.Mutex

	pathID            uint8
	transport         string
	mode              string
	configuredCap     int
	configuredBuckets []int

	shrinkConfirm int
	raiseStable   time.Duration

	lanes map[int]*laneMSSState

	current           BlockBudget
	pendingRaiseMSS   int
	pendingRaiseSince time.Time
}

// NewPathBlockBudget creates a PathBlockBudget initialized to the configured
// baseline budget (Revision 0) until valid lane MSS observations arrive.
func NewPathBlockBudget(pathID uint8, transport, mode string, configuredCap int, configuredBuckets []int) *PathBlockBudget {
	normMode := NormalizeMSSAlignmentMode(mode)
	if configuredCap <= 0 {
		if len(configuredBuckets) > 0 {
			configuredCap = configuredBuckets[len(configuredBuckets)-1]
		} else {
			configuredCap = DefaultTFCMaxBlock
		}
	}
	baseBuckets := normalizeConfiguredBuckets(configuredCap, configuredBuckets)
	initial := ComputeBlockBudget(transport, normMode, 0, configuredCap, baseBuckets)

	return &PathBlockBudget{
		pathID:            pathID,
		transport:         strings.ToLower(strings.TrimSpace(transport)),
		mode:              normMode,
		configuredCap:     configuredCap,
		configuredBuckets: baseBuckets,
		shrinkConfirm:     DefaultBudgetShrinkConfirmSamples,
		raiseStable:       DefaultBudgetRaiseStableWindow,
		lanes:             make(map[int]*laneMSSState),
		current:           initial,
	}
}

// PathID returns the path identifier owned by this budget tracker.
func (p *PathBlockBudget) PathID() uint8 {
	return p.pathID
}

// Current returns a deep copy of the currently active BlockBudget.
func (p *PathBlockBudget) Current() BlockBudget {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current.Clone()
}

// Reset clears all tracked lane MSS observations and hysteresis timers,
// returning to the unmeasured configured baseline while preserving Revision monotonicity.
func (p *PathBlockBudget) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()

	rev := p.current.Revision
	p.lanes = make(map[int]*laneMSSState)
	p.pendingRaiseMSS = 0
	p.pendingRaiseSince = time.Time{}
	p.current = ComputeBlockBudget(p.transport, p.mode, 0, p.configuredCap, p.configuredBuckets)
	p.current.Revision = rev
}

// RemoveLane drops a closed or replaced lane's MSS record and re-evaluates the
// path minimum. If removing the lane allows raising the budget, the 30s raise
// stability hysteresis begins at now.
func (p *PathBlockBudget) RemoveLane(laneID int, now time.Time) (BlockBudget, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if now.IsZero() {
		now = time.Now()
	}
	delete(p.lanes, laneID)
	return p.evaluateLocked(now)
}

// ObserveLaneMSS records an observed outer TCP MSS for laneID at time now and
// returns the active BlockBudget along with whether the active budget changed.
func (p *PathBlockBudget) ObserveLaneMSS(laneID int, mss int, now time.Time) (BlockBudget, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if mss <= 0 {
		return p.current.Clone(), false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if p.mode == MSSAlignmentOff || p.transport == TransportConnectIP {
		return p.current.Clone(), false
	}
	if _, ok := TransportOuterOverhead(p.transport); !ok {
		return p.current.Clone(), false
	}

	st, exists := p.lanes[laneID]
	if !exists {
		st = &laneMSSState{}
		p.lanes[laneID] = st
	}

	// Any raw observation at or below the currently active MSS breaks a pending
	// raise stability window.
	if p.current.MSS > 0 && mss <= p.current.MSS {
		p.pendingRaiseMSS = 0
		p.pendingRaiseSince = time.Time{}
	}

	cand := ComputeBlockBudget(p.transport, p.mode, mss, p.configuredCap, p.configuredBuckets)
	isShrinkBelowCurrent := (p.current.MSS == 0 && cand.AlignedCap < p.current.AlignedCap) ||
		(p.current.MSS > 0 && (mss < p.current.MSS || cand.AlignedCap < p.current.AlignedCap))

	if isShrinkBelowCurrent {
		// If this lane previously sat above p.current.MSS (an uncommitted raise),
		// clamp it back to p.current.MSS so the canceled raise does not immediately
		// restart while the deeper shrink awaits its 2-sample confirmation.
		if p.current.MSS > 0 && st.hasConfirmed && st.confirmedMSS > p.current.MSS {
			st.confirmedMSS = p.current.MSS
		}
		p.recordLaneShrinkLocked(st, mss)
	} else {
		// Equal to or above the current path budget: update lane state immediately
		// (clearing any pending shrink) and let evaluateLocked enforce the 30s
		// raise stability window if path-min rises above p.current.MSS.
		st.confirmedMSS = mss
		st.hasConfirmed = true
		st.pendingShrinkMSS = 0
		st.pendingShrinkCount = 0
	}

	return p.evaluateLocked(now)
}

func (p *PathBlockBudget) recordLaneShrinkLocked(st *laneMSSState, mss int) {
	if st.pendingShrinkCount == 0 {
		st.pendingShrinkMSS = mss
		st.pendingShrinkCount = 1
	} else {
		// Both samples are below the previous level; conservatively confirm the
		// larger of the two (guaranteed >= both samples) so a deeper single dip
		// still needs its own confirmation.
		if mss > st.pendingShrinkMSS {
			st.pendingShrinkMSS = mss
		}
		st.pendingShrinkCount++
	}

	if st.pendingShrinkCount >= p.shrinkConfirm {
		st.confirmedMSS = st.pendingShrinkMSS
		st.hasConfirmed = true
		st.pendingShrinkMSS = 0
		st.pendingShrinkCount = 0
	}
}

func (p *PathBlockBudget) evaluateLocked(now time.Time) (BlockBudget, bool) {
	pathMin := 0
	for _, st := range p.lanes {
		if !st.hasConfirmed || st.confirmedMSS <= 0 {
			continue
		}
		if pathMin == 0 || st.confirmedMSS < pathMin {
			pathMin = st.confirmedMSS
		}
	}
	if pathMin == 0 {
		return p.current.Clone(), false
	}

	cand := ComputeBlockBudget(p.transport, p.mode, pathMin, p.configuredCap, p.configuredBuckets)

	// First verified MSS initialization (no prior MSS locked in).
	if p.current.MSS == 0 {
		p.pendingRaiseMSS = 0
		p.pendingRaiseSince = time.Time{}
		if cand.sameLayout(p.current) {
			return p.current.Clone(), false
		}
		cand.Revision = p.current.Revision + 1
		p.current = cand
		return p.current.Clone(), true
	}

	// Confirmed shrink: apply immediately and cancel any pending raise.
	if cand.AlignedCap < p.current.AlignedCap || pathMin < p.current.MSS {
		p.pendingRaiseMSS = 0
		p.pendingRaiseSince = time.Time{}
		if cand.sameLayout(p.current) {
			return p.current.Clone(), false
		}
		cand.Revision = p.current.Revision + 1
		p.current = cand
		return p.current.Clone(), true
	}

	// Unchanged budget.
	if cand.AlignedCap == p.current.AlignedCap && pathMin == p.current.MSS {
		p.pendingRaiseMSS = 0
		p.pendingRaiseSince = time.Time{}
		return p.current.Clone(), false
	}

	// Potential raise (pathMin > current.MSS): enforce 30s stability hysteresis.
	if p.pendingRaiseSince.IsZero() {
		p.pendingRaiseSince = now
		p.pendingRaiseMSS = pathMin
		return p.current.Clone(), false
	}

	// Track the conservative minimum MSS observed during the stability window.
	if pathMin < p.pendingRaiseMSS {
		p.pendingRaiseMSS = pathMin
	}

	if now.Sub(p.pendingRaiseSince) < p.raiseStable {
		return p.current.Clone(), false
	}

	raised := ComputeBlockBudget(p.transport, p.mode, p.pendingRaiseMSS, p.configuredCap, p.configuredBuckets)
	p.pendingRaiseSince = time.Time{}
	p.pendingRaiseMSS = 0

	if raised.sameLayout(p.current) {
		return p.current.Clone(), false
	}
	raised.Revision = p.current.Revision + 1
	p.current = raised
	return p.current.Clone(), true
}
