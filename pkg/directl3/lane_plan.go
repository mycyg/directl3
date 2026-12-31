package directl3

import (
	"fmt"
	"math"
)

const (
	DefaultActiveExpressLanes = 1
	DefaultActiveBulkLanes    = 4
	DefaultHotExpressLanes    = 1
)

// LaneScalingConfig configures elastic steady-state lane connection targets
// driven by LanePlan (default 5+1+0+0 = 6 established sockets on Layout V2:
// 1 Express + 4 Bulk on ActivePath, 1 Express on the dynamic Hot Standby, and
// 0 steady-state sockets on all Cold Standbys).
type LaneScalingConfig struct {
	Enabled       bool `json:"enabled,omitempty"`
	ActiveExpress int  `json:"active_express,omitempty"`
	ActiveBulk    int  `json:"active_bulk,omitempty"`
	HotExpress    int  `json:"hot_express,omitempty"`
}

// DefaultLaneScalingConfig returns the DirectL3 v1.3 Phase 2 5+1+0+0 defaults.
// Enabled defaults to false for v1.2 compatibility until explicitly enabled or
// paired with LayoutVersionV2.
func DefaultLaneScalingConfig() LaneScalingConfig {
	return LaneScalingConfig{
		ActiveExpress: DefaultActiveExpressLanes,
		ActiveBulk:    DefaultActiveBulkLanes,
		HotExpress:    DefaultHotExpressLanes,
	}
}

// NormalizeAndValidate fills missing defaults and validates lane_scaling bounds.
func (c *LaneScalingConfig) NormalizeAndValidate() error {
	if c.ActiveExpress < 0 || c.ActiveExpress > 1 {
		return fmt.Errorf("lane_scaling.active_express %d out of range [0..1]", c.ActiveExpress)
	}
	if c.ActiveBulk < 0 || c.ActiveBulk > MaxLanesPerPath-1 {
		return fmt.Errorf("lane_scaling.active_bulk %d out of range [0..%d]", c.ActiveBulk, MaxLanesPerPath-1)
	}
	if c.HotExpress < 0 || c.HotExpress > 1 {
		return fmt.Errorf("lane_scaling.hot_express %d out of range [0..1]", c.HotExpress)
	}
	if c.ActiveExpress == 0 {
		c.ActiveExpress = DefaultActiveExpressLanes
	}
	if c.ActiveBulk == 0 {
		c.ActiveBulk = DefaultActiveBulkLanes
	}
	if c.HotExpress == 0 {
		c.HotExpress = DefaultHotExpressLanes
	}
	return nil
}

// LanePlan describes which logical slots should remain open in steady state
// (Desired) versus temporarily open for Cold Standby probing or pre-switch
// soft warmup (ProbeDesired).
type LanePlan struct {
	ActivePathID       uint8
	HotPathID          uint8
	ActiveBulkTarget   int
	Desired            [MaxLayoutLanesV13]bool
	ProbeDesired       [MaxLayoutLanesV13]bool
	TotalSteadyDesired int
}

// ShouldBeOpen reports whether slotID is desired by either steady-state
// allocation or active candidate probing/warmup.
func (p LanePlan) ShouldBeOpen(slotID int) bool {
	return slotID >= 0 && slotID < MaxLayoutLanesV13 && (p.Desired[slotID] || p.ProbeDesired[slotID])
}

// IsSteadyDesired reports whether slotID belongs to the steady-state budget.
func (p LanePlan) IsSteadyDesired(slotID int) bool {
	return slotID >= 0 && slotID < MaxLayoutLanesV13 && p.Desired[slotID]
}

// IsProbeDesired reports whether slotID is open solely for probing/warmup.
func (p LanePlan) IsProbeDesired(slotID int) bool {
	return slotID >= 0 && slotID < MaxLayoutLanesV13 && p.ProbeDesired[slotID] && !p.Desired[slotID]
}

// TotalDesired returns the total number of slots open across steady state and
// active probing/warmup.
func (p LanePlan) TotalDesired() int {
	n := 0
	for i := 0; i < MaxLayoutLanesV13; i++ {
		if p.Desired[i] || p.ProbeDesired[i] {
			n++
		}
	}
	return n
}

// MarkPreSwitchWarmup marks a non-active candidate path's Express slot and,
// when includeFirstBulk is true, its first Bulk slot in ProbeDesired so a
// planned soft switch can pre-validate the target before committing CtrlPathState.
// Steady-state Desired slots and TotalSteadyDesired are never modified.
func (p *LanePlan) MarkPreSwitchWarmup(layout *PathLayout, targetPathID uint8, includeFirstBulk bool) bool {
	if p == nil || layout == nil || targetPathID == 0 || targetPathID == p.ActivePathID {
		return false
	}
	expID, ok := layout.PathExpressSlotID(targetPathID)
	if !ok || expID < 0 || expID >= MaxLayoutLanesV13 {
		return false
	}
	marked := false
	if !p.Desired[expID] {
		p.ProbeDesired[expID] = true
		marked = true
	}
	if includeFirstBulk {
		if bulks := layout.PathBulkSlotIDs(targetPathID); len(bulks) > 0 {
			bID := bulks[0]
			if bID >= 0 && bID < MaxLayoutLanesV13 && !p.Desired[bID] {
				p.ProbeDesired[bID] = true
				marked = true
			}
		}
	}
	return marked
}

// HotCandidateScore captures runtime health and cost evidence for a non-active
// standby path when dynamically selecting the sole Hot Standby.
type HotCandidateScore struct {
	State            PathQualityState
	Cost             float64
	HasCost          bool
	Verified         bool
	CurrentHot       bool
	TopologyConflict bool
	Failed           bool
}

// HotCandidateScoreFromQuality translates a PathQuality snapshot into a
// HotCandidateScore for SelectBestHotStandby.
func HotCandidateScoreFromQuality(q PathQuality, refRateBps float64, currentHot, failed bool) HotCandidateScore {
	hasCost := q.State != PathUnknown && (q.SRTT > 0 || q.Retrans10s > 0 || q.QueueP95 > 0 ||
		q.Blackholes60s > 0 || q.Reconnects60s > 0 || q.LatePongs60s > 0 || q.DeliveryBps > 0 || q.GoodputBps > 0)
	var cost float64
	if hasCost {
		cost = PathCost(q, refRateBps)
	}
	return HotCandidateScore{
		State:            q.State,
		Cost:             cost,
		HasCost:          hasCost,
		Verified:         q.Verified,
		CurrentHot:       currentHot,
		TopologyConflict: q.TopologyConflict,
		Failed:           failed || q.ConsecutiveProbeFails > 0,
	}
}

func (s HotCandidateScore) healthTier() int {
	if s.Failed || s.State == PathUnavailable {
		return 5
	}
	switch s.State {
	case PathHealthy:
		return 0
	case PathRecovering:
		return 1
	case PathUnknown:
		return 2
	case PathSuspect:
		return 3
	case PathSoftDegraded:
		return 4
	default:
		return 2
	}
}

func (s HotCandidateScore) validCost() (float64, bool) {
	if !(s.HasCost || s.Cost > 0) {
		return 0, false
	}
	if math.IsNaN(s.Cost) || math.IsInf(s.Cost, 0) || s.Cost < 0 {
		return 0, false
	}
	return s.Cost, true
}

func effectiveEntryPriority(priority int) int {
	if priority <= 0 {
		return math.MaxInt
	}
	return priority
}

// SelectBestHotStandby dynamically selects the single healthiest/lowest-cost
// non-active standby path from entries so the remaining non-active paths can
// reclaim to Cold (0 sockets).
//
// Ranking order (best first):
//  1. Exclude activePathID, path 0, and any candidate with TopologyConflict.
//  2. Health tier: Healthy > Recovering > Unknown > Suspect > SoftDegraded > Failed/Unavailable.
//  3. Within the same tier, lower measured Cost wins (measured beats unmeasured).
//  4. Tie-breakers: Verified > CurrentHot > configured StandbyHot > lower Priority > lower PathID.
func SelectBestHotStandby(entries []EntryConfig, activePathID uint8, scores map[uint8]HotCandidateScore) uint8 {
	type rankedCandidate struct {
		pathID     uint8
		tier       int
		hasCost    bool
		cost       float64
		verified   bool
		currentHot bool
		configHot  bool
		priority   int
	}

	better := func(a, b rankedCandidate) bool {
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		if a.hasCost != b.hasCost {
			return a.hasCost
		}
		if a.hasCost && a.cost != b.cost {
			return a.cost < b.cost
		}
		if a.verified != b.verified {
			return a.verified
		}
		if a.currentHot != b.currentHot {
			return a.currentHot
		}
		if a.configHot != b.configHot {
			return a.configHot
		}
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		return a.pathID < b.pathID
	}

	seen := make(map[uint8]bool, len(entries))
	var (
		best    rankedCandidate
		hasBest bool
	)
	for _, entry := range entries {
		pid := entry.PathID
		if pid == 0 || pid == activePathID || seen[pid] {
			continue
		}
		seen[pid] = true

		var sc HotCandidateScore
		if scores != nil {
			sc = scores[pid]
		}
		if sc.TopologyConflict {
			continue
		}
		cost, hasCost := sc.validCost()
		cand := rankedCandidate{
			pathID:     pid,
			tier:       sc.healthTier(),
			hasCost:    hasCost,
			cost:       cost,
			verified:   sc.Verified,
			currentHot: sc.CurrentHot,
			configHot:  entry.StandbyMode == StandbyHot,
			priority:   effectiveEntryPriority(entry.Priority),
		}
		if !hasBest || better(cand, best) {
			best = cand
			hasBest = true
		}
	}
	if !hasBest {
		return 0
	}
	return best.pathID
}

// ComputeLanePlan computes the steady-state Desired slot mask and temporary
// Cold-path ProbeDesired mask for the given layout, scaling targets, active
// path, dynamically selected hot standby, and probing paths.
//
// Invariants:
//   - ActivePathID receives its Express slot plus min(ActiveBulk, len(pathBulkSlots))
//     Bulk slots strictly within ActivePathID (never crossing PathID boundaries).
//   - HotPathID (when != 0 and != ActivePathID) receives ONLY its single Express slot.
//   - All other paths receive 0 steady-state Desired slots; if present in
//     probingPaths, only their Express slot is marked in ProbeDesired.
//   - On LayoutVersionV2 (20-slot 4-path) with default 1+4+1 scaling,
//     TotalSteadyDesired is exactly 6 (5 active + 1 hot + 0 cold).
func ComputeLanePlan(
	layout *PathLayout,
	entries []EntryConfig,
	scaling LaneScalingConfig,
	activePathID, hotPathID uint8,
	probingPaths map[uint8]bool,
) LanePlan {
	var plan LanePlan
	if layout == nil {
		return plan
	}

	activeExpress := scaling.ActiveExpress
	if activeExpress <= 0 {
		activeExpress = DefaultActiveExpressLanes
	}
	if activeExpress > 1 {
		activeExpress = 1
	}
	activeBulk := scaling.ActiveBulk
	if activeBulk <= 0 {
		activeBulk = DefaultActiveBulkLanes
	}
	if activeBulk > MaxLanesPerPath-1 {
		activeBulk = MaxLanesPerPath - 1
	}
	hotExpress := scaling.HotExpress
	if hotExpress <= 0 {
		hotExpress = DefaultHotExpressLanes
	}
	if hotExpress > 1 {
		hotExpress = 1
	}

	var configured map[uint8]bool
	if len(entries) > 0 {
		configured = make(map[uint8]bool, len(entries))
		for _, e := range entries {
			if e.PathID != 0 {
				configured[e.PathID] = true
			}
		}
	}
	pathAllowed := func(pid uint8) bool {
		if pid == 0 || len(layout.ByPath[pid]) == 0 {
			return false
		}
		if configured != nil && !configured[pid] {
			return false
		}
		return true
	}

	// 1. Active path: 1 Express + min(activeBulk, len(bulkSlots)) Bulk slots.
	if pathAllowed(activePathID) {
		plan.ActivePathID = activePathID
		if activeExpress > 0 {
			if expID, ok := layout.PathExpressSlotID(activePathID); ok && expID >= 0 && expID < MaxLayoutLanesV13 {
				plan.Desired[expID] = true
			}
		}
		bulks := layout.PathBulkSlotIDs(activePathID)
		targetBulk := min(activeBulk, len(bulks))
		plan.ActiveBulkTarget = targetBulk
		for i := 0; i < targetBulk; i++ {
			bID := bulks[i]
			if bID >= 0 && bID < MaxLayoutLanesV13 {
				plan.Desired[bID] = true
			}
		}
	}

	// 2. Dynamic Hot Standby: ONLY its single Express slot (when != 0 && != ActivePathID).
	if hotPathID != 0 && hotPathID != plan.ActivePathID && pathAllowed(hotPathID) {
		if hotExpress > 0 {
			if expID, ok := layout.PathExpressSlotID(hotPathID); ok && expID >= 0 && expID < MaxLayoutLanesV13 {
				plan.HotPathID = hotPathID
				plan.Desired[expID] = true
			}
		}
	}

	// 3. Cold Standby paths under active probing: ONLY their Express slot in ProbeDesired.
	for pid, probing := range probingPaths {
		if !probing || pid == plan.ActivePathID || pid == plan.HotPathID || !pathAllowed(pid) {
			continue
		}
		if expID, ok := layout.PathExpressSlotID(pid); ok && expID >= 0 && expID < MaxLayoutLanesV13 {
			if !plan.Desired[expID] {
				plan.ProbeDesired[expID] = true
			}
		}
	}

	for i := 0; i < MaxLayoutLanesV13; i++ {
		if plan.Desired[i] {
			plan.TotalSteadyDesired++
		}
	}
	return plan
}
