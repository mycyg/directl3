package directl3

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
)

func v12NineSlotLayout() []LaneSpec {
	return []LaneSpec{
		{ID: 0, PathID: 1, Role: RoleExpress},
		{ID: 1, PathID: 1, Role: RoleBulk},
		{ID: 2, PathID: 1, Role: RoleBulk},
		{ID: 3, PathID: 2, Role: RoleExpress},
		{ID: 4, PathID: 2, Role: RoleBulk},
		{ID: 5, PathID: 3, Role: RoleExpress},
		{ID: 6, PathID: 3, Role: RoleBulk},
		{ID: 7, PathID: 4, Role: RoleExpress},
		{ID: 8, PathID: 4, Role: RoleBulk},
	}
}

func v13FourEntries() []EntryConfig {
	return []EntryConfig{
		{Name: "HK", PathID: 1, Priority: 1, StandbyMode: StandbyPrimary, Addr: "203.0.113.11:443"},
		{Name: "JP", PathID: 2, Priority: 2, StandbyMode: StandbyHot, Addr: "203.0.113.12:8443"},
		{Name: "SG_Alt", PathID: 3, Priority: 3, StandbyMode: StandbyCold, Addr: "203.0.113.13:9443"},
		{Name: "Direct", PathID: 4, Priority: 4, StandbyMode: StandbyCold, Addr: "203.0.113.14:10443"},
	}
}

func TestV13P2ProtoLayoutV1AndV2DigestsAndValidation(t *testing.T) {
	// 1. V1 digest MUST remain byte-for-byte identical to v1.2 for NewPathLayout and version 0/1.
	v12Specs := []LaneSpec{
		{ID: 0, PathID: 1, Role: RoleExpress},
		{ID: 1, PathID: 1, Role: RoleBulk},
		{ID: 2, PathID: 1, Role: RoleBulk},
		{ID: 3, PathID: 2, Role: RoleExpress},
		{ID: 4, PathID: 2, Role: RoleBulk},
	}
	wantV1Digest := crc32.Checksum(
		[]byte{1, 5, 0, 1, 1, 1, 1, 2, 2, 1, 2, 3, 2, 1, 4, 2, 2},
		crc32.MakeTable(crc32.Castagnoli),
	)
	lV1, err := NewPathLayout(v12Specs)
	if err != nil {
		t.Fatalf("NewPathLayout failed: %v", err)
	}
	if lV1.Version != LayoutVersionV1 || lV1.Digest != wantV1Digest {
		t.Fatalf("V1 layout got version=%d digest=%08x, want version=1 digest=%08x", lV1.Version, lV1.Digest, wantV1Digest)
	}

	// Version 0 normalizes to V1 and matches exact digest.
	lV0, err := NewPathLayoutVersion(0, v12Specs)
	if err != nil || lV0.Version != LayoutVersionV1 || lV0.Digest != wantV1Digest {
		t.Fatalf("version 0 mismatch: layout=%+v err=%v", lV0, err)
	}

	// V1 allows 16 lanes, rejects 0 and 17.
	sixteen := make([]LaneSpec, 16)
	for i := 0; i < 16; i++ {
		p := uint8(i/4 + 1)
		role := RoleBulk
		if i%4 == 0 {
			role = RoleExpress
		}
		sixteen[i] = LaneSpec{ID: uint8(i), PathID: p, Role: role}
	}
	if l16, err := NewPathLayout(sixteen); err != nil || len(l16.Lanes) != 16 {
		t.Fatalf("V1 16-lane failed: layout=%+v err=%v", l16, err)
	}
	seventeen := append(append([]LaneSpec(nil), sixteen...), LaneSpec{ID: 16, PathID: 1, Role: RoleBulk})
	if _, err := NewPathLayout(seventeen); err == nil {
		t.Fatal("V1 accepted 17 lanes")
	}
	if _, err := NewPathLayout(nil); err == nil {
		t.Fatal("V1 accepted 0 lanes")
	}

	// 2. Domain separation: identical specs MUST produce distinct digests between V1 and V2.
	for _, tc := range []struct {
		name  string
		specs []LaneSpec
	}{
		{"5-slot", v12Specs},
		{"9-slot", v12NineSlotLayout()},
	} {
		a, err := NewPathLayoutVersion(LayoutVersionV1, tc.specs)
		if err != nil {
			t.Fatalf("%s v1 err: %v", tc.name, err)
		}
		b, err := NewPathLayoutVersion(LayoutVersionV2, tc.specs)
		if err != nil {
			t.Fatalf("%s v2 err: %v", tc.name, err)
		}
		if b.Version != LayoutVersionV2 {
			t.Fatalf("%s v2 version = %d, want 2", tc.name, b.Version)
		}
		if a.Digest == b.Digest {
			t.Fatalf("%s digest collision between V1 and V2: %08x", tc.name, a.Digest)
		}
	}

	// 3. Canonical V2 20-slot 4-path layout + order-independent digest + helpers.
	v2Specs := Default4Path20SlotLayout()
	if len(v2Specs) != MaxLayoutLanesV13 {
		t.Fatalf("Default4Path20SlotLayout len=%d, want %d", len(v2Specs), MaxLayoutLanesV13)
	}
	lV2, err := NewPathLayoutVersion(LayoutVersionV2, v2Specs)
	if err != nil {
		t.Fatalf("NewPathLayoutVersion(V2, 20-slot) failed: %v", err)
	}
	if lV2.Version != LayoutVersionV2 || len(lV2.Lanes) != 20 || len(lV2.ByPath) != 4 {
		t.Fatalf("unexpected V2 layout summary: version=%d lanes=%d paths=%d", lV2.Version, len(lV2.Lanes), len(lV2.ByPath))
	}

	// Reversed input order must yield identical Digest and slot mappings.
	reversed := make([]LaneSpec, len(v2Specs))
	for i := range v2Specs {
		reversed[i] = v2Specs[len(v2Specs)-1-i]
	}
	lV2Rev, err := NewPathLayoutVersion(LayoutVersionV2, reversed)
	if err != nil || lV2Rev.Digest != lV2.Digest {
		t.Fatalf("shuffled V2 digest mismatch: %08x vs %08x (err=%v)", lV2Rev.Digest, lV2.Digest, err)
	}

	for p := uint8(1); p <= MaxPathsV13; p++ {
		wantExp := int((p - 1) * MaxLanesPerPath)
		gotExp, ok := lV2.PathExpressSlotID(p)
		if !ok || gotExp != wantExp {
			t.Fatalf("path %d PathExpressSlotID = (%d, %v), want (%d, true)", p, gotExp, ok, wantExp)
		}
		wantBulks := []int{wantExp + 1, wantExp + 2, wantExp + 3, wantExp + 4}
		gotBulks := lV2.PathBulkSlotIDs(p)
		if !reflect.DeepEqual(gotBulks, wantBulks) {
			t.Fatalf("path %d PathBulkSlotIDs = %v, want %v", p, gotBulks, wantBulks)
		}
		// Mutating returned slice must not affect subsequent calls.
		gotBulks[0] = 99
		if again := lV2.PathBulkSlotIDs(p); !reflect.DeepEqual(again, wantBulks) {
			t.Fatalf("PathBulkSlotIDs aliased internal state: %v", again)
		}
	}

	// Nil / unknown path helper safety.
	var nilLayout *PathLayout
	if id, ok := nilLayout.PathExpressSlotID(1); ok || id != 0 {
		t.Fatalf("nil PathExpressSlotID = (%d, %v)", id, ok)
	}
	if b := nilLayout.PathBulkSlotIDs(1); b != nil {
		t.Fatalf("nil PathBulkSlotIDs = %v", b)
	}
	if _, ok := lV2.PathExpressSlotID(0); ok {
		t.Fatal("path 0 should not have Express slot")
	}
	if _, ok := lV2.PathExpressSlotID(5); ok {
		t.Fatal("path 5 should not have Express slot")
	}
	if b := lV2.PathBulkSlotIDs(5); b != nil {
		t.Fatalf("unknown path 5 bulk slots = %v", b)
	}

	// V2 permits 0..4 Bulk per path (1 Express-only path is valid).
	expressOnly := []LaneSpec{
		{ID: 0, PathID: 1, Role: RoleExpress},
		{ID: 1, PathID: 2, Role: RoleExpress},
	}
	lExpOnly, err := NewPathLayoutVersion(LayoutVersionV2, expressOnly)
	if err != nil {
		t.Fatalf("V2 express-only failed: %v", err)
	}
	if bulks := lExpOnly.PathBulkSlotIDs(1); len(bulks) != 0 {
		t.Fatalf("expected 0 bulk slots, got %v", bulks)
	}

	// 4. V2 validation rejections.
	if _, err := NewPathLayoutVersion(3, v12Specs); err == nil {
		t.Fatal("accepted unsupported version 3")
	}
	if _, err := NewPathLayoutVersion(LayoutVersionV2, nil); err == nil {
		t.Fatal("V2 accepted 0 lanes")
	}
	// 21 lanes.
	twentyOne := append(append([]LaneSpec(nil), v2Specs...), LaneSpec{ID: 20, PathID: 1, Role: RoleBulk})
	if _, err := NewPathLayoutVersion(LayoutVersionV2, twentyOne); err == nil {
		t.Fatal("V2 accepted 21 lanes")
	}
	// 6 lanes on a single path (1 Express + 5 Bulk exceeds MaxLanesPerPath=5).
	sixOnOne := []LaneSpec{
		{ID: 0, PathID: 1, Role: RoleExpress},
		{ID: 1, PathID: 1, Role: RoleBulk},
		{ID: 2, PathID: 1, Role: RoleBulk},
		{ID: 3, PathID: 1, Role: RoleBulk},
		{ID: 4, PathID: 1, Role: RoleBulk},
		{ID: 5, PathID: 1, Role: RoleBulk},
	}
	if _, err := NewPathLayoutVersion(LayoutVersionV2, sixOnOne); err == nil {
		t.Fatal("V2 accepted 6 lanes on a single path")
	}
	// PathID out of range (0 or 5), duplicate Express, missing Express, gap ID, invalid Role.
	badCases := [][]LaneSpec{
		{{ID: 0, PathID: 0, Role: RoleExpress}},
		{{ID: 0, PathID: 5, Role: RoleExpress}},
		{{ID: 0, PathID: 1, Role: RoleExpress}, {ID: 1, PathID: 1, Role: RoleExpress}},
		{{ID: 0, PathID: 1, Role: RoleBulk}},
		{{ID: 0, PathID: 1, Role: RoleExpress}, {ID: 2, PathID: 1, Role: RoleBulk}},
		{{ID: 0, PathID: 1, Role: 3}},
	}
	for idx, bad := range badCases {
		if _, err := NewPathLayoutVersion(LayoutVersionV2, bad); err == nil {
			t.Fatalf("V2 bad case %d unexpectedly succeeded: %+v", idx, bad)
		}
	}
}

func TestV13P2ProtoLanePlanSteadyStateAndProbing(t *testing.T) {
	// LaneScalingConfig defaults and validation.
	def := DefaultLaneScalingConfig()
	if def.ActiveExpress != 1 || def.ActiveBulk != 4 || def.HotExpress != 1 || def.Enabled {
		t.Fatalf("unexpected DefaultLaneScalingConfig: %+v", def)
	}
	zeroCfg := LaneScalingConfig{}
	if err := zeroCfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("zero LaneScalingConfig NormalizeAndValidate failed: %v", err)
	}
	if zeroCfg.ActiveExpress != 1 || zeroCfg.ActiveBulk != 4 || zeroCfg.HotExpress != 1 {
		t.Fatalf("normalized zero LaneScalingConfig = %+v", zeroCfg)
	}
	for _, bad := range []LaneScalingConfig{
		{ActiveExpress: -1},
		{ActiveExpress: 2},
		{ActiveBulk: -1},
		{ActiveBulk: 5},
		{HotExpress: -1},
		{HotExpress: 2},
	} {
		c := bad
		if err := c.NormalizeAndValidate(); err == nil {
			t.Fatalf("expected NormalizeAndValidate error for %+v", bad)
		}
	}

	v2, err := NewPathLayoutVersion(LayoutVersionV2, Default4Path20SlotLayout())
	if err != nil {
		t.Fatal(err)
	}
	entries := v13FourEntries()
	scaling := LaneScalingConfig{Enabled: true, ActiveExpress: 1, ActiveBulk: 4, HotExpress: 1}

	// Case 1: Path 1 Active, Path 2 Hot -> steady-state 5+1+0+0 = 6.
	plan := ComputeLanePlan(v2, entries, scaling, 1, 2, nil)
	if plan.ActivePathID != 1 || plan.HotPathID != 2 || plan.ActiveBulkTarget != 4 || plan.TotalSteadyDesired != 6 {
		t.Fatalf("unexpected plan (1 active, 2 hot): %+v", plan)
	}
	for slot := 0; slot < MaxLayoutLanesV13; slot++ {
		want := (slot >= 0 && slot <= 4) || slot == 5
		if plan.Desired[slot] != want {
			t.Fatalf("slot %d Desired=%v, want %v", slot, plan.Desired[slot], want)
		}
		if plan.ProbeDesired[slot] {
			t.Fatalf("slot %d unexpectedly marked ProbeDesired", slot)
		}
	}

	// Case 2: Path 4 (Direct-Exit) takes over as Active, Path 3 becomes sole Hot Standby.
	// Path 1 and Path 2 reclaim to Cold (0 steady sockets); probing Path 1 opens ONLY slot 0 in ProbeDesired.
	plan4 := ComputeLanePlan(v2, entries, scaling, 4, 3, map[uint8]bool{1: true, 3: true, 4: true})
	if plan4.ActivePathID != 4 || plan4.HotPathID != 3 || plan4.ActiveBulkTarget != 4 || plan4.TotalSteadyDesired != 6 {
		t.Fatalf("unexpected plan (4 active, 3 hot): %+v", plan4)
	}
	if plan4.TotalDesired() != 7 {
		t.Fatalf("TotalDesired with 1 cold probe = %d, want 7", plan4.TotalDesired())
	}
	for slot := 0; slot < MaxLayoutLanesV13; slot++ {
		wantSteady := (slot >= 15 && slot <= 19) || slot == 10
		wantProbe := slot == 0
		if plan4.Desired[slot] != wantSteady {
			t.Fatalf("slot %d Desired=%v, want %v", slot, plan4.Desired[slot], wantSteady)
		}
		if plan4.ProbeDesired[slot] != wantProbe {
			t.Fatalf("slot %d ProbeDesired=%v, want %v", slot, plan4.ProbeDesired[slot], wantProbe)
		}
		if plan4.ShouldBeOpen(slot) != (wantSteady || wantProbe) {
			t.Fatalf("slot %d ShouldBeOpen mismatch", slot)
		}
		if plan4.IsSteadyDesired(slot) != wantSteady || plan4.IsProbeDesired(slot) != wantProbe {
			t.Fatalf("slot %d helper mismatch", slot)
		}
	}

	// Planned pre-switch soft warmup: Cold Path 2 with optional 1st Bulk adds slots 5 and 6 to ProbeDesired.
	if !plan4.MarkPreSwitchWarmup(v2, 2, true) {
		t.Fatal("MarkPreSwitchWarmup(path 2, true) returned false")
	}
	if !plan4.ProbeDesired[5] || !plan4.ProbeDesired[6] || plan4.ProbeDesired[7] || plan4.Desired[5] || plan4.Desired[6] {
		t.Fatalf("pre-switch warmup on Cold Path 2 mis-marked: Desired=%v Probe=%v", plan4.Desired, plan4.ProbeDesired)
	}
	if plan4.TotalSteadyDesired != 6 {
		t.Fatalf("TotalSteadyDesired mutated by pre-switch warmup: %d", plan4.TotalSteadyDesired)
	}
	// Pre-switch warmup on Hot Path 3 (slot 10 already Desired) adds only 1st Bulk (slot 11) in ProbeDesired.
	if !plan4.MarkPreSwitchWarmup(v2, 3, true) {
		t.Fatal("MarkPreSwitchWarmup(path 3, true) returned false")
	}
	if plan4.ProbeDesired[10] || !plan4.ProbeDesired[11] || plan4.ProbeDesired[12] {
		t.Fatalf("pre-switch warmup on Hot Path 3 mis-marked: Probe=%v", plan4.ProbeDesired)
	}
	// Pre-switch warmup on Active Path 4 must be rejected.
	if plan4.MarkPreSwitchWarmup(v2, 4, true) {
		t.Fatal("MarkPreSwitchWarmup on active path should return false")
	}

	// Case 3: V1 9-slot layout clamping — MUST clamp ActiveBulk cleanly and NEVER cross PathID!
	v1, err := NewPathLayout(v12NineSlotLayout())
	if err != nil {
		t.Fatal(err)
	}
	// Path 1 has 1 Express (0) + 2 Bulk (1, 2); Hot Path 2 has Express (3) + Bulk (4).
	planV1P1 := ComputeLanePlan(v1, entries, scaling, 1, 2, nil)
	if planV1P1.ActiveBulkTarget != 2 || planV1P1.TotalSteadyDesired != 4 {
		t.Fatalf("V1 Path 1 clamping got ActiveBulkTarget=%d TotalSteady=%d, want 2, 4", planV1P1.ActiveBulkTarget, planV1P1.TotalSteadyDesired)
	}
	for slot := 0; slot < MaxLayoutLanesV13; slot++ {
		want := slot == 0 || slot == 1 || slot == 2 || slot == 3
		if planV1P1.Desired[slot] != want {
			t.Fatalf("V1 Path 1 slot %d Desired=%v, want %v", slot, planV1P1.Desired[slot], want)
		}
	}
	// Path 4 has 1 Express (7) + 1 Bulk (8); Hot Path 1 has Express (0) + Bulk (1, 2).
	planV1P4 := ComputeLanePlan(v1, entries, scaling, 4, 1, nil)
	if planV1P4.ActiveBulkTarget != 1 || planV1P4.TotalSteadyDesired != 3 {
		t.Fatalf("V1 Path 4 clamping got ActiveBulkTarget=%d TotalSteady=%d, want 1, 3", planV1P4.ActiveBulkTarget, planV1P4.TotalSteadyDesired)
	}
	for slot := 0; slot < MaxLayoutLanesV13; slot++ {
		want := slot == 7 || slot == 8 || slot == 0
		if planV1P4.Desired[slot] != want {
			t.Fatalf("V1 Path 4 slot %d Desired=%v, want %v", slot, planV1P4.Desired[slot], want)
		}
	}

	// Case 4: Custom ActiveBulk=2 on V2, hotPathID=0 or hotPathID==activePathID, nil layout.
	planSub := ComputeLanePlan(v2, entries, LaneScalingConfig{Enabled: true, ActiveExpress: 1, ActiveBulk: 2, HotExpress: 1}, 2, 0, nil)
	if planSub.ActiveBulkTarget != 2 || planSub.HotPathID != 0 || planSub.TotalSteadyDesired != 3 {
		t.Fatalf("custom ActiveBulk=2 no-hot plan mismatch: %+v", planSub)
	}
	if !planSub.Desired[5] || !planSub.Desired[6] || !planSub.Desired[7] || planSub.Desired[8] || planSub.Desired[9] {
		t.Fatalf("custom ActiveBulk=2 wrong bulk slots: %v", planSub.Desired)
	}
	planSameHot := ComputeLanePlan(v2, entries, scaling, 2, 2, nil)
	if planSameHot.HotPathID != 0 || planSameHot.TotalSteadyDesired != 5 {
		t.Fatalf("hotPathID==activePathID should not set HotPathID: %+v", planSameHot)
	}
	if empty := ComputeLanePlan(nil, entries, scaling, 1, 2, nil); empty.TotalSteadyDesired != 0 {
		t.Fatalf("nil layout should yield empty plan: %+v", empty)
	}
}

func TestV13P2ProtoSelectBestHotStandby(t *testing.T) {
	entries := v13FourEntries()

	// 1. Startup (no scores): Active=1 -> prefers configured StandbyHot (Path 2).
	if got := SelectBestHotStandby(entries, 1, nil); got != 2 {
		t.Fatalf("startup hot standby = %d, want 2", got)
	}

	// 2. Direct-Exit (Path 4) takes over; Path 1 is SoftDegraded, Path 2 is Unavailable/Failed, Path 3 is Healthy.
	scores := map[uint8]HotCandidateScore{
		1: {State: PathSoftDegraded, Cost: 310, Verified: true},
		2: {State: PathUnavailable, Cost: 900, Failed: true},
		3: {State: PathHealthy, Cost: 75, Verified: true},
		4: {State: PathHealthy, Cost: 40, Verified: true},
	}
	if got := SelectBestHotStandby(entries, 4, scores); got != 3 {
		t.Fatalf("Path 4 active with healthy Path 3 -> hot = %d, want 3", got)
	}

	// 3. Path 1 later recovers to Healthy with lower cost (48) than Path 3 (75) -> Path 1 becomes sole Hot!
	scores[1] = HotCandidateScore{State: PathHealthy, Cost: 48, Verified: true}
	if got := SelectBestHotStandby(entries, 4, scores); got != 1 {
		t.Fatalf("Path 1 recovered cheaper than Path 3 -> hot = %d, want 1", got)
	}

	// 4. Path 1 SoftDegraded, Path 2 Failed, Path 3 Unknown (cold, never failed) -> prefers Path 3 over degraded/failed.
	unknownScores := map[uint8]HotCandidateScore{
		1: {State: PathSoftDegraded, Cost: 280},
		2: {State: PathUnavailable, Failed: true},
	}
	if got := SelectBestHotStandby(entries, 4, unknownScores); got != 3 {
		t.Fatalf("Unknown Path 3 vs degraded/failed -> hot = %d, want 3", got)
	}

	// 5. TopologyConflict path is strictly excluded even if marked Healthy with lowest cost.
	conflictScores := map[uint8]HotCandidateScore{
		1: {State: PathHealthy, Cost: 10, Verified: true, TopologyConflict: true},
		2: {State: PathSoftDegraded, Cost: 250},
		3: {State: PathRecovering, Cost: 120},
	}
	if got := SelectBestHotStandby(entries, 4, conflictScores); got != 3 {
		t.Fatalf("TopologyConflict exclusion -> hot = %d, want 3", got)
	}

	// 6. All non-active paths degraded/unavailable -> falls back deterministically (StandbyHot/priority).
	allBad := map[uint8]HotCandidateScore{
		1: {State: PathUnavailable, Failed: true},
		2: {State: PathUnavailable, Failed: true},
		3: {State: PathUnavailable, Failed: true},
		4: {State: PathUnavailable, Failed: true},
	}
	if got := SelectBestHotStandby(entries, 4, allBad); got != 2 {
		t.Fatalf("all unavailable fallback -> hot = %d, want 2 (configured Hot)", got)
	}
	// When no StandbyHot among remaining (Active=2), falls back by Priority (Path 1 prio 1 < Path 3 prio 3 < Path 4 prio 4).
	if got := SelectBestHotStandby(entries, 2, allBad); got != 1 {
		t.Fatalf("all unavailable priority fallback -> hot = %d, want 1", got)
	}

	// 7. Equal health & cost tie-breakers: CurrentHot beats non-CurrentHot; otherwise Priority.
	tieScores := map[uint8]HotCandidateScore{
		1: {State: PathHealthy, Cost: 60, HasCost: true, Verified: true},
		3: {State: PathHealthy, Cost: 60, HasCost: true, Verified: true, CurrentHot: true},
		2: {State: PathSoftDegraded, Cost: 300},
	}
	if got := SelectBestHotStandby(entries, 4, tieScores); got != 3 {
		t.Fatalf("CurrentHot hysteresis tie-break -> hot = %d, want 3", got)
	}
	// Without CurrentHot or StandbyHot, Priority 1 beats Priority 3.
	tieScores[3] = HotCandidateScore{State: PathHealthy, Cost: 60, HasCost: true, Verified: true}
	if got := SelectBestHotStandby(entries, 4, tieScores); got != 1 {
		t.Fatalf("Priority tie-break -> hot = %d, want 1", got)
	}

	// 8. All candidates TopologyConflict or single-entry list -> returns 0.
	allConflict := map[uint8]HotCandidateScore{
		1: {TopologyConflict: true},
		2: {TopologyConflict: true},
		3: {TopologyConflict: true},
	}
	if got := SelectBestHotStandby(entries, 4, allConflict); got != 0 {
		t.Fatalf("all TopologyConflict -> hot = %d, want 0", got)
	}
	if got := SelectBestHotStandby(entries[:1], 1, nil); got != 0 {
		t.Fatalf("single active entry -> hot = %d, want 0", got)
	}

	// 9. HotCandidateScoreFromQuality bridges PathQuality + PathCost accurately.
	qGood := PathQuality{
		PathID:      3,
		State:       PathHealthy,
		SRTT:        45 * time.Millisecond,
		RTTVar:      5 * time.Millisecond,
		Retrans10s:  0.002,
		DeliveryBps: 20_000_000,
		Verified:    true,
	}
	qBad := PathQuality{
		PathID:        1,
		State:         PathSoftDegraded,
		SRTT:          95 * time.Millisecond,
		RTTVar:        20 * time.Millisecond,
		Retrans10s:    0.036,
		Blackholes60s: 2,
		Reconnects60s: 6,
		Verified:      true,
	}
	bridged := map[uint8]HotCandidateScore{
		1: HotCandidateScoreFromQuality(qBad, 20_000_000, false, false),
		3: HotCandidateScoreFromQuality(qGood, 20_000_000, false, false),
	}
	if !bridged[3].HasCost || bridged[3].Cost >= bridged[1].Cost {
		t.Fatalf("unexpected bridged scores: good=%+v bad=%+v", bridged[3], bridged[1])
	}
	if got := SelectBestHotStandby(entries, 4, bridged); got != 3 {
		t.Fatalf("bridged PathQuality hot selection = %d, want 3", got)
	}
}

func TestV13P2ProtoControlFramesRoundTripAndMalformed(t *testing.T) {
	// 1. CtrlFeatures (0x08), 13 bytes.
	t.Run("CtrlFeatures", func(t *testing.T) {
		allFeatures := FeatureFlowSeq | FeatureDual32 | FeaturePathTelemetry | FeatureCapacityProbe | FeatureLaneAdvisory
		for _, msg := range []CtrlFeaturesMsg{
			{Version: FeaturesVersionV1, Kind: FeaturesOffer, FeatureBits: allFeatures, MaxReorderPackets: 64, MaxReorderBytes: 2097152},
			{Version: FeaturesVersionV1, Kind: FeaturesAck, FeatureBits: FeaturePathTelemetry | FeatureCapacityProbe | (1 << 15), MaxReorderPackets: 0, MaxReorderBytes: 0},
		} {
			raw, err := EncodeCtrlFeatures(msg)
			if err != nil {
				t.Fatalf("EncodeCtrlFeatures(%+v) err: %v", msg, err)
			}
			if len(raw) != CtrlFeaturesWireLen || raw[0] != CtrlFeatures {
				t.Fatalf("EncodeCtrlFeatures wire len=%d type=0x%02x", len(raw), raw[0])
			}
			got, err := DecodeCtrlFeatures(raw)
			if err != nil || got != msg {
				t.Fatalf("DecodeCtrlFeatures got=(%+v, %v), want %+v", got, err, msg)
			}
		}
		for _, bad := range []CtrlFeaturesMsg{
			{Version: 0, Kind: FeaturesOffer},
			{Version: 2, Kind: FeaturesOffer},
			{Version: FeaturesVersionV1, Kind: 0},
			{Version: FeaturesVersionV1, Kind: 3},
		} {
			if _, err := EncodeCtrlFeatures(bad); err == nil {
				t.Fatalf("EncodeCtrlFeatures accepted invalid %+v", bad)
			}
		}
		validRaw, _ := EncodeCtrlFeatures(CtrlFeaturesMsg{Version: 1, Kind: FeaturesOffer, FeatureBits: FeaturePathTelemetry})
		badWire := [][]byte{
			nil,
			validRaw[:12],
			append(append([]byte(nil), validRaw...), 0),
			func() []byte { b := append([]byte(nil), validRaw...); b[0] = CtrlPathTelemetry; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[1] = 2; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[2] = 0; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[2] = 3; return b }(),
		}
		for i, p := range badWire {
			if _, err := DecodeCtrlFeatures(p); err == nil {
				t.Fatalf("DecodeCtrlFeatures accepted malformed case %d: %x", i, p)
			}
		}
	})

	// 2. CtrlPathTelemetry (0x09), 28 bytes.
	t.Run("CtrlPathTelemetry", func(t *testing.T) {
		msg := CtrlPathTelemetryMsg{
			PathID:          4,
			Generation:      19,
			SampleSeq:       1024,
			WindowMs:        2000,
			Flags:           TelemetryFlagAppLimited | TelemetryFlagSoftDegraded,
			RetransPermille: 36,
			DeliveryKbps:    21500,
			GoodputKbps:     19800,
			QueueP95Ms:      42,
			StalledLanes:    2,
			HealthyBulk:     4,
		}
		raw, err := EncodeCtrlPathTelemetry(msg)
		if err != nil {
			t.Fatalf("EncodeCtrlPathTelemetry err: %v", err)
		}
		if len(raw) != CtrlPathTelemetryWireLen || raw[0] != CtrlPathTelemetry {
			t.Fatalf("CtrlPathTelemetry wire len=%d type=0x%02x", len(raw), raw[0])
		}
		got, err := DecodeCtrlPathTelemetry(raw)
		if err != nil || got != msg {
			t.Fatalf("DecodeCtrlPathTelemetry got=(%+v, %v), want %+v", got, err, msg)
		}

		// Boundary max values.
		maxMsg := CtrlPathTelemetryMsg{PathID: MaxPathsV13, RetransPermille: 1000, StalledLanes: MaxLanesPerPath, HealthyBulk: MaxLanesPerPath - 1}
		if b, err := EncodeCtrlPathTelemetry(maxMsg); err != nil {
			t.Fatalf("max valid telemetry failed: %v", err)
		} else if dec, err := DecodeCtrlPathTelemetry(b); err != nil || dec != maxMsg {
			t.Fatalf("max valid telemetry decode mismatch: %+v %v", dec, err)
		}

		for _, bad := range []CtrlPathTelemetryMsg{
			{PathID: 0},
			{PathID: 5},
			{PathID: 1, RetransPermille: 1001},
			{PathID: 1, StalledLanes: 6},
			{PathID: 1, HealthyBulk: 5},
		} {
			if _, err := EncodeCtrlPathTelemetry(bad); err == nil {
				t.Fatalf("EncodeCtrlPathTelemetry accepted invalid %+v", bad)
			}
		}
		badWire := [][]byte{
			nil,
			raw[:27],
			append(append([]byte(nil), raw...), 0),
			func() []byte { b := append([]byte(nil), raw...); b[0] = CtrlFeatures; return b }(),
			func() []byte { b := append([]byte(nil), raw...); b[1] = 0; return b }(),
			func() []byte { b := append([]byte(nil), raw...); b[1] = 5; return b }(),
			func() []byte { b := append([]byte(nil), raw...); binary.BigEndian.PutUint16(b[14:16], 1001); return b }(),
			func() []byte { b := append([]byte(nil), raw...); b[26] = 6; return b }(),
			func() []byte { b := append([]byte(nil), raw...); b[27] = 5; return b }(),
		}
		for i, p := range badWire {
			if _, err := DecodeCtrlPathTelemetry(p); err == nil {
				t.Fatalf("DecodeCtrlPathTelemetry accepted malformed case %d", i)
			}
		}
	})

	// 3. CtrlPathProbeReq (0x0C), 13 bytes.
	t.Run("CtrlPathProbeReq", func(t *testing.T) {
		msg := CtrlPathProbeReqMsg{
			ProbeID:     0xdeadbeef,
			PathID:      4,
			Direction:   ProbeDirDownlink,
			TargetBytes: 16384,
			ChunkSize:   1024,
		}
		raw, err := EncodeCtrlPathProbeReq(msg)
		if err != nil {
			t.Fatalf("EncodeCtrlPathProbeReq err: %v", err)
		}
		if len(raw) != CtrlPathProbeReqWireLen || raw[0] != CtrlPathProbeReq {
			t.Fatalf("CtrlPathProbeReq wire len=%d type=0x%02x", len(raw), raw[0])
		}
		got, err := DecodeCtrlPathProbeReq(raw)
		if err != nil || got != msg {
			t.Fatalf("DecodeCtrlPathProbeReq got=(%+v, %v), want %+v", got, err, msg)
		}

		// ChunkSize > 1024 and ChunkSize == 0 are clamped to MaxProbeChunkSize (1024) on encode.
		for _, cs := range []uint16{0, 1400, 65535} {
			clampedReq := CtrlPathProbeReqMsg{
				ProbeID:     7,
				PathID:      3,
				Direction:   ProbeDirUplink,
				TargetBytes: MaxProbeTargetBytes,
				ChunkSize:   cs,
			}
			enc, err := EncodeCtrlPathProbeReq(clampedReq)
			if err != nil {
				t.Fatalf("EncodeCtrlPathProbeReq(chunkSize=%d) err: %v", cs, err)
			}
			dec, err := DecodeCtrlPathProbeReq(enc)
			if err != nil || dec.ChunkSize != MaxProbeChunkSize {
				t.Fatalf("ChunkSize=%d clamp got=(%+v, %v), want ChunkSize=%d", cs, dec, err, MaxProbeChunkSize)
			}
		}

		for _, bad := range []CtrlPathProbeReqMsg{
			{ProbeID: 0, PathID: 1, Direction: ProbeDirDownlink, TargetBytes: 1024, ChunkSize: 512},
			{ProbeID: 1, PathID: 0, Direction: ProbeDirDownlink, TargetBytes: 1024, ChunkSize: 512},
			{ProbeID: 1, PathID: 5, Direction: ProbeDirDownlink, TargetBytes: 1024, ChunkSize: 512},
			{ProbeID: 1, PathID: 1, Direction: 0, TargetBytes: 1024, ChunkSize: 512},
			{ProbeID: 1, PathID: 1, Direction: 3, TargetBytes: 1024, ChunkSize: 512},
			{ProbeID: 1, PathID: 1, Direction: ProbeDirDownlink, TargetBytes: 0, ChunkSize: 512},
			{ProbeID: 1, PathID: 1, Direction: ProbeDirDownlink, TargetBytes: MaxProbeTargetBytes + 1, ChunkSize: 512},
		} {
			if _, err := EncodeCtrlPathProbeReq(bad); err == nil {
				t.Fatalf("EncodeCtrlPathProbeReq accepted invalid %+v", bad)
			}
		}
		badWire := [][]byte{
			nil,
			raw[:12],
			append(append([]byte(nil), raw...), 0),
			func() []byte { b := append([]byte(nil), raw...); b[0] = CtrlPathProbeRes; return b }(),
			func() []byte { b := append([]byte(nil), raw...); binary.BigEndian.PutUint32(b[1:5], 0); return b }(),
			func() []byte { b := append([]byte(nil), raw...); b[5] = 0; return b }(),
			func() []byte { b := append([]byte(nil), raw...); b[6] = 3; return b }(),
			func() []byte { b := append([]byte(nil), raw...); binary.BigEndian.PutUint32(b[7:11], 0); return b }(),
			func() []byte { b := append([]byte(nil), raw...); binary.BigEndian.PutUint32(b[7:11], MaxProbeTargetBytes+1); return b }(),
			func() []byte { b := append([]byte(nil), raw...); binary.BigEndian.PutUint16(b[11:13], 0); return b }(),
			func() []byte { b := append([]byte(nil), raw...); binary.BigEndian.PutUint16(b[11:13], MaxProbeChunkSize+1); return b }(),
		}
		for i, p := range badWire {
			if _, err := DecodeCtrlPathProbeReq(p); err == nil {
				t.Fatalf("DecodeCtrlPathProbeReq accepted malformed case %d", i)
			}
		}
	})

	// 4. CtrlPathProbeData (0x0D), 10 + len(Data) bytes, len(Data) <= 1024.
	t.Run("CtrlPathProbeData", func(t *testing.T) {
		payload1024 := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, 256)
		for _, msg := range []CtrlPathProbeDataMsg{
			{ProbeID: 42, PathID: 4, Seq: 0, Flags: 0, Data: payload1024},
			{ProbeID: 42, PathID: 4, Seq: 15, Flags: ProbeDataFinal, Data: []byte("final-chunk")},
			{ProbeID: 42, PathID: 1, Seq: 16, Flags: ProbeDataFinal, Data: nil},
		} {
			raw, err := EncodeCtrlPathProbeData(msg)
			if err != nil {
				t.Fatalf("EncodeCtrlPathProbeData err: %v", err)
			}
			wantLen := CtrlPathProbeDataHeaderLen + len(msg.Data)
			if len(raw) != wantLen || raw[0] != CtrlPathProbeData || raw[9] != 0 {
				t.Fatalf("CtrlPathProbeData wire len=%d want %d", len(raw), wantLen)
			}
			got, err := DecodeCtrlPathProbeData(raw)
			if err != nil {
				t.Fatalf("DecodeCtrlPathProbeData err: %v", err)
			}
			if got.ProbeID != msg.ProbeID || got.PathID != msg.PathID || got.Seq != msg.Seq || got.Flags != msg.Flags || !bytes.Equal(got.Data, msg.Data) {
				t.Fatalf("CtrlPathProbeData mismatch: got=%+v want=%+v", got, msg)
			}
			// Mutating raw input buffer must not mutate decoded Data.
			if len(got.Data) > 0 {
				orig0 := got.Data[0]
				raw[CtrlPathProbeDataHeaderLen] ^= 0xff
				if got.Data[0] != orig0 {
					t.Fatal("DecodeCtrlPathProbeData aliased input buffer")
				}
			}
		}

		for _, bad := range []CtrlPathProbeDataMsg{
			{ProbeID: 0, PathID: 1, Data: []byte{1}},
			{ProbeID: 1, PathID: 0, Data: []byte{1}},
			{ProbeID: 1, PathID: 5, Data: []byte{1}},
			{ProbeID: 1, PathID: 1, Data: make([]byte, MaxProbeChunkSize+1)},
		} {
			if _, err := EncodeCtrlPathProbeData(bad); err == nil {
				t.Fatalf("EncodeCtrlPathProbeData accepted invalid len=%d probe=%d path=%d", len(bad.Data), bad.ProbeID, bad.PathID)
			}
		}

		validRaw, _ := EncodeCtrlPathProbeData(CtrlPathProbeDataMsg{ProbeID: 9, PathID: 2, Seq: 1, Data: []byte{1, 2, 3}})
		oversizeWire := make([]byte, CtrlPathProbeDataHeaderLen+MaxProbeChunkSize+1)
		copy(oversizeWire, validRaw[:CtrlPathProbeDataHeaderLen])
		badWire := [][]byte{
			nil,
			validRaw[:9],
			oversizeWire,
			func() []byte { b := append([]byte(nil), validRaw...); b[0] = CtrlPathProbeReq; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); binary.BigEndian.PutUint32(b[1:5], 0); return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[5] = 0; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[5] = 5; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[9] = 1; return b }(),
		}
		for i, p := range badWire {
			if _, err := DecodeCtrlPathProbeData(p); err == nil {
				t.Fatalf("DecodeCtrlPathProbeData accepted malformed case %d", i)
			}
		}
	})

	// 5. CtrlPathProbeRes (0x0E), 25 bytes (1B opcode + 24B body).
	t.Run("CtrlPathProbeRes", func(t *testing.T) {
		for _, status := range []uint8{ProbeStatusOK, ProbeStatusRejected, ProbeStatusTimeout} {
			msg := CtrlPathProbeResMsg{
				ProbeID:         99,
				PathID:          4,
				Status:          status,
				BytesReceived:   65536,
				ElapsedMs:       240,
				RetransPermille: 4,
				DeliveryKbps:    21800,
				MinRTTUs:        38500,
			}
			raw, err := EncodeCtrlPathProbeRes(msg)
			if err != nil {
				t.Fatalf("EncodeCtrlPathProbeRes err: %v", err)
			}
			if len(raw) != CtrlPathProbeResWireLen || raw[0] != CtrlPathProbeRes {
				t.Fatalf("CtrlPathProbeRes wire len=%d type=0x%02x", len(raw), raw[0])
			}
			got, err := DecodeCtrlPathProbeRes(raw)
			if err != nil || got != msg {
				t.Fatalf("DecodeCtrlPathProbeRes got=(%+v, %v), want %+v", got, err, msg)
			}
		}
		for _, bad := range []CtrlPathProbeResMsg{
			{ProbeID: 0, PathID: 1, Status: ProbeStatusOK},
			{ProbeID: 1, PathID: 0, Status: ProbeStatusOK},
			{ProbeID: 1, PathID: 5, Status: ProbeStatusOK},
			{ProbeID: 1, PathID: 1, Status: 3},
			{ProbeID: 1, PathID: 1, Status: ProbeStatusOK, RetransPermille: 1001},
		} {
			if _, err := EncodeCtrlPathProbeRes(bad); err == nil {
				t.Fatalf("EncodeCtrlPathProbeRes accepted invalid %+v", bad)
			}
		}
		validRaw, _ := EncodeCtrlPathProbeRes(CtrlPathProbeResMsg{ProbeID: 1, PathID: 1, Status: ProbeStatusOK})
		badWire := [][]byte{
			nil,
			validRaw[:24],
			append(append([]byte(nil), validRaw...), 0),
			func() []byte { b := append([]byte(nil), validRaw...); b[0] = CtrlLaneAdvisory; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); binary.BigEndian.PutUint32(b[1:5], 0); return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[5] = 0; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[6] = 3; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); binary.BigEndian.PutUint16(b[15:17], 1001); return b }(),
		}
		for i, p := range badWire {
			if _, err := DecodeCtrlPathProbeRes(p); err == nil {
				t.Fatalf("DecodeCtrlPathProbeRes accepted malformed case %d", i)
			}
		}
	})

	// 6. CtrlLaneAdvisory (0x0F), 10 bytes.
	t.Run("CtrlLaneAdvisory", func(t *testing.T) {
		for _, reason := range []uint8{AdvisoryHighLoss, AdvisoryWriteStall, AdvisoryLowDelivery} {
			msg := CtrlLaneAdvisoryMsg{
				PathID:          4,
				LaneID:          19,
				Reason:          reason,
				RetransPermille: 36,
				DeliveryKbps:    890,
			}
			raw, err := EncodeCtrlLaneAdvisory(msg)
			if err != nil {
				t.Fatalf("EncodeCtrlLaneAdvisory err: %v", err)
			}
			if len(raw) != CtrlLaneAdvisoryWireLen || raw[0] != CtrlLaneAdvisory {
				t.Fatalf("CtrlLaneAdvisory wire len=%d type=0x%02x", len(raw), raw[0])
			}
			got, err := DecodeCtrlLaneAdvisory(raw)
			if err != nil || got != msg {
				t.Fatalf("DecodeCtrlLaneAdvisory got=(%+v, %v), want %+v", got, err, msg)
			}
		}
		for _, bad := range []CtrlLaneAdvisoryMsg{
			{PathID: 0, LaneID: 0, Reason: AdvisoryHighLoss},
			{PathID: 5, LaneID: 0, Reason: AdvisoryHighLoss},
			{PathID: 1, LaneID: MaxLayoutLanesV13, Reason: AdvisoryHighLoss},
			{PathID: 1, LaneID: 1, Reason: 0},
			{PathID: 1, LaneID: 1, Reason: 4},
			{PathID: 1, LaneID: 1, Reason: AdvisoryHighLoss, RetransPermille: 1001},
		} {
			if _, err := EncodeCtrlLaneAdvisory(bad); err == nil {
				t.Fatalf("EncodeCtrlLaneAdvisory accepted invalid %+v", bad)
			}
		}
		validRaw, _ := EncodeCtrlLaneAdvisory(CtrlLaneAdvisoryMsg{PathID: 1, LaneID: 2, Reason: AdvisoryWriteStall})
		badWire := [][]byte{
			nil,
			validRaw[:9],
			append(append([]byte(nil), validRaw...), 0),
			func() []byte { b := append([]byte(nil), validRaw...); b[0] = CtrlPathProbeRes; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[1] = 0; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[2] = 20; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[3] = 0; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); b[3] = 4; return b }(),
			func() []byte { b := append([]byte(nil), validRaw...); binary.BigEndian.PutUint16(b[4:6], 1001); return b }(),
		}
		for i, p := range badWire {
			if _, err := DecodeCtrlLaneAdvisory(p); err == nil {
				t.Fatalf("DecodeCtrlLaneAdvisory accepted malformed case %d", i)
			}
		}
	})
}

func TestV13P2ProtoControlFramesTFCSubControlAndBlockBudget(t *testing.T) {
	f1, _ := EncodeCtrlFeatures(CtrlFeaturesMsg{Version: 1, Kind: FeaturesOffer, FeatureBits: FeaturePathTelemetry | FeatureCapacityProbe | FeatureLaneAdvisory})
	f2, _ := EncodeCtrlPathTelemetry(CtrlPathTelemetryMsg{PathID: 1, Generation: 3, SampleSeq: 1, WindowMs: 2000, RetransPermille: 15, DeliveryKbps: 12000, GoodputKbps: 11500})
	f3, _ := EncodeCtrlPathProbeReq(CtrlPathProbeReqMsg{ProbeID: 100, PathID: 4, Direction: ProbeDirDownlink, TargetBytes: 16384, ChunkSize: 1024})
	f4, _ := EncodeCtrlPathProbeData(CtrlPathProbeDataMsg{ProbeID: 100, PathID: 4, Seq: 0, Flags: ProbeDataFinal, Data: bytes.Repeat([]byte{0xab}, MaxProbeChunkSize)})
	f5, _ := EncodeCtrlPathProbeRes(CtrlPathProbeResMsg{ProbeID: 100, PathID: 4, Status: ProbeStatusOK, BytesReceived: 16384, ElapsedMs: 80, DeliveryKbps: 1638})
	f6, _ := EncodeCtrlLaneAdvisory(CtrlLaneAdvisoryMsg{PathID: 1, LaneID: 2, Reason: AdvisoryHighLoss, RetransPermille: 36, DeliveryKbps: 890})

	frames := [][]byte{f1, f2, f3, f4, f5, f6}

	for _, maxBlock := range []int{1344, 1424} {
		cfg := DefaultTFCConfig()
		cfg.Profile = TFCProfileStealthBucket
		cfg.MaxBlock = maxBlock
		if maxBlock == 1344 {
			cfg.Buckets = []int{256, 512, 1024, 1344}
		} else {
			cfg.Buckets = []int{256, 512, 1024, 1344, 1424}
		}
		packer, err := NewTFCPacker(cfg, &TFCStats{})
		if err != nil {
			t.Fatalf("NewTFCPacker(%d) err: %v", maxBlock, err)
		}
		reasm := NewFragReassembler(MaxPayloadSize)

		for idx, payload := range frames {
			blocks, err := packer.PackBatch([]TFCItem{{SubType: SubControl, Data: payload}})
			if err != nil {
				t.Fatalf("maxBlock=%d frame %d PackBatch err: %v", maxBlock, idx, err)
			}
			if len(blocks) != 1 {
				t.Fatalf("maxBlock=%d frame %d split into %d blocks (want 1)", maxBlock, idx, len(blocks))
			}
			if len(blocks[0]) > maxBlock {
				t.Fatalf("maxBlock=%d frame %d block size %d exceeds cap", maxBlock, idx, len(blocks[0]))
			}
			if blockContainsDataSubEntry(blocks[0]) {
				t.Fatalf("maxBlock=%d frame %d (SubControl 0x%02x) misclassified as data sub-entry", maxBlock, idx, payload[0])
			}
			items, _, err := reasm.UnpackBlock(blocks[0])
			if err != nil || len(items) != 1 || items[0].SubType != SubControl || !bytes.Equal(items[0].Data, payload) {
				t.Fatalf("maxBlock=%d frame %d unpack mismatch: items=%+v err=%v", maxBlock, idx, items, err)
			}
		}

		// Sanity-check that a real IP packet in the same packer IS still detected as data.
		ipPkt := buildIPv4ICMP([4]byte{198, 51, 100, 2}, [4]byte{198, 51, 100, 1}, []byte("ping"))
		dataBlocks, err := packer.PackBatch([]TFCItem{{SubType: SubIPComplete, Data: ipPkt}})
		if err != nil || len(dataBlocks) != 1 || !blockContainsDataSubEntry(dataBlocks[0]) {
			t.Fatalf("maxBlock=%d IP block failed blockContainsDataSubEntry check: blocks=%d err=%v", maxBlock, len(dataBlocks), err)
		}
	}
}

func TestV13P2ProtoExampleConfigs(t *testing.T) {
	paths := []string{
		"../../configs/client.v13-4path-20slot.example.json",
		"../../configs/server.v13-4path-20slot.example.json",
	}

	var layouts [2]*PathLayout
	for idx, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		// Ensure pure ASCII (zero Chinese characters) and valid JSON.
		for i, r := range string(raw) {
			if r > unicode.MaxASCII {
				t.Fatalf("%s contains non-ASCII rune %q at byte %d", path, r, i)
			}
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s invalid JSON: %v", path, err)
		}
		if v, ok := doc["layout_version"].(float64); !ok || int(v) != int(LayoutVersionV2) {
			t.Fatalf("%s layout_version = %v, want 2", path, doc["layout_version"])
		}

		cfg, err := LoadConfigFile(path)
		if err != nil {
			t.Fatalf("LoadConfigFile(%s): %v", path, err)
		}
		if len(cfg.PathLayout) != MaxLayoutLanesV13 {
			t.Fatalf("%s path_layout len=%d, want 20", path, len(cfg.PathLayout))
		}
		if !reflect.DeepEqual(cfg.PathLayout, Default4Path20SlotLayout()) {
			t.Fatalf("%s path_layout does not match Default4Path20SlotLayout()", path)
		}
		if cfg.TFC.MSSAlignment != MSSAlignmentPreserveIP || !cfg.TFC.AdaptiveGapChaff {
			t.Fatalf("%s unexpected tfc settings: %+v", path, cfg.TFC)
		}
		if !cfg.FlowSchedule.Migration || cfg.FlowSchedule.Mode != "adaptive" {
			t.Fatalf("%s unexpected flow_schedule: %+v", path, cfg.FlowSchedule)
		}
		if !cfg.TCPMetrics.Enabled {
			t.Fatalf("%s expected tcp_metrics.enabled=true", path)
		}
		if !cfg.Health.AdaptivePongTimeout ||
			cfg.Health.DataWriteTimeout != 8*time.Second ||
			cfg.Health.ControlWriteTimeout != 5*time.Second ||
			cfg.Health.NoProgressTimeout != 6*time.Second ||
			cfg.Health.SoftReplaceAfter != 2*time.Second {
			t.Fatalf("%s unexpected health timeouts: %+v", path, cfg.Health)
		}

		l, err := NewPathLayoutVersion(LayoutVersionV2, cfg.PathLayout)
		if err != nil {
			t.Fatalf("%s NewPathLayoutVersion(V2): %v", path, err)
		}
		layouts[idx] = l

		if err := cfg.normalizeLayout(); err != nil {
			t.Fatalf("%s normalizeLayout(): %v", path, err)
		}
		if cfg.layout == nil || cfg.layout.Version != LayoutVersionV2 || cfg.layout.Digest != l.Digest {
			t.Fatalf("%s normalizeLayout produced unexpected layout: %+v", path, cfg.layout)
		}

		if idx == 0 {
			// Client-specific assertions: adaptive_primary, lane_scaling, RFC 5737 IPs, placeholder keys.
			if !cfg.EntryFailover.AdaptivePrimary {
				t.Fatalf("%s expected entry_failover.adaptive_primary=true", path)
			}
			if !strings.Contains(cfg.TokenHex, "directl3 keygen") || !strings.Contains(cfg.RealityPublicKey, "directl3 keygen") {
				t.Fatalf("%s missing keygen placeholder tokens", path)
			}
			if cfg.RealityServerName != "www.example.com" {
				t.Fatalf("%s reality_server_name=%q, want www.example.com", path, cfg.RealityServerName)
			}
			for _, e := range cfg.Entries {
				if !strings.HasPrefix(e.Addr, "203.0.113.") {
					t.Fatalf("%s entry %s addr %q is not RFC 5737 203.0.113.x", path, e.Name, e.Addr)
				}
			}
			rawLS, err := json.Marshal(doc["lane_scaling"])
			if err != nil {
				t.Fatalf("%s marshal lane_scaling: %v", path, err)
			}
			var ls LaneScalingConfig
			if err := json.Unmarshal(rawLS, &ls); err != nil {
				t.Fatalf("%s unmarshal lane_scaling: %v", path, err)
			}
			if err := ls.NormalizeAndValidate(); err != nil {
				t.Fatalf("%s lane_scaling invalid: %v", path, err)
			}
			if !ls.Enabled || ls.ActiveExpress != 1 || ls.ActiveBulk != 4 || ls.HotExpress != 1 {
				t.Fatalf("%s unexpected lane_scaling: %+v", path, ls)
			}
		} else {
			// Server-specific assertions.
			if !strings.Contains(cfg.RealityPrivateKey, "directl3 keygen") || cfg.RealityDest != "www.example.com:443" {
				t.Fatalf("%s missing server placeholders or www.example.com", path)
			}
			if len(cfg.Peers) != 1 || cfg.Peers[0].AssignedIP != "198.51.100.2" {
				t.Fatalf("%s unexpected server peer config: %+v", path, cfg.Peers)
			}
		}
	}

	if layouts[0].Digest != layouts[1].Digest {
		t.Fatalf("client/server v1.3 20-slot layout digest mismatch: %08x vs %08x", layouts[0].Digest, layouts[1].Digest)
	}
}
