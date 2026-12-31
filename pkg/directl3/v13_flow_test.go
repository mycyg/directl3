package directl3

import (
	"math"
	"sync/atomic"
	"testing"
	"time"
)

func makeLayeredTestLane(t *testing.T, id int, pathID uint8, isBulk bool, sessionID uint64, sendPath *atomic.Uint32, rtt time.Duration, degraded bool) *laneSlot {
	t.Helper()
	s := makeTestHealthyLane(t, id, rtt, rtt > 0, degraded, 0)
	s.isBulk = isBulk
	s.sendPath = sendPath
	s.queue.Store(&payloadQueue{sessionID: sessionID})
	lc := &laneConn{
		slot:      s,
		laneID:    id,
		pathID:    pathID,
		sessionID: sessionID,
	}
	lc.ready.Store(uint32(Verified))
	s.active.Store(lc)
	return s
}

func TestV13FlowPinGraduationSplitAndFINRouting(t *testing.T) {
	cliIP := [4]byte{10, 88, 17, 2}
	srvIP := [4]byte{198, 51, 100, 10}
	keyC2S := FlowKey{SrcIP: cliIP, DstIP: srvIP, SrcPort: 51234, DstPort: 443, Proto: ProtoTCP}
	keyS2C := keyC2S.Reverse()

	// Verify canonical symmetry and directional distinctness.
	if keyC2S == keyS2C {
		t.Fatal("directional FlowKey must distinguish directions")
	}
	if keyC2S.Canonical() != keyS2C.Canonical() {
		t.Fatalf("canonical keys differ: %+v vs %+v", keyC2S.Canonical(), keyS2C.Canonical())
	}
	if keyC2S.SymHash() != keyS2C.SymHash() {
		t.Fatalf("SymHash mismatch: %x vs %x", keyC2S.SymHash(), keyS2C.SymHash())
	}

	synPkt := buildIPv4TCP(cliIP, srvIP, 51234, 443, 1, TCPFlagSYN, 0, nil)
	synMeta := ParseAndClassify(synPkt)
	extractedKey, ok := FlowKeyFromMeta(synMeta)
	if !ok || extractedKey != keyC2S {
		t.Fatalf("FlowKeyFromMeta = (%+v, %v), want (%+v, true)", extractedKey, ok, keyC2S)
	}

	lanes := []*laneSlot{
		makeTestHealthyLane(t, 0, 80*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 1, 80*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 2, 81*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 3, 82*time.Millisecond, true, false, 0),
	}
	v := legacyView(lanes)
	table := NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL)
	now := time.Unix(1_700_000_000, 0)

	// 1. Handshake phase stays pinned to handshake lane and refuses bulk migration.
	hsSlot, inHS := table.PickOrPinKey(keyC2S, synMeta.SymFlowHash, len(synPkt), true, false, now, lanes)
	if !inHS || hsSlot == nil || hsSlot.id == 0 {
		t.Fatalf("expected handshake bulk pin, got slot=%v inHS=%v", hsSlot, inHS)
	}
	hsLaneID := hsSlot.id
	altLaneID := 1
	if hsLaneID == 1 {
		altLaneID = 2
	}
	if table.MigrateBulk(keyC2S, synMeta.SymFlowHash, hsLaneID, altLaneID, now) {
		t.Fatal("MigrateBulk must refuse non-graduated handshake flow")
	}
	if _, _, _, ok := table.LookupGraduated(keyC2S, synMeta.SymFlowHash, now); ok {
		t.Fatal("LookupGraduated must return false before graduation")
	}

	// Cross 24 KiB handshake budget.
	for sent := len(synPkt); sent < DefaultHandshakeCoherentBytes; sent += 1380 {
		s, pin := table.PickOrPinKey(keyC2S, synMeta.SymFlowHash, 1380, false, false, now, lanes)
		if !pin || s == nil || s.id != hsLaneID {
			t.Fatalf("handshake packet jumped from lane %d to %v (pin=%v)", hsLaneID, s, pin)
		}
	}
	// Next packet is graduated.
	if s, pin := table.PickOrPinKey(keyC2S, synMeta.SymFlowHash, 1380, false, false, now, lanes); pin || s != nil {
		t.Fatalf("expected graduated flow after 24KiB, got slot=%v pin=%v", s, pin)
	}
	gradLane, lastTx, lastMig, ok := table.LookupGraduated(keyC2S, synMeta.SymFlowHash, now)
	if !ok || gradLane != hsLaneID || lastTx.IsZero() || !lastMig.IsZero() {
		t.Fatalf("LookupGraduated = (%d, %v, %v, %v), want lane %d", gradLane, lastTx, lastMig, ok, hsLaneID)
	}

	// 2. MigrateBulk updates bulkLaneID while preserving handshake laneID.
	tMig := now.Add(200 * time.Millisecond)
	if !table.MigrateBulk(keyC2S, synMeta.SymFlowHash, hsLaneID, altLaneID, tMig) {
		t.Fatalf("MigrateBulk(%d -> %d) failed", hsLaneID, altLaneID)
	}
	// Stale fromLane must fail CAS.
	if table.MigrateBulk(keyC2S, synMeta.SymFlowHash, hsLaneID, 3, tMig.Add(10*time.Millisecond)) {
		t.Fatal("MigrateBulk with stale fromLane must fail")
	}
	// Reverse directional key cannot lookup or migrate outbound bulk owner.
	if _, _, _, ok := table.LookupGraduated(keyS2C, keyS2C.SymHash(), tMig); ok {
		t.Fatal("LookupGraduated must reject reverse direction key")
	}
	if table.MigrateBulk(keyS2C, keyS2C.SymHash(), altLaneID, 3, tMig) {
		t.Fatal("MigrateBulk must reject reverse direction key")
	}

	snap, ok := table.SnapshotFlow(keyC2S, synMeta.SymFlowHash, tMig)
	if !ok || snap.HandshakeLaneID != hsLaneID || snap.BulkLaneID != altLaneID || snap.MigrationCount != 1 || snap.BulkOwnerKey != keyC2S {
		t.Fatalf("unexpected snapshot after migration: %+v (ok=%v)", snap, ok)
	}

	// 3. Reverse-direction pure ACK ObserveInbound (on Express lane 0 and old handshake lane)
	// MUST NEVER overwrite bulkLaneID.
	ackPkt := buildIPv4TCP(srvIP, cliIP, 443, 51234, 100, TCPFlagACK, 0, nil)
	ackMeta := ParseAndClassify(ackPkt)
	table.ObserveInboundKey(keyS2C, ackMeta.SymFlowHash, 0, len(ackPkt), false, false, tMig.Add(20*time.Millisecond), lanes)
	table.ObserveInboundKey(keyS2C, ackMeta.SymFlowHash, hsLaneID, len(ackPkt), false, false, tMig.Add(30*time.Millisecond), lanes)
	table.ObserveInbound(ackMeta.SymFlowHash, 0, len(ackPkt), false, tMig.Add(40*time.Millisecond), lanes)

	gotLane, _, gotMig, ok := table.LookupGraduated(keyC2S, synMeta.SymFlowHash, tMig.Add(50*time.Millisecond))
	if !ok || gotLane != altLaneID || !gotMig.Equal(tMig) {
		t.Fatalf("reverse ACK overwrote bulkLaneID: got (%d, %v, %v), want lane %d", gotLane, gotMig, ok, altLaneID)
	}

	// Bulk data follows migrated bulkLaneID through RouteView.choose.
	bulkPkt := buildIPv4TCP(cliIP, srvIP, 51234, 443, 50000, TCPFlagPSH|TCPFlagACK, 0, make([]byte, 1200))
	bulkMeta := ParseAndClassify(bulkPkt)
	chosenBulk, imm := v.choose(lanes, table, &datagramRoutes{}, bulkMeta, len(bulkPkt), tMig.Add(60*time.Millisecond))
	if imm || chosenBulk == nil || chosenBulk.id != altLaneID {
		t.Fatalf("graduated bulk data routed to %v (imm=%v), want migrated lane %d", chosenBulk, imm, altLaneID)
	}

	// 4. TCP FIN MUST follow graduated bulkLaneID (altLaneID) rather than jumping back to hsLaneID.
	finPkt := buildIPv4TCP(cliIP, srvIP, 51234, 443, 51200, TCPFlagFIN|TCPFlagACK, 0, nil)
	finMeta := ParseAndClassify(finPkt)
	finSlot, finImm := v.choose(lanes, table, &datagramRoutes{}, finMeta, len(finPkt), tMig.Add(70*time.Millisecond))
	if !finImm || finSlot == nil || finSlot.id != altLaneID {
		t.Fatalf("TCP FIN routed to %v (imm=%v), want graduated bulk lane %d (NOT handshake lane %d)", finSlot, finImm, altLaneID, hsLaneID)
	}

	// Graduated pure RST takes fast-path Express (lane 0).
	rstPkt := buildIPv4TCP(cliIP, srvIP, 51234, 443, 51201, TCPFlagRST, 0, nil)
	rstMeta := ParseAndClassify(rstPkt)
	rstSlot, rstImm := v.choose(lanes, table, &datagramRoutes{}, rstMeta, len(rstPkt), tMig.Add(75*time.Millisecond))
	if !rstImm || rstSlot == nil || rstSlot.id != 0 {
		t.Fatalf("graduated TCP RST routed to %v (imm=%v), want Express lane 0", rstSlot, rstImm)
	}

	// 5. Exact 5-tuple disambiguation under forced 32-bit SymFlowHash collision.
	const collidingHash uint32 = 0xdeadbeef
	keyA := FlowKey{SrcIP: cliIP, DstIP: srvIP, SrcPort: 40001, DstPort: 443, Proto: ProtoTCP}
	keyB := FlowKey{SrcIP: cliIP, DstIP: srvIP, SrcPort: 40002, DstPort: 443, Proto: ProtoTCP}

	slotA, _ := table.PickOrPinKey(keyA, collidingHash, 60, true, false, now, lanes)
	slotB, _ := table.PickOrPinKey(keyB, collidingHash, 60, true, false, now, lanes)
	// Graduate both flows.
	table.PickOrPinKey(keyA, collidingHash, DefaultHandshakeCoherentBytes, false, false, now, lanes)
	table.PickOrPinKey(keyB, collidingHash, DefaultHandshakeCoherentBytes, false, false, now, lanes)

	targetA := 3
	if slotA.id == 3 {
		targetA = 2
	}
	if !table.MigrateBulk(keyA, collidingHash, slotA.id, targetA, now.Add(time.Second)) {
		t.Fatalf("failed to migrate flow A from %d to %d", slotA.id, targetA)
	}
	laneA, _, _, okA := table.LookupGraduated(keyA, collidingHash, now.Add(time.Second))
	laneB, _, _, okB := table.LookupGraduated(keyB, collidingHash, now.Add(time.Second))
	if !okA || laneA != targetA {
		t.Fatalf("flow A lookup = (%d, %v), want (%d, true)", laneA, okA, targetA)
	}
	if !okB || laneB != slotB.id {
		t.Fatalf("colliding flow B was corrupted: got (%d, %v), want (%d, true)", laneB, okB, slotB.id)
	}
}

func TestV13FlowEstimateArrivalFormula(t *testing.T) {
	// Case 1: AppQueueDrain dominates OldestQueueWait.
	s1 := LaneScheduleSample{
		LaneID:              1,
		PathID:              1,
		SRTT:                100 * time.Millisecond,
		RTTVar:              10 * time.Millisecond,
		OldestQueueWait:     5 * time.Millisecond,
		PendingPayloadBytes: 10000,
		NotsentBytes:        20000,
		EffectiveRateBps:    8_000_000, // 1 byte/us -> 1000 bytes = 1ms
		RetransRatio:        0.025,     // 4 * 0.025 * 100ms = 10ms
		Healthy:             true,
	}
	// SRTT/2 (50ms) + max(5ms, (10000+1000)*8/8e6 = 11ms) + (20000*8/8e6 = 20ms) + 2*10ms (20ms) + 10ms = 111ms
	got1 := EstimateArrival(s1, 1000)
	want1 := 111 * time.Millisecond
	if got1 != want1 {
		t.Fatalf("EstimateArrival(s1) = %v, want %v", got1, want1)
	}

	// Case 2: OldestQueueWait dominates AppQueueDrain and loss penalty caps at 200ms.
	s2 := LaneScheduleSample{
		LaneID:              2,
		PathID:              1,
		SRTT:                200 * time.Millisecond,
		RTTVar:              15 * time.Millisecond,
		OldestQueueWait:     60 * time.Millisecond,
		PendingPayloadBytes: 1000,
		NotsentBytes:        0,
		EffectiveRateBps:    80_000_000, // tiny drain
		RetransRatio:        0.50,       // 4*0.5*200ms = 400ms -> capped at 200ms
		Healthy:             true,
	}
	// SRTT/2 (100ms) + 60ms + 0 + 30ms + 200ms = 390ms
	got2 := EstimateArrival(s2, 1000)
	want2 := 390 * time.Millisecond
	if got2 != want2 {
		t.Fatalf("EstimateArrival(s2) = %v, want %v", got2, want2)
	}

	// Case 3: Unmeasured lane (EffectiveRateBps == 0) does not produce NaN/Inf/overflow.
	s3 := LaneScheduleSample{
		LaneID:  3,
		PathID:  1,
		SRTT:    80 * time.Millisecond,
		RTTVar:  5 * time.Millisecond,
		Healthy: true,
	}
	got3 := EstimateArrival(s3, 1380)
	if got3 < 50*time.Millisecond || got3 > 60*time.Millisecond {
		t.Fatalf("unmeasured EstimateArrival = %v, want ~52.76ms", got3)
	}

	// Case 4: Near-zero stalled rate caps cleanly without int64 duration overflow.
	s4 := LaneScheduleSample{
		LaneID:              4,
		PathID:              1,
		SRTT:                100 * time.Millisecond,
		PendingPayloadBytes: 1 << 20,
		NotsentBytes:        1 << 20,
		EffectiveRateBps:    1.0,
		Healthy:             true,
	}
	got4 := EstimateArrival(s4, 1380)
	if got4 <= 0 || got4 > 65*time.Second {
		t.Fatalf("extreme stalled EstimateArrival overflowed or unclamped: %v", got4)
	}
}

func TestV13FlowNormalFlowletMigration(t *testing.T) {
	ev := NewFlowMigrationEvaluator(DefaultFlowScheduleConfig())
	key := FlowKey{SrcIP: [4]byte{10, 0, 0, 2}, DstIP: [4]byte{1, 1, 1, 1}, SrcPort: 50000, DstPort: 443, Proto: ProtoTCP}
	t0 := time.Unix(1_700_000_000, 0)

	// Lane 1 slow (~140ms ETA), Lane 2 fast (~55ms ETA), Lane 99 on Path 2 faster (~10ms) must be ignored!
	samples := []LaneScheduleSample{
		{
			LaneID:              1,
			PathID:              1,
			Generation:          7,
			SRTT:                100 * time.Millisecond,
			RTTVar:              10 * time.Millisecond,
			OldestQueueWait:     40 * time.Millisecond,
			PendingPayloadBytes: 16000,
			NotsentBytes:        24000,
			EffectiveRateBps:    8_000_000,
			RetransRatio:        0.02,
			Healthy:             true,
		},
		{
			LaneID:              2,
			PathID:              1,
			Generation:          7,
			SRTT:                80 * time.Millisecond,
			RTTVar:              5 * time.Millisecond,
			OldestQueueWait:     2 * time.Millisecond,
			PendingPayloadBytes: 2000,
			NotsentBytes:        4000,
			EffectiveRateBps:    30_000_000,
			RetransRatio:        0.002,
			Healthy:             true,
		},
		{
			// Different PathID: MUST NEVER be chosen!
			LaneID:           99,
			PathID:           2,
			Generation:       7,
			SRTT:             10 * time.Millisecond,
			RTTVar:           1 * time.Millisecond,
			EffectiveRateBps: 100_000_000,
			Healthy:          true,
		},
		{
			// Different Generation on same PathID: MUST NEVER be chosen!
			LaneID:           98,
			PathID:           1,
			Generation:       8,
			SRTT:             10 * time.Millisecond,
			RTTVar:           1 * time.Millisecond,
			EffectiveRateBps: 100_000_000,
			Healthy:          true,
		},
	}

	// Non-graduated flow must NEVER migrate.
	d := ev.Evaluate(FlowMigrationInput{
		Key: key, PathID: 1, Generation: 7, Graduated: false, CurrentLaneID: 1, PacketBytes: 1380,
	}, samples, t0)
	if d.ShouldMigrate {
		t.Fatal("non-graduated handshake flow must not migrate")
	}

	// In-progress AGGFRAG chain must NEVER migrate.
	d = ev.Evaluate(FlowMigrationInput{
		Key: key, PathID: 1, Generation: 7, Graduated: true, CurrentLaneID: 1, PacketBytes: 1380, FragInProgress: true,
	}, samples, t0)
	if d.ShouldMigrate {
		t.Fatal("flow with FragInProgress must not migrate")
	}

	// 3-sample confirmation requirement.
	in := FlowMigrationInput{
		Key:           key,
		PathID:        1,
		Generation:    7,
		Graduated:     true,
		CurrentLaneID: 1,
		LastDataTx:    t0.Add(-500 * time.Millisecond), // ample natural flowlet gap
		PacketBytes:   1380,
	}
	d1 := ev.Evaluate(in, samples, t0)
	if d1.ShouldMigrate || d1.ConsecutiveHit != 1 {
		t.Fatalf("sample 1: got ShouldMigrate=%v hits=%d, want false/1", d1.ShouldMigrate, d1.ConsecutiveHit)
	}
	d2 := ev.Evaluate(in, samples, t0.Add(250*time.Millisecond))
	if d2.ShouldMigrate || d2.ConsecutiveHit != 2 {
		t.Fatalf("sample 2: got ShouldMigrate=%v hits=%d, want false/2", d2.ShouldMigrate, d2.ConsecutiveHit)
	}

	// Sample 3 with active continuous burst (LastDataTx 1ms ago < flowletGap) waits in PendingDrain!
	inBurst := in
	inBurst.LastDataTx = t0.Add(499 * time.Millisecond)
	d3Wait := ev.Evaluate(inBurst, samples, t0.Add(500*time.Millisecond))
	if d3Wait.ShouldMigrate || !d3Wait.PendingDrain || d3Wait.ConsecutiveHit != 3 {
		t.Fatalf("sample 3 inside burst: got %+v, want PendingDrain=true hits=3", d3Wait)
	}

	// Once bounded drain completes (AppQueueDrained && OldLaneProgress) within 10ms, migrates cleanly to Lane 2!
	inDrained := inBurst
	inDrained.AppQueueDrained = true
	inDrained.OldLaneProgress = true
	d3Go := ev.Evaluate(inDrained, samples, t0.Add(505*time.Millisecond))
	if !d3Go.ShouldMigrate || d3Go.Reason != MigrationFlowletETA || d3Go.FromLaneID != 1 || d3Go.ToLaneID != 2 {
		t.Fatalf("expected normal flowlet migration to lane 2, got %+v", d3Go)
	}

	// Cooldown enforcement: max(1s, 4*SRTT). Test with SRTT=350ms -> cooldown = 1.4s.
	longRTT := make([]LaneScheduleSample, len(samples))
	copy(longRTT, samples)
	longRTT[0].SRTT = 350 * time.Millisecond
	tMig := t0.Add(505 * time.Millisecond)
	inCool := FlowMigrationInput{
		Key:           key,
		PathID:        1,
		Generation:    7,
		Graduated:     true,
		CurrentLaneID: 1,
		LastMigration: tMig,
		LastDataTx:    tMig,
		PacketBytes:   1380,
	}
	// At +1.2s (> 1s, < 4*350ms = 1.4s): still in cooldown!
	for i := 0; i < 4; i++ {
		dc := ev.Evaluate(inCool, longRTT, tMig.Add(1100*time.Millisecond+time.Duration(i)*20*time.Millisecond))
		if dc.ShouldMigrate {
			t.Fatalf("migrated during 4*SRTT cooldown: %+v", dc)
		}
	}
	// After 1.4s cooldown expires, 3 confirming samples trigger migration.
	var dc FlowMigrationDecision
	for i := 0; i < 3; i++ {
		dc = ev.Evaluate(inCool, longRTT, tMig.Add(1500*time.Millisecond+time.Duration(i)*250*time.Millisecond))
	}
	if !dc.ShouldMigrate || dc.ToLaneID != 2 {
		t.Fatalf("expected migration after 4*SRTT cooldown expired, got %+v", dc)
	}
}

func TestV13FlowEmergencyStallMigration(t *testing.T) {
	ev := NewFlowMigrationEvaluator(DefaultFlowScheduleConfig())
	key := FlowKey{SrcIP: [4]byte{10, 88, 17, 2}, DstIP: [4]byte{198, 51, 100, 99}, SrcPort: 54321, DstPort: 443, Proto: ProtoTCP}
	t0 := time.Unix(1_700_000_000, 0)

	// Replicate field telemetry: Lane A (ID 1) at 890 Kbps stalled vs Lane B (ID 2) at 31.5 Mbps healthy.
	laneA := LaneScheduleSample{
		LaneID:              1,
		PathID:              1,
		Generation:          3,
		SRTT:                90 * time.Millisecond, // 3*SRTT = 270ms, 2*SRTT = 180ms -> write thresh = 200ms
		RTTVar:              25 * time.Millisecond,
		OldestQueueWait:     60 * time.Millisecond,
		PendingPayloadBytes: 48 * 1024,
		NotsentBytes:        96 * 1024,
		EffectiveRateBps:    890_000, // 890 Kbps
		RetransRatio:        0.036,
		AckStallAge:         280 * time.Millisecond, // >= max(250ms, 3*90ms=270ms)
		Stalled:             true,
		Congested:           true,
		Healthy:             true,
	}
	laneB := LaneScheduleSample{
		LaneID:              2,
		PathID:              1,
		Generation:          3,
		SRTT:                84 * time.Millisecond,
		RTTVar:              5 * time.Millisecond,
		OldestQueueWait:     2 * time.Millisecond,
		PendingPayloadBytes: 4 * 1024,
		NotsentBytes:        8 * 1024,
		EffectiveRateBps:    31_500_000, // 31.5 Mbps
		RetransRatio:        0.0136,
		Healthy:             true,
	}

	// 1. Emergency ACK Stall triggers IMMEDIATELY (1 sample, even during normal cooldown & burst).
	in := FlowMigrationInput{
		Key:           key,
		PathID:        1,
		Generation:    3,
		Graduated:     true,
		CurrentLaneID: 1,
		LastDataTx:    t0.Add(-1 * time.Millisecond),
		LastMigration: t0.Add(-100 * time.Millisecond),
		PacketBytes:   1380,
	}
	dAck := ev.Evaluate(in, []LaneScheduleSample{laneA, laneB}, t0)
	if !dAck.ShouldMigrate || dAck.Reason != MigrationEmergencyAckStall || dAck.ToLaneID != 2 {
		t.Fatalf("expected immediate emergency ACK stall migration 1->2, got %+v", dAck)
	}
	if dAck.CurrentETA <= 5*dAck.CandidateETA {
		t.Fatalf("expected Lane A ETA >> Lane B ETA, got cur=%v cand=%v", dAck.CurrentETA, dAck.CandidateETA)
	}

	// 2. Emergency Write Stall: WriteAge >= max(200ms, 2*SRTT).
	laneAWrite := laneA
	laneAWrite.AckStallAge = 0
	laneAWrite.WriteAge = 210 * time.Millisecond
	dWrite := ev.Evaluate(in, []LaneScheduleSample{laneAWrite, laneB}, t0.Add(time.Second))
	if !dWrite.ShouldMigrate || dWrite.Reason != MigrationEmergencyWriteStall || dWrite.ToLaneID != 2 {
		t.Fatalf("expected immediate emergency Write stall migration 1->2, got %+v", dWrite)
	}

	// 3. Emergency Severe ETA (>=3x sustained 1s with growing backlog).
	ev2 := NewFlowMigrationEvaluator(DefaultFlowScheduleConfig())
	laneASevere := laneA
	laneASevere.AckStallAge = 0
	laneASevere.WriteAge = 0
	laneASevere.PendingPayloadBytes = 20 * 1024
	laneASevere.NotsentBytes = 40 * 1024
	inCool := in
	inCool.LastMigration = t0 // normal migration blocked by 1s cooldown

	// t=0: initial severe ETA, backlog 60 KiB.
	if d := ev2.Evaluate(inCool, []LaneScheduleSample{laneASevere, laneB}, t0); d.ShouldMigrate {
		t.Fatalf("severe ETA fired too early at t=0: %+v", d)
	}
	// t=500ms: backlog grows to 90 KiB (< 1s sustained).
	laneASevere.PendingPayloadBytes = 50 * 1024
	if d := ev2.Evaluate(inCool, []LaneScheduleSample{laneASevere, laneB}, t0.Add(500*time.Millisecond)); d.ShouldMigrate {
		t.Fatalf("severe ETA fired too early at t=500ms: %+v", d)
	}
	// t=1s: backlog grows to 110 KiB (>= 1s sustained) -> triggers emergency severe ETA!
	laneASevere.PendingPayloadBytes = 70 * 1024
	dSev := ev2.Evaluate(inCool, []LaneScheduleSample{laneASevere, laneB}, t0.Add(time.Second))
	if !dSev.ShouldMigrate || dSev.Reason != MigrationEmergencySevereETA || dSev.ToLaneID != 2 {
		t.Fatalf("expected emergency severe ETA migration at 1s, got %+v", dSev)
	}

	// If candidate is on another PathID, emergency stall MUST NOT cross paths.
	laneBOtherPath := laneB
	laneBOtherPath.PathID = 2
	if d := ev.Evaluate(in, []LaneScheduleSample{laneA, laneBOtherPath}, t0); d.ShouldMigrate {
		t.Fatalf("emergency stall must NEVER cross PathIDs: %+v", d)
	}
}

func TestV13FlowDRRFairnessUnderOverload(t *testing.T) {
	// Verify dynamic queue budgets and NOTSENT_LOWAT helpers (A4.3).
	if low := ComputeDynamicNotsentLowat(1_000_000); low != 8*1024 {
		t.Fatalf("1 Mbps lowat = %d, want clamped 8 KiB", low)
	}
	if low := ComputeDynamicNotsentLowat(50_000_000); low != 96*1024 {
		t.Fatalf("50 Mbps lowat = %d, want clamped 96 KiB", low)
	}
	if low := ComputeDynamicNotsentLowat(0); low != 32*1024 {
		t.Fatalf("unmeasured lowat = %d, want 32 KiB", low)
	}
	tgt, hard := ComputeQueueBudgets(20_000_000)
	if tgt != 62500 || hard != 187500 {
		t.Fatalf("20 Mbps budgets = (%d, %d), want (62500, 187500)", tgt, hard)
	}

	// Create 64-bucket DRR queue with 2*TunMTU quantum, tight caps to force overload.
	const (
		hardPkts  = 40
		hardBytes = 40 * DefaultTunMTU
	)
	q := NewFlowFairQueue(FlowFairQueueConfig{
		QuantumBytes:  2 * DefaultTunMTU,
		HardByteCap:   hardBytes,
		HardPacketCap: hardPkts,
	})

	// Pick distinct flow keys guaranteed to land in distinct DRR buckets (0, 1, 2, 3).
	floodFlow := FlowKey{SrcIP: [4]byte{10, 0, 0, 1}, DstIP: [4]byte{1, 1, 1, 1}, SrcPort: 1000, DstPort: 443, Proto: ProtoTCP}
	goodA := FlowKey{SrcIP: [4]byte{10, 0, 0, 2}, DstIP: [4]byte{1, 1, 1, 1}, SrcPort: 2000, DstPort: 443, Proto: ProtoTCP}
	goodB := FlowKey{SrcIP: [4]byte{10, 0, 0, 3}, DstIP: [4]byte{1, 1, 1, 1}, SrcPort: 3000, DstPort: 443, Proto: ProtoTCP}
	smallFlow := FlowKey{SrcIP: [4]byte{10, 0, 0, 4}, DstIP: [4]byte{1, 1, 1, 1}, SrcPort: 4000, DstPort: 443, Proto: ProtoTCP}

	// 1. Aggressive single-flow overload: flood 200 full-size packets.
	for i := 0; i < 200; i++ {
		q.Enqueue(FairQueueItem{Key: floodFlow, FlowHash: 1, Size: DefaultTunMTU, Meta: "flood"})
	}
	if q.Len() != hardPkts || q.Bytes() != hardBytes {
		t.Fatalf("after flood: len=%d bytes=%d, want %d/%d", q.Len(), q.Bytes(), hardPkts, hardBytes)
	}

	// 2. Well-behaved flows arrive while queue is completely full of flooder packets:
	// heaviest-bucket eviction must protect them so 100% of their packets are accepted!
	for i := 0; i < 8; i++ {
		ok, ev := q.Enqueue(FairQueueItem{Key: goodA, FlowHash: 2, Size: DefaultTunMTU, Meta: "goodA"})
		if !ok || len(ev) != 1 || ev[0].Meta != "flood" {
			t.Fatalf("goodA pkt %d: ok=%v evicted=%v, want accepted by evicting flood", i, ok, ev)
		}
		ok, ev = q.Enqueue(FairQueueItem{Key: goodB, FlowHash: 3, Size: DefaultTunMTU, Meta: "goodB"})
		if !ok || len(ev) != 1 || ev[0].Meta != "flood" {
			t.Fatalf("goodB pkt %d: ok=%v evicted=%v, want accepted by evicting flood", i, ok, ev)
		}
	}
	// Small-packet flow (200B packets) also protected.
	for i := 0; i < 12; i++ {
		ok, _ := q.Enqueue(FairQueueItem{Key: smallFlow, FlowHash: 4, Size: 200, Meta: "small"})
		if !ok {
			t.Fatalf("smallFlow pkt %d rejected under flood overload", i)
		}
	}

	// Hard caps strictly obeyed.
	if q.Len() > hardPkts || q.Bytes() > hardBytes {
		t.Fatalf("hard cap violated: len=%d/%d bytes=%d/%d", q.Len(), hardPkts, q.Bytes(), hardBytes)
	}

	// 3. DRR dequeue fairness over first 20 dequeued packets: every active flow
	// gets served fairly instead of floodFlow monopolizing head-of-line.
	servedBytes := make(map[string]int)
	servedPkts := make(map[string]int)
	for i := 0; i < 20; i++ {
		item, ok := q.Dequeue()
		if !ok {
			t.Fatalf("unexpected empty queue at dequeue %d", i)
		}
		name := item.Meta.(string)
		servedBytes[name] += item.Size
		servedPkts[name]++
	}
	for _, name := range []string{"flood", "goodA", "goodB", "small"} {
		if servedPkts[name] == 0 {
			t.Fatalf("flow %q starved during DRR service: pkts=%v bytes=%v", name, servedPkts, servedBytes)
		}
	}
	// Verify flood, goodA, goodB got closely balanced bytes (within 1 quantum = 2760B).
	maxB := max(servedBytes["flood"], max(servedBytes["goodA"], servedBytes["goodB"]))
	minB := min(servedBytes["flood"], min(servedBytes["goodA"], servedBytes["goodB"]))
	if maxB-minB > 2*DefaultTunMTU {
		t.Fatalf("DRR byte imbalance too large: bytes=%v", servedBytes)
	}

	// 4. Atomic admission check: oversized packet that cannot fit must NOT evict peers.
	qSmall := NewFlowFairQueue(FlowFairQueueConfig{QuantumBytes: 1000, HardByteCap: 2000, HardPacketCap: 10})
	qSmall.Enqueue(FairQueueItem{FlowHash: 1, Size: 1000, Meta: "A"})
	qSmall.Enqueue(FairQueueItem{FlowHash: 2, Size: 900, Meta: "B"})
	ok, ev := qSmall.Enqueue(FairQueueItem{FlowHash: 2, Size: 1500, Meta: "B-big"})
	if ok || len(ev) != 0 {
		t.Fatalf("impossible admission evicted peers: ok=%v ev=%v", ok, ev)
	}
	if qSmall.Len() != 2 || qSmall.Bytes() != 1900 {
		t.Fatalf("peer packets damaged after failed admission: len=%d bytes=%d", qSmall.Len(), qSmall.Bytes())
	}
}

func TestV13FlowRouteViewPreferredBulk(t *testing.T) {
	layout, err := NewPathLayout([]LaneSpec{
		{ID: 0, PathID: 1, Role: RoleExpress},
		{ID: 1, PathID: 1, Role: RoleBulk},
		{ID: 2, PathID: 1, Role: RoleBulk},
		{ID: 3, PathID: 1, Role: RoleBulk},
		{ID: 4, PathID: 2, Role: RoleExpress},
		{ID: 5, PathID: 2, Role: RoleBulk},
	})
	if err != nil {
		t.Fatal(err)
	}
	const sid uint64 = 42
	var activeSendPath atomic.Uint32
	activeSendPath.Store(1)
	var otherSendPath atomic.Uint32
	otherSendPath.Store(2)
	lanes := []*laneSlot{
		makeLayeredTestLane(t, 0, 1, false, sid, &activeSendPath, 80*time.Millisecond, false), // Path 1 Express
		makeLayeredTestLane(t, 1, 1, true, sid, &activeSendPath, 80*time.Millisecond, false),  // Path 1 Bulk (healthy)
		makeLayeredTestLane(t, 2, 1, true, sid, &activeSendPath, 80*time.Millisecond, true),   // Path 1 Bulk (degraded)
		makeLayeredTestLane(t, 3, 1, true, sid, &activeSendPath, 80*time.Millisecond, false),  // Path 1 Bulk (write-stalled)
		makeLayeredTestLane(t, 4, 2, false, sid, &otherSendPath, 50*time.Millisecond, false),  // Path 2 Express
		makeLayeredTestLane(t, 5, 2, true, sid, &otherSendPath, 50*time.Millisecond, false),   // Path 2 Bulk
	}
	// Mark Lane 3 write-stalled (>= max(200ms, 2*80ms) = 200ms).
	lanes[3].writeBlocked.Store(int64(250 * time.Millisecond))

	v := buildView(lanes, layout, PacketEpoch{SessionID: sid, Generation: 5, PathID: 1})

	// Strict single-PathID containment: Path 2 lanes MUST NOT appear anywhere.
	for _, s := range v.Eligible {
		if layout.Lanes[s.id].PathID != 1 {
			t.Fatalf("RouteView leaked non-active path lane %d", s.id)
		}
	}
	if len(v.Bulk) != 3 {
		t.Fatalf("len(v.Bulk) = %d, want 3 (lanes 1,2,3)", len(v.Bulk))
	}
	if len(v.PreferredBulk) != 1 || v.PreferredBulk[0].id != 1 {
		t.Fatalf("PreferredBulk = %v, want only healthy non-stalled lane 1", v.PreferredBulk)
	}
	// v.bulk() must select strictly from PreferredBulk (lane 1) regardless of hash.
	for h := uint32(0); h < 16; h++ {
		if got := v.bulk(h); got == nil || got.id != 1 {
			t.Fatalf("v.bulk(%d) = %v, want lane 1", h, got)
		}
	}

	// WithBulkFilter can exclude Lane 1 via external TCP_INFO stall signal, causing
	// BulkCandidates() and v.bulk() to fall back cleanly to Bulk without starvation!
	vFiltered := v.WithBulkFilter(func(s *laneSlot) bool { return s.id == 1 })
	if len(vFiltered.PreferredBulk) != 0 {
		t.Fatalf("expected empty PreferredBulk after filtering lane 1, got %d", len(vFiltered.PreferredBulk))
	}
	if len(vFiltered.BulkCandidates()) != len(vFiltered.Bulk) {
		t.Fatalf("BulkCandidates fallback mismatch: got %d, want %d", len(vFiltered.BulkCandidates()), len(vFiltered.Bulk))
	}
	if got := vFiltered.bulk(1); got == nil || layout.Lanes[got.id].PathID != 1 {
		t.Fatalf("fallback v.bulk returned invalid lane %v", got)
	}
}

func TestV13PathQualityGreyFailureAndPromotion(t *testing.T) {
	tr := NewPathQualityTracker(DefaultPathQualityConfig())
	t0 := time.Unix(1_700_000_000, 0)

	const (
		pathRelayA uint8 = 1
		pathRelayB uint8 = 2
		pathDirect uint8 = 4
		refRate          = 20_000_000.0 // 20 Mbps reliable baseline
	)

	// 1. Seed Relay-A healthy baseline so tracker learns 20 Mbps reference capacity.
	for i := 0; i < 3; i++ {
		ts := t0.Add(time.Duration(i) * time.Second)
		tr.RecordSample(PathTelemetrySample{
			At:            ts,
			PathID:        pathRelayA,
			SRTT:          82 * time.Millisecond,
			MinRTT:        82 * time.Millisecond,
			RTTVar:        5 * time.Millisecond,
			QueueP95:      5 * time.Millisecond,
			DeltaRetrans:  2,
			DeltaDataSegs: 1000, // 0.2%
			DeliveryBps:   refRate,
			GoodputBps:    19_000_000,
			HealthyBulk:   3,
			TotalBulk:     3,
			ActiveDemand:  true,
			Verified:      true,
		})
	}
	qA := tr.Evaluate(pathRelayA, t0.Add(2*time.Second))
	if qA.State != PathHealthy {
		t.Fatalf("initial Relay-A state = %v, want healthy", qA.State)
	}

	// 2. AppLimited / idle protection: low-demand traffic MUST NEVER trigger degradation.
	tIdle := t0.Add(15 * time.Second)
	for i := 0; i < 12; i++ {
		ts := tIdle.Add(time.Duration(i) * time.Second)
		tr.RecordSample(PathTelemetrySample{
			At:            ts,
			PathID:        pathRelayA,
			SRTT:          84 * time.Millisecond,
			MinRTT:        82 * time.Millisecond,
			RTTVar:        5 * time.Millisecond,
			QueueP95:      2 * time.Millisecond,
			DeltaRetrans:  0,
			DeltaDataSegs: 5,
			DeliveryBps:   100_000, // 100 Kbps only because app-limited/idle!
			HealthyBulk:   3,
			TotalBulk:     3,
			ActiveDemand:  false,
			AppLimited:    true,
			Verified:      true,
		})
		qIdle := tr.Evaluate(pathRelayA, ts)
		if qIdle.State != PathHealthy {
			t.Fatalf("AppLimited idle path falsely changed state to %v at +%ds", qIdle.State, i)
		}
		if !qIdle.AppLimited || qIdle.HasCapacityEvidence {
			t.Fatalf("AppLimited flags wrong: AppLimited=%v HasCap=%v", qIdle.AppLimited, qIdle.HasCapacityEvidence)
		}
	}
	// Verify AppLimited incurs ZERO CapPenalty in PathCost.
	costAppLim := PathCost(PathQuality{
		PathID: pathRelayA, SRTT: 80 * time.Millisecond, RTTVar: 5 * time.Millisecond,
		DeliveryBps: 100_000, AppLimited: true,
	}, refRate)
	if math.Abs(costAppLim-90.0) > 1e-6 {
		t.Fatalf("AppLimited PathCost = %v, want 90.0 (zero CapPenalty)", costAppLim)
	}

	// 3. Per-path isolation: blackholes/reconnects on Relay-B MUST NOT pollute Relay-A.
	tDeg := t0.Add(40 * time.Second)
	tr.RecordBlackhole(pathRelayB, tDeg)
	tr.RecordBlackhole(pathRelayB, tDeg.Add(time.Second))
	tr.RecordReconnect(pathRelayB, tDeg)
	if qCheck := tr.Evaluate(pathRelayA, tDeg.Add(time.Second)); qCheck.Blackholes60s != 0 || qCheck.Reconnects60s != 0 {
		t.Fatalf("Relay-B faults polluted Relay-A: BH=%d Reconn=%d", qCheck.Blackholes60s, qCheck.Reconnects60s)
	}

	// 4. Relay-A Grey Failure progression: Healthy -> Suspect (2 primary signals for 3s)
	// -> SoftDegraded (3.6% retrans + low delivery + 2 blackholes/60s).
	for i := 0; i <= 3; i++ {
		ts := tDeg.Add(time.Duration(i) * time.Second)
		tr.RecordSample(PathTelemetrySample{
			At:            ts,
			PathID:        pathRelayA,
			SRTT:          95 * time.Millisecond,
			MinRTT:        82 * time.Millisecond,
			RTTVar:        15 * time.Millisecond,
			QueueP95:      65 * time.Millisecond, // primary signal #1 (>=50ms)
			DeltaRetrans:  15,
			DeltaDataSegs: 1000, // 1.5% -> primary signal #2 (>=1%)
			DeliveryBps:   16_000_000,
			HealthyBulk:   3,
			TotalBulk:     3,
			ActiveDemand:  true,
			Verified:      true,
		})
		qA = tr.Evaluate(pathRelayA, ts)
		if i < 3 && qA.State != PathHealthy {
			t.Fatalf("Relay-A entered %v prematurely at +%ds (want 3s hold)", qA.State, i)
		}
	}
	if qA.State != PathSuspect {
		t.Fatalf("Relay-A state after 3s of 2 primary signals = %v, want suspect", qA.State)
	}

	// Now Relay-A suffers 3.6% retrans + 6.16 Mbps delivery + 2 blackholes/60s -> SoftDegraded!
	tSevere := tDeg.Add(5 * time.Second)
	tr.RecordBlackhole(pathRelayA, tSevere)
	tr.RecordBlackhole(pathRelayA, tSevere.Add(time.Second))
	tr.RecordReconnect(pathRelayA, tSevere)
	tr.RecordReconnect(pathRelayA, tSevere.Add(time.Second))
	tr.RecordLatePong(pathRelayA, tSevere)
	tr.RecordSample(PathTelemetrySample{
		At:            tSevere.Add(time.Second),
		PathID:        pathRelayA,
		SRTT:          110 * time.Millisecond,
		MinRTT:        82 * time.Millisecond,
		RTTVar:        20 * time.Millisecond,
		QueueP95:      130 * time.Millisecond,
		DeltaRetrans:  360,
		DeltaDataSegs: 10000, // 3.6%
		DeliveryBps:   6_160_000,
		GoodputBps:    6_000_000,
		StalledLanes:  2,
		HealthyBulk:   1,
		TotalBulk:     3,
		ActiveDemand:  true,
		Verified:      true,
	})
	qA = tr.Evaluate(pathRelayA, tSevere.Add(time.Second))
	if qA.State != PathSoftDegraded {
		t.Fatalf("Relay-A state with 3.6%% retrans + 2 blackholes = %v, want soft_degraded", qA.State)
	}

	// 5. Relay-B (degraded hot standby: 5% retrans, 27 KB/s = 216 Kbps) MUST be rejected!
	tEval := tSevere.Add(2 * time.Second)
	tr.RecordSample(PathTelemetrySample{
		At:            tEval,
		PathID:        pathRelayB,
		SRTT:          95 * time.Millisecond,
		MinRTT:        90 * time.Millisecond,
		RTTVar:        25 * time.Millisecond,
		QueueP95:      80 * time.Millisecond,
		DeltaRetrans:  50,
		DeltaDataSegs: 1000, // 5%
		DeliveryBps:   216_000,
		HealthyBulk:   1,
		TotalBulk:     1,
		ActiveDemand:  true,
		Verified:      true,
	})
	qB := tr.Evaluate(pathRelayB, tEval)
	if promote, _ := tr.ShouldPromote(qA, qB, refRate, tEval); promote {
		t.Fatalf("degraded Relay-B MUST NOT be promoted (state=%v)", qB.State)
	}
	// Even if Relay-B were hypothetically PathHealthy with terrible cost, cost gate rejects it!
	qBFakeHealthy := qB
	qBFakeHealthy.State = PathHealthy
	qBFakeHealthy.LastVerified = tEval
	for i := 0; i < 4; i++ {
		if promote, _ := tr.ShouldPromote(qA, qBFakeHealthy, refRate, tEval); promote {
			t.Fatal("high-cost Relay-B MUST be rejected by cost gate")
		}
	}

	// 6. Direct-Exit (clean candidate, freshly verified) promoted after 3 consecutive evals!
	tr.RecordSample(PathTelemetrySample{
		At:            tEval,
		PathID:        pathDirect,
		SRTT:          75 * time.Millisecond,
		MinRTT:        75 * time.Millisecond,
		RTTVar:        4 * time.Millisecond,
		QueueP95:      4 * time.Millisecond,
		DeltaRetrans:  1,
		DeltaDataSegs: 2000, // 0.05%
		DeliveryBps:   20_480_000,
		GoodputBps:    20_000_000,
		HealthyBulk:   1,
		TotalBulk:     1,
		ActiveDemand:  true,
		Verified:      true,
	})
	qDirect := tr.Evaluate(pathDirect, tEval)
	if qDirect.State != PathHealthy {
		t.Fatalf("Direct-Exit state = %v, want healthy", qDirect.State)
	}

	// Stale verification must reject promotion.
	qStale := qDirect
	qStale.LastVerified = tEval.Add(-30 * time.Second)
	if promote, _ := tr.ShouldPromote(qA, qStale, refRate, tEval); promote {
		t.Fatal("stale candidate verification must not be promoted")
	}

	// Fresh verification: requires 3 consecutive passes.
	if promote, c := tr.ShouldPromote(qA, qDirect, refRate, tEval); promote || c != 1 {
		t.Fatalf("eval 1: got (%v, %d), want (false, 1)", promote, c)
	}
	if promote, c := tr.ShouldPromote(qA, qDirect, refRate, tEval.Add(time.Second)); promote || c != 2 {
		t.Fatalf("eval 2: got (%v, %d), want (false, 2)", promote, c)
	}
	if promote, c := tr.ShouldPromote(qA, qDirect, refRate, tEval.Add(2*time.Second)); !promote || c != 3 {
		t.Fatalf("eval 3: got (%v, %d), want (true, 3)", promote, c)
	}

	// 7. Commit switch Relay-A -> Direct-Exit and verify SoftSwitchHold (30s) & RecoveryStableWindow (60s).
	tSwitch := tEval.Add(2 * time.Second)
	tr.RecordSwitch(pathRelayA, pathDirect, tSwitch)

	// Construct degraded Direct-Exit + clean Relay-A to test anti-flapping holds.
	qDirectDegraded := qA
	qDirectDegraded.PathID = pathDirect
	qDirectDegraded.LastSwitch = tSwitch
	qRelayAClean := qDirect
	qRelayAClean.PathID = pathRelayA

	// Within SoftSwitchHold (20s < 30s): blocked even for an untouched Path 3!
	qPath3Clean := qDirect
	qPath3Clean.PathID = 3
	qPath3Clean.LastVerified = tSwitch.Add(20 * time.Second)
	if promote, _ := tr.ShouldPromote(qDirectDegraded, qPath3Clean, refRate, tSwitch.Add(20*time.Second)); promote {
		t.Fatal("SoftSwitchHold (30s) violated")
	}

	// At +40s (> 30s SoftSwitchHold, < 60s RecoveryStableWindow):
	// Relay-A (switched away at tSwitch) is STILL blocked by RecoveryStableWindow (60s),
	// whereas untouched Path 3 IS allowed!
	t40 := tSwitch.Add(40 * time.Second)
	qRelayAClean.LastVerified = t40
	for i := 0; i < 4; i++ {
		if promote, _ := tr.ShouldPromote(qDirectDegraded, qRelayAClean, refRate, t40); promote {
			t.Fatal("RecoveryStableWindow (60s) violated for previously switched-away Relay-A")
		}
	}
	qPath3Clean.LastVerified = t40
	var promoted3 bool
	for i := 0; i < 3; i++ {
		promoted3, _ = tr.ShouldPromote(qDirectDegraded, qPath3Clean, refRate, t40)
	}
	if !promoted3 {
		t.Fatal("untouched Path 3 should be promotable after SoftSwitchHold (30s)")
	}

	// At +65s (>= 60s RecoveryStableWindow): Relay-A is eligible again after 3 consecutive evals.
	t65 := tSwitch.Add(65 * time.Second)
	qRelayAClean.LastVerified = t65
	var promotedBack bool
	for i := 0; i < 3; i++ {
		promotedBack, _ = tr.ShouldPromote(qDirectDegraded, qRelayAClean, refRate, t65)
	}
	if !promotedBack {
		t.Fatal("Relay-A should be promotable once RecoveryStableWindow (60s) elapsed")
	}
}

func TestV13PathQualityExactCostCapsAndRetransDeliveryRule(t *testing.T) {
	// Verify PathCost exact formula and event caps:
	// SRTT_ms(100) + 2*RTTVar_ms(20) + QueueP95_ms(30) + 4000*0.02(80)
	// + 80*min(9,5)(400) + 20*min(15,10)(200) + 10*min(20,10)(100)
	// + 200*(1 - 5e6/20e6)(150) = 1080.0
	cost := PathCost(PathQuality{
		PathID:        1,
		SRTT:          100 * time.Millisecond,
		RTTVar:        10 * time.Millisecond,
		QueueP95:      30 * time.Millisecond,
		Retrans10s:    0.02,
		Blackholes60s: 9,
		Reconnects60s: 15,
		LatePongs60s:  20,
		DeliveryBps:   5_000_000,
	}, 20_000_000)
	if math.Abs(cost-1080.0) > 1e-6 {
		t.Fatalf("PathCost = %.4f, want 1080.0", cost)
	}

	// Verify 10s rule: retrans>=2% with active demand & <50% delivery (only 1 severe signal,
	// since 45% is >= 40%) transitions to SoftDegraded at 10s, NOT at 5s!
	tr := NewPathQualityTracker(DefaultPathQualityConfig())
	tr.SetReferenceRate(1, 20_000_000)
	t0 := time.Unix(1_700_000_000, 0)
	tr.RecordVerified(1, t0)

	var q PathQuality
	for sec := 0; sec <= 10; sec++ {
		ts := t0.Add(time.Duration(sec) * time.Second)
		tr.RecordSample(PathTelemetrySample{
			At:            ts,
			PathID:        1,
			SRTT:          80 * time.Millisecond,
			MinRTT:        80 * time.Millisecond,
			RTTVar:        5 * time.Millisecond,
			QueueP95:      10 * time.Millisecond,
			DeltaRetrans:  25,
			DeltaDataSegs: 1000, // 2.5% (>= 2%)
			DeliveryBps:   9_000_000, // 45% (< 50%, >= 40% -> only primary, not severe #2)
			HealthyBulk:   3,
			TotalBulk:     3,
			ActiveDemand:  true,
			Verified:      true,
		})
		q = tr.Evaluate(1, ts)
		if sec < 10 && q.State == PathSoftDegraded {
			t.Fatalf("entered SoftDegraded too early at +%ds (want 10s hold)", sec)
		}
	}
	if q.State != PathSoftDegraded {
		t.Fatalf("state at +10s = %v, want soft_degraded", q.State)
	}
}

func TestV13FlowExpressGraduationAndFINFallback(t *testing.T) {
	// Express Lane 0 has proven RTT; Bulk lanes 1..2 start unmeasured so handshake pins to Express Lane 0.
	cliIP := [4]byte{10, 88, 17, 5}
	srvIP := [4]byte{198, 51, 100, 55}
	lanes := []*laneSlot{
		makeTestHealthyLane(t, 0, 80*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 1, 0, false, false, 0),
		makeTestHealthyLane(t, 2, 0, false, false, 0),
	}
	v := legacyView(lanes)
	table := NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL)
	now := time.Unix(1_700_000_000, 0)

	syn := buildIPv4TCP(cliIP, srvIP, 60001, 443, 1, TCPFlagSYN, 0, nil)
	synMeta := ParseAndClassify(syn)
	key, _ := FlowKeyFromMeta(synMeta)

	// Handshake pins to Express lane 0 and graduates on Express (bulkLaneID remains -1).
	s, imm := v.choose(lanes, table, &datagramRoutes{}, synMeta, len(syn), now)
	if !imm || s == nil || s.id != 0 {
		t.Fatalf("expected handshake on Express lane 0, got %v imm=%v", s, imm)
	}
	dataPkt := buildIPv4TCP(cliIP, srvIP, 60001, 443, 100, TCPFlagPSH|TCPFlagACK, 0, make([]byte, 1300))
	dataMeta := ParseAndClassify(dataPkt)
	for sent := len(syn); sent < DefaultHandshakeCoherentBytes; sent += len(dataPkt) {
		v.choose(lanes, table, &datagramRoutes{}, dataMeta, len(dataPkt), now)
	}
	// Right after graduating from Express, bulkLaneID is still unset (-1) until first bulk packet binds it.
	if _, _, _, ok := table.LookupGraduated(key, dataMeta.SymFlowHash, now); ok {
		t.Fatal("expected bulkLaneID unset immediately after Express graduation")
	}

	// First post-graduation bulk packet binds a Bulk lane via choose().
	bulkSlot, bulkImm := v.choose(lanes, table, &datagramRoutes{}, dataMeta, len(dataPkt), now.Add(10*time.Millisecond))
	if bulkImm || bulkSlot == nil || bulkSlot.id == 0 {
		t.Fatalf("expected post-graduation bulk lane > 0, got %v imm=%v", bulkSlot, bulkImm)
	}
	gotLane, _, _, ok := table.LookupGraduated(key, dataMeta.SymFlowHash, now.Add(10*time.Millisecond))
	if !ok || gotLane != bulkSlot.id {
		t.Fatalf("LookupGraduated after bulk bind = (%d, %v), want (%d, true)", gotLane, ok, bulkSlot.id)
	}

	// TCP FIN follows bound bulkLaneID rather than jumping back to Express lane 0.
	finPkt := buildIPv4TCP(cliIP, srvIP, 60001, 443, 40000, TCPFlagFIN|TCPFlagACK, 0, nil)
	finMeta := ParseAndClassify(finPkt)
	finSlot, finImm := v.choose(lanes, table, &datagramRoutes{}, finMeta, len(finPkt), now.Add(20*time.Millisecond))
	if !finImm || finSlot == nil || finSlot.id != bulkSlot.id {
		t.Fatalf("FIN routed to %v (imm=%v), want bound bulk lane %d", finSlot, finImm, bulkSlot.id)
	}

	// If the bound bulk lane leaves RouteView, FIN cleanly falls back to handshake lane 0.
	reducedView := legacyView([]*laneSlot{lanes[0], lanes[3-bulkSlot.id]})
	finFallback, finFbImm := reducedView.choose(lanes, table, &datagramRoutes{}, finMeta, len(finPkt), now.Add(30*time.Millisecond))
	if !finFbImm || finFallback == nil || finFallback.id != 0 {
		t.Fatalf("FIN fallback routed to %v (imm=%v), want handshake lane 0", finFallback, finFbImm)
	}
}

func TestV13PathQualityRecoverySmallSampleAndRatePromotion(t *testing.T) {
	tr := NewPathQualityTracker(DefaultPathQualityConfig())
	t0 := time.Unix(1_700_000_000, 0)

	// 1. Small-sample guard (<100 data segments): 2 retrans out of 10 segments MUST NOT
	// fabricate a 20% retransmission rate!
	tr.RecordSample(PathTelemetrySample{
		At:            t0,
		PathID:        1,
		SRTT:          80 * time.Millisecond,
		MinRTT:        80 * time.Millisecond,
		DeltaRetrans:  2,
		DeltaDataSegs: 10,
		ActiveDemand:  true,
		Verified:      true,
	})
	qSmall := tr.Evaluate(1, t0)
	if qSmall.Retrans10s != 0 {
		t.Fatalf("small sample (<100 segs) produced Retrans10s=%v, want 0", qSmall.Retrans10s)
	}

	// 2. Drive Path 1 into SoftDegraded, then recover cleanly:
	// SoftDegraded -> PathRecovering -> PathHealthy (sets RecoveredAt -> enforces 60s RecoveryStableWindow).
	tr.RecordBlackhole(1, t0)
	tr.RecordBlackhole(1, t0.Add(time.Second))
	tr.RecordSample(PathTelemetrySample{
		At:            t0.Add(time.Second),
		PathID:        1,
		SRTT:          180 * time.Millisecond,
		MinRTT:        80 * time.Millisecond,
		RTTVar:        20 * time.Millisecond,
		QueueP95:      140 * time.Millisecond,
		DeltaRetrans:  40,
		DeltaDataSegs: 1000,
		ActiveDemand:  true,
		Verified:      true,
	})
	if q := tr.Evaluate(1, t0.Add(time.Second)); q.State != PathSoftDegraded {
		t.Fatalf("expected SoftDegraded, got %v", q.State)
	}

	// Advance past 60s event window so old blackholes/samples expire and Path 1 is clean.
	tClean := t0.Add(65 * time.Second)
	tr.RecordSample(PathTelemetrySample{
		At:            tClean,
		PathID:        1,
		SRTT:          80 * time.Millisecond,
		MinRTT:        80 * time.Millisecond,
		RTTVar:        4 * time.Millisecond,
		QueueP95:      2 * time.Millisecond,
		DeltaRetrans:  0,
		DeltaDataSegs: 500,
		DeliveryBps:   20_000_000,
		HealthyBulk:   3,
		TotalBulk:     3,
		ActiveDemand:  true,
		Verified:      true,
	})
	qRec := tr.Evaluate(1, tClean)
	if qRec.State != PathRecovering {
		t.Fatalf("expected PathRecovering once clean, got %v", qRec.State)
	}
	// Hold clean for 10s (RecoverToHealthyDuration) -> PathHealthy with RecoveredAt set.
	tHealthy := tClean.Add(10 * time.Second)
	tr.RecordSample(PathTelemetrySample{
		At:            tHealthy,
		PathID:        1,
		SRTT:          80 * time.Millisecond,
		MinRTT:        80 * time.Millisecond,
		RTTVar:        4 * time.Millisecond,
		QueueP95:      2 * time.Millisecond,
		DeltaRetrans:  0,
		DeltaDataSegs: 500,
		DeliveryBps:   20_000_000,
		HealthyBulk:   3,
		TotalBulk:     3,
		ActiveDemand:  true,
		Verified:      true,
	})
	qHealthy := tr.Evaluate(1, tHealthy)
	if qHealthy.State != PathHealthy || !qHealthy.RecoveredAt.Equal(tHealthy) {
		t.Fatalf("expected PathHealthy with RecoveredAt=%v, got state=%v recoveredAt=%v", tHealthy, qHealthy.State, qHealthy.RecoveredAt)
	}

	// 3. Rate-based promotion: candRate >= 1.5*activeRate with acceptable RTT/stability
	// promotes even when PathCost delta alone is < 25%.
	tPromo := tHealthy.Add(70 * time.Second) // > 60s RecoveryStableWindow
	activeDeg := PathQuality{
		PathID:        2,
		State:         PathSoftDegraded,
		SRTT:          80 * time.Millisecond,
		RTTVar:        5 * time.Millisecond,
		Retrans10s:    0.005,
		DeliveryBps:   10_000_000,
		LastVerified:  tPromo,
	}
	candFaster := PathQuality{
		PathID:        3,
		State:         PathHealthy,
		SRTT:          95 * time.Millisecond, // acceptable RTT (<= 1.5*80ms + 30ms)
		RTTVar:        5 * time.Millisecond,
		Retrans10s:    0.001,
		DeliveryBps:   16_000_000, // 1.6x >= 1.5x
		LastVerified:  tPromo,
	}
	var promoted bool
	for i := 0; i < 3; i++ {
		promoted, _ = tr.ShouldPromote(activeDeg, candFaster, 0, tPromo)
	}
	if !promoted {
		t.Fatal("expected rate-based promotion (1.6x rate with acceptable RTT) after 3 evals")
	}
}
