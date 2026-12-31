package directl3

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// --- 1. SessionDedup & Packet Helper Tests ---

func TestSessionDedupExactReuseAndStaleRejection(t *testing.T) {
	// Verify deterministicZero=true always returns 0, while production false produces varied crypto/rand values.
	if seq := NewInitialDedupSeq(true); seq != 0 {
		t.Fatalf("NewInitialDedupSeq(true) = %d, want 0", seq)
	}
	seenRand := make(map[uint16]bool)
	for i := 0; i < 16; i++ {
		seenRand[NewInitialDedupSeq(false)] = true
	}
	if len(seenRand) < 2 {
		t.Fatalf("NewInitialDedupSeq(false) produced non-random constant values: %v", seenRand)
	}

	const (
		peerID   = "peer-alpha"
		session1 = uint64(0x1111_2222_3333_4444)
		session2 = uint64(0x0000_0000_0000_9999) // Intentionally numerically smaller than session1
	)

	sd := NewSessionDedup(peerID, session1)
	if sd.PeerID() != peerID || sd.SessionID() != session1 {
		t.Fatalf("unexpected initial SessionDedup binding: peer=%q sid=%x", sd.PeerID(), sd.SessionID())
	}

	// Session 1 sends dedupID 1..25 (dual-sent: 2 copies each) starting from deterministic 0.
	seq1 := NewInitialDedupSeq(true)
	for i := 0; i < 25; i++ {
		seq1++
		if got := sd.Check(session1, seq1); got != DedupAccept {
			t.Fatalf("session1 first copy id=%d got %v, want accept", seq1, got)
		}
		if got := sd.Check(session1, seq1); got != DedupDuplicate {
			t.Fatalf("session1 second copy id=%d got %v, want duplicate", seq1, got)
		}
	}

	// Client restarts -> Session 2 binds cleanly (idempotent across lanes 0..4).
	if !sd.RotateSession(session2) {
		t.Fatal("RotateSession(session2) returned false")
	}
	if !sd.RotateSession(session2) {
		t.Fatal("idempotent RotateSession(session2) returned false")
	}
	if sd.SessionID() != session2 {
		t.Fatalf("SessionID = %x, want %x", sd.SessionID(), session2)
	}

	// Stale Session 1 MUST NOT be allowed to reclaim ownership or pass AcceptsSession.
	if !sd.IsRetiredSession(session1) {
		t.Fatal("session1 should be marked retired")
	}
	if sd.AcceptsSession(session1) {
		t.Fatal("AcceptsSession(session1) must be false after rotation")
	}
	if sd.RotateSession(session1) {
		t.Fatal("stale session1 unexpectedly reclaimed ownership via RotateSession")
	}
	if sd.RotateSession(0) {
		t.Fatal("zero sessionID unexpectedly accepted by RotateSession")
	}

	// Force EXACT dedupID = 1..25 reuse in Session 2 while interleaving delayed packets from Session 1!
	// Even if a delayed Session 1 packet arrives BEFORE Session 2's packet of the same dedupID,
	// it must return DedupStaleSession and MUST NOT pollute Session 2's ring!
	seq2 := NewInitialDedupSeq(true)
	deliveredS2 := make(map[uint16]int)
	staleBlocked := 0
	for i := 0; i < 25; i++ {
		seq2++
		// Delayed Session 1 frame arrives BEFORE Session 2's frame with identical dedupID!
		if got := sd.Check(session1, seq2); got != DedupStaleSession {
			t.Fatalf("delayed session1 packet id=%d got %v, want stale_session", seq2, got)
		}
		staleBlocked++

		// Session 2 primary copy -> MUST be accepted!
		if got := sd.Check(session2, seq2); got != DedupAccept {
			t.Fatalf("session2 primary id=%d got %v, want accept", seq2, got)
		}
		deliveredS2[seq2]++

		// Interleaved delayed Session 1 packet AFTER primary copy.
		if got := sd.Check(session1, seq2); got != DedupStaleSession {
			t.Fatalf("delayed session1 post-copy id=%d got %v, want stale_session", seq2, got)
		}
		staleBlocked++

		// Session 2 dual copy -> MUST be deduplicated!
		if got := sd.Check(session2, seq2); got != DedupDuplicate {
			t.Fatalf("session2 duplicate id=%d got %v, want duplicate", seq2, got)
		}
	}

	if staleBlocked != 50 {
		t.Fatalf("staleBlocked = %d, want 50", staleBlocked)
	}
	if len(deliveredS2) != 25 {
		t.Fatalf("unique session2 packets delivered = %d, want 25", len(deliveredS2))
	}
	for id := uint16(1); id <= 25; id++ {
		if deliveredS2[id] != 1 {
			t.Fatalf("session2 id=%d delivered %d times, want exactly 1", id, deliveredS2[id])
		}
	}

	acc, dups, stale := sd.Counts()
	if acc != 50 || dups != 50 || stale != 50 {
		t.Fatalf("Counts() = (acc=%d, dup=%d, stale=%d), want (50, 50, 50)", acc, dups, stale)
	}

	// Concurrent -race stress test.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := uint16(0); j < 200; j++ {
				if worker%2 == 0 {
					sd.Check(session2, 1000+j)
				} else {
					sd.Check(session1, 1000+j)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestSessionDedupPacketHelpersAndSockopt(t *testing.T) {
	// 1. ExtractIPv4SrcDst
	src := [4]byte{10, 88, 17, 2}
	dst := [4]byte{1, 1, 1, 1}
	pkt := buildIPv4TCP(src, dst, 42000, 443, 1, TCPFlagACK, ECNECT0, []byte("hello"))
	gotSrc, gotDst, ok := ExtractIPv4SrcDst(pkt)
	if !ok || gotSrc != src || gotDst != dst {
		t.Fatalf("ExtractIPv4SrcDst = (%v, %v, %v), want (%v, %v, true)", gotSrc, gotDst, ok, src, dst)
	}
	// Truncated / non-IPv4 / bad IHL
	if _, _, ok := ExtractIPv4SrcDst(pkt[:19]); ok {
		t.Fatal("truncated IPv4 unexpectedly succeeded")
	}
	badIHL := append([]byte(nil), pkt...)
	badIHL[0] = 0x43 // IHL=3 (12B < 20B)
	if _, _, ok := ExtractIPv4SrcDst(badIHL); ok {
		t.Fatal("IPv4 with IHL<5 unexpectedly succeeded")
	}
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60
	if _, _, ok := ExtractIPv4SrcDst(ipv6); ok {
		t.Fatal("IPv6 unexpectedly matched ExtractIPv4SrcDst")
	}

	// 2. HasECT (IPv4 + IPv6)
	for _, tc := range []struct {
		name string
		tos  uint8
		want bool
	}{
		{"v4-NotECT", 0x00, false},
		{"v4-DSCP-NotECT", 0x28, false},
		{"v4-ECT1", ECNECT1, true},
		{"v4-ECT0", ECNECT0, true},
		{"v4-DSCP-ECT0", 0x28 | ECNECT0, true},
		{"v4-CE", ECNCE, false},
	} {
		p := buildIPv4TCP(src, dst, 1234, 443, 1, TCPFlagACK, tc.tos, nil)
		if got := HasECT(p); got != tc.want {
			t.Errorf("%s: HasECT = %v, want %v", tc.name, got, tc.want)
		}
	}
	// IPv6 Traffic Class ECN bits (bits 5..4 of byte 1)
	v6NotECT := make([]byte, 40)
	v6NotECT[0] = 0x60
	v6NotECT[1] = 0x00
	if HasECT(v6NotECT) {
		t.Fatal("IPv6 Not-ECT reported HasECT=true")
	}
	v6ECT0 := make([]byte, 40)
	v6ECT0[0] = 0x60
	v6ECT0[1] = ECNECT0 << 4
	if !HasECT(v6ECT0) {
		t.Fatal("IPv6 ECT(0) reported HasECT=false")
	}
	v6ECT1 := make([]byte, 40)
	v6ECT1[0] = 0x60
	v6ECT1[1] = ECNECT1 << 4
	if !HasECT(v6ECT1) {
		t.Fatal("IPv6 ECT(1) reported HasECT=false")
	}
	if HasECT(nil) {
		t.Fatal("nil packet reported HasECT=true")
	}

	// 3. SocketTuneConfig single-lane LOWAT fairness & TCP_USER_TIMEOUT defaults
	singleLane := SocketTuneConfig{
		LaneID:       0,
		TotalLanes:   1,
		NotsentLowat: 98304,
	}
	if got := singleLane.EffectiveNotsentLowat(); got != 98304 {
		t.Fatalf("single-lane EffectiveNotsentLowat = %d, want 98304 (must NOT lock 16 KiB)", got)
	}
	if got := singleLane.EffectiveUserTimeoutMs(); got != DefaultTCPUserTimeoutMs {
		t.Fatalf("default EffectiveUserTimeoutMs = %d, want %d", got, DefaultTCPUserTimeoutMs)
	}

	multiLane0 := SocketTuneConfig{
		LaneID:        0,
		TotalLanes:    5,
		NotsentLowat:  98304,
		UserTimeoutMs: 15000,
	}
	if got := multiLane0.EffectiveNotsentLowat(); got != ExpressNotsentLowatBytes {
		t.Fatalf("multi-lane Lane 0 EffectiveNotsentLowat = %d, want %d", got, ExpressNotsentLowatBytes)
	}
	if got := multiLane0.EffectiveUserTimeoutMs(); got != 15000 {
		t.Fatalf("custom EffectiveUserTimeoutMs = %d, want 15000", got)
	}

	multiLaneBulk := SocketTuneConfig{
		LaneID:        2,
		TotalLanes:    5,
		NotsentLowat:  131072,
		UserTimeoutMs: -1,
	}
	if got := multiLaneBulk.EffectiveNotsentLowat(); got != 131072 {
		t.Fatalf("multi-lane Bulk EffectiveNotsentLowat = %d, want 131072", got)
	}
	if got := multiLaneBulk.EffectiveUserTimeoutMs(); got != 0 {
		t.Fatalf("disabled EffectiveUserTimeoutMs = %d, want 0", got)
	}
}

// --- 2. TFC AGGFRAG Packer / Unpacker / Shaper Tests ---

func makePatternPacket(tag byte, size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((int(tag)*31 + i*17) & 0xff)
	}
	return b
}

func TestTFCPackingFragmentationReassemblyAllProfiles(t *testing.T) {
	// Representative mixed traffic batch exercising:
	// - tiny ACKs (52B) that coalesce together
	// - medium DNS / control packets
	// - SubDualIP carrying a 16-bit dedupID
	// - SubControl carrying CtrlPing / CtrlPong
	// - 1380B MTU packet (fits intact in default 1424B block; fragments when explicit MaxBlock=1360)
	// - 4200B jumbo payload (exercises Start -> Cont -> Cont -> End)
	items := []TFCItem{
		{SubType: SubIPComplete, Data: makePatternPacket(1, 52)},
		{SubType: SubIPComplete, Data: makePatternPacket(2, 64)},
		{SubType: SubDualIP, DedupID: 0x1234, Data: makePatternPacket(3, 180)},
		{SubType: SubControl, Data: EncodeCtrlPing(77, 123456789)},
		{SubType: SubIPComplete, Data: makePatternPacket(4, 900)},
		{SubType: SubIPComplete, Data: makePatternPacket(5, 1380)},
		{SubType: SubIPComplete, Data: makePatternPacket(6, 4200)},
		{SubType: SubControl, Data: EncodeCtrlPong(77, 123456789)},
		{SubType: SubDualIP, DedupID: 0xabcd, Data: makePatternPacket(7, 310)},
		{SubType: SubIPComplete, Data: makePatternPacket(8, 40)},
	}

	profiles := []struct {
		name      string
		cfg       TFCConfig
		checkSize func(t *testing.T, blkLen int)
		expectChf bool
		expectFrg bool
	}{
		{
			name: "perf",
			cfg:  TFCConfig{Profile: TFCProfilePerf},
			checkSize: func(t *testing.T, blkLen int) {
				if blkLen <= SubEntryHeaderLen {
					t.Fatalf("perf block len %d too small", blkLen)
				}
			},
			expectChf: false,
			expectFrg: false,
		},
		{
			name: "stealth-bucket-default-256-512-1024-1424",
			cfg:  DefaultTFCConfig(),
			checkSize: func(t *testing.T, blkLen int) {
				allowed := map[int]bool{256: true, 512: true, 1024: true, 1424: true}
				if !allowed[blkLen] {
					t.Fatalf("stealth-bucket emitted invalid block size %d (not in [256,512,1024,1424])", blkLen)
				}
			},
			expectChf: true,
			expectFrg: true,
		},
		{
			name: "stealth-bucket-explicit-256-512-1024-1360",
			cfg: TFCConfig{
				Profile:  TFCProfileStealthBucket,
				MaxBlock: 1360,
				Buckets:  []int{256, 512, 1024, 1360},
			},
			checkSize: func(t *testing.T, blkLen int) {
				allowed := map[int]bool{256: true, 512: true, 1024: true, 1360: true}
				if !allowed[blkLen] {
					t.Fatalf("explicit-1360 stealth-bucket emitted invalid block size %d (not in [256,512,1024,1360])", blkLen)
				}
			},
			expectChf: true,
			expectFrg: true,
		},
		{
			name: "stealth-bucket-custom-512-1024-1408",
			cfg: TFCConfig{
				Profile:  TFCProfileStealthBucket,
				MaxBlock: 1408,
				Buckets:  []int{512, 1024, 1408},
			},
			checkSize: func(t *testing.T, blkLen int) {
				allowed := map[int]bool{512: true, 1024: true, 1408: true}
				if !allowed[blkLen] {
					t.Fatalf("custom stealth-bucket emitted invalid block size %d (not in [512,1024,1408])", blkLen)
				}
			},
			expectChf: true,
			expectFrg: true,
		},
		{
			name: "tfc-cbr-fixed-1360",
			cfg: TFCConfig{
				Profile:        TFCProfileCBR,
				MaxBlock:       1360,
				FixedBlockSize: 1360,
			},
			checkSize: func(t *testing.T, blkLen int) {
				if blkLen != 1360 {
					t.Fatalf("tfc-cbr emitted block size %d, MUST be strictly 1360", blkLen)
				}
			},
			expectChf: true,
			expectFrg: true,
		},
	}

	for _, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			packer, err := NewTFCPacker(tc.cfg, nil)
			if err != nil {
				t.Fatalf("NewTFCPacker failed: %v", err)
			}

			blocks, err := packer.PackBatch(items)
			if err != nil {
				t.Fatalf("PackBatch failed: %v", err)
			}
			if len(blocks) == 0 {
				t.Fatal("PackBatch returned 0 blocks")
			}

			var totalWire uint64
			var totalUnpackedChaff uint64
			var sawStart, sawCont, sawEnd bool
			reasm := NewFragReassembler(MaxPayloadSize)
			var decoded []DecodedItem

			for i, blk := range blocks {
				tc.checkSize(t, len(blk))
				totalWire += uint64(len(blk))

				// Inspect raw wire sub-entries to confirm fragmentation sub-types appear when expected.
				rawEntries, _, err := UnpackRawSubEntries(blk)
				if err != nil {
					t.Fatalf("block %d raw unpack err: %v", i, err)
				}
				for _, re := range rawEntries {
					switch re.SubType {
					case SubIPFragStart:
						sawStart = true
					case SubIPFragCont:
						sawCont = true
					case SubIPFragEnd:
						sawEnd = true
					}
				}

				gotItems, chaff, err := reasm.UnpackBlock(blk)
				if err != nil {
					t.Fatalf("block %d UnpackBlock err: %v", i, err)
				}
				totalUnpackedChaff += uint64(chaff)
				decoded = append(decoded, gotItems...)
			}

			if reasm.InProgress() {
				t.Fatal("FragReassembler still has dangling partial fragment after batch end")
			}

			// Exact zero-corruption byte-for-byte verification of all items in order!
			if len(decoded) != len(items) {
				t.Fatalf("decoded item count = %d, want %d", len(decoded), len(items))
			}
			for i, want := range items {
				got := decoded[i]
				if got.SubType != want.SubType {
					t.Fatalf("item[%d] sub_type = 0x%02x, want 0x%02x", i, got.SubType, want.SubType)
				}
				if got.DedupID != want.DedupID {
					t.Fatalf("item[%d] dedup_id = 0x%04x, want 0x%04x", i, got.DedupID, want.DedupID)
				}
				if !bytes.Equal(got.Data, want.Data) {
					t.Fatalf("item[%d] data mismatch (got len=%d want len=%d)", i, len(got.Data), len(want.Data))
				}
			}

			// Exact atomic counter accounting & byte conservation check!
			snap := packer.Stats().Snapshot()
			if snap.BlocksEmitted != uint64(len(blocks)) {
				t.Fatalf("BlocksEmitted = %d, want %d", snap.BlocksEmitted, len(blocks))
			}
			if snap.TotalWireBytes() != totalWire {
				t.Fatalf("byte conservation failed: stats TotalWireBytes=%d != actual=%d (snap=%+v)",
					snap.TotalWireBytes(), totalWire, snap)
			}
			if snap.ChaffBytes != totalUnpackedChaff {
				t.Fatalf("ChaffBytes=%d != unpacked chaff=%d", snap.ChaffBytes, totalUnpackedChaff)
			}
			if snap.ControlBytes != 26 { // two 13B CtrlPing/CtrlPong messages
				t.Fatalf("ControlBytes=%d, want 26", snap.ControlBytes)
			}
			if !tc.expectChf && snap.ChaffBytes != 0 {
				t.Fatalf("perf profile emitted %d chaff bytes, want 0", snap.ChaffBytes)
			}
			if tc.expectFrg {
				if snap.FragmentedPackets == 0 || !sawStart || !sawCont || !sawEnd {
					t.Fatalf("expected fragmentation (count=%d start=%v cont=%v end=%v)",
						snap.FragmentedPackets, sawStart, sawCont, sawEnd)
				}
				if snap.AggregatedItems == 0 {
					t.Fatalf("expected AggregatedItems > 0 for coalesced batch, got 0")
				}
			} else {
				if snap.FragmentedPackets != 0 || snap.AggregatedItems != 0 {
					t.Fatalf("perf profile should have 0 frags & 0 aggregated, got frags=%d agg=%d",
						snap.FragmentedPackets, snap.AggregatedItems)
				}
			}
		})
	}
}

func TestTFCConfigValidationAndReassemblerBounds(t *testing.T) {
	// Invalid configs must be rejected.
	badCfgs := []TFCConfig{
		{Profile: "bogus"},
		{Profile: TFCProfileStealthBucket, MaxBlock: 1360, Buckets: []int{512, 256, 1024}},    // unsorted
		{Profile: TFCProfileStealthBucket, MaxBlock: 1360, Buckets: []int{256, 256, 1024}},    // duplicate
		{Profile: TFCProfileStealthBucket, MaxBlock: 1360, Buckets: []int{256, 512, 1408}},    // > MaxBlock
		{Profile: TFCProfileCBR, MaxBlock: 1360, FixedBlockSize: 1500},                        // > MaxBlock
		{Profile: TFCProfileCBR, MaxBlock: 1360, CBRRatesBytesPerSec: []int{64000, 32000}},    // unsorted rates
		{Profile: TFCProfileCBR, MaxBlock: 1360, CBRStepIntervalMin: 30, CBRStepIntervalMax: 5},
	}
	for i, cfg := range badCfgs {
		if _, err := NewTFCPacker(cfg, nil); err == nil {
			t.Fatalf("badCfgs[%d] (%+v) unexpectedly passed validation", i, cfg)
		}
	}

	// Reassembler protocol safety & bounded buffer enforcement.
	r := NewFragReassembler(1024)

	// SubIPFragCont without Start -> error
	contOnly := []byte{SubIPFragCont, 0, 4, 1, 2, 3, 4}
	if _, _, err := r.UnpackBlock(contOnly); err == nil {
		t.Fatal("expected error on SubIPFragCont without Start")
	}

	// SubIPFragEnd without Start -> error
	endOnly := []byte{SubIPFragEnd, 0, 4, 1, 2, 3, 4}
	if _, _, err := r.UnpackBlock(endOnly); err == nil {
		t.Fatal("expected error on SubIPFragEnd without Start")
	}

	// Interleaved SubControl during active fragment MUST succeed without corrupting fragment!
	startBlk := append([]byte{SubIPFragStart, 0, 4}, []byte("ABCD")...)
	ctrlBlk := append([]byte{SubControl, 0, 13}, EncodeCtrlPong(9, 42)...)
	endBlk := append([]byte{SubIPFragEnd, 0, 4}, []byte("EFGH")...)
	if items, _, err := r.UnpackBlock(startBlk); err != nil || len(items) != 0 || !r.InProgress() {
		t.Fatalf("startBlk unexpected: items=%d inProg=%v err=%v", len(items), r.InProgress(), err)
	}
	if items, _, err := r.UnpackBlock(ctrlBlk); err != nil || len(items) != 1 || items[0].SubType != SubControl || !r.InProgress() {
		t.Fatalf("ctrlBlk mid-frag failed: items=%+v inProg=%v err=%v", items, r.InProgress(), err)
	}
	if items, _, err := r.UnpackBlock(endBlk); err != nil || len(items) != 1 || string(items[0].Data) != "ABCDEFGH" || r.InProgress() {
		t.Fatalf("endBlk reassembly failed: items=%+v inProg=%v err=%v", items, r.InProgress(), err)
	}

	// Exceeding bounded buffer ceiling (1024B) MUST fail cleanly and reset state.
	bigStart := make([]byte, 3+600)
	bigStart[0] = SubIPFragStart
	binary.BigEndian.PutUint16(bigStart[1:3], 600)
	if _, _, err := r.UnpackBlock(bigStart); err != nil {
		t.Fatalf("bigStart failed: %v", err)
	}
	bigEnd := make([]byte, 3+600)
	bigEnd[0] = SubIPFragEnd
	binary.BigEndian.PutUint16(bigEnd[1:3], 600)
	if _, _, err := r.UnpackBlock(bigEnd); err == nil {
		t.Fatal("expected bounded buffer overflow error for 1200B > 1024B")
	}
	if r.InProgress() {
		t.Fatal("FragReassembler should reset inFrag after overflow error")
	}
}

func TestTFCShaperStealthBucketGapChaffAndDormantSuppression(t *testing.T) {
	cfg := TFCConfig{
		Profile:           TFCProfileStealthBucket,
		MaxBlock:          1360,
		Buckets:           []int{256, 512, 1024, 1360},
		AggWindow:         4 * time.Millisecond,
		GapChaffMinBlocks: 2,
		GapChaffMaxBlocks: 3,
		GapChaffMinDelay:  15 * time.Millisecond,
		GapChaffMaxDelay:  30 * time.Millisecond,
	}

	var mu sync.Mutex
	var emitted [][]byte
	allowed := map[int]bool{256: true, 512: true, 1024: true, 1360: true}

	shaper, err := NewTFCShaper(cfg, func(block []byte) error {
		cp := append([]byte(nil), block...)
		mu.Lock()
		emitted = append(emitted, cp)
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- shaper.Run(ctx)
	}()

	// 1. Send a burst of 4 small packets -> must coalesce within 4ms AggWindow AND trigger 2..3 gap chaff blocks!
	for i := 0; i < 4; i++ {
		if !shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(byte(i+1), 48)}) {
			t.Fatal("enqueue failed")
		}
	}

	// Wait for burst emission + all 2..3 adaptive gap chaff blocks (~150ms max).
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if shaper.Stats().ChaffBlocks.Load() >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(60 * time.Millisecond)

	snapActive := shaper.StatsSnapshot()
	if snapActive.AggregatedItems < 2 {
		t.Fatalf("expected AggregatedItems >= 2 from 4-packet burst, got %d", snapActive.AggregatedItems)
	}
	if snapActive.ChaffBlocks < 2 || snapActive.ChaffBlocks > 3 {
		t.Fatalf("expected 2..3 WTF-PAD gap chaff blocks after burst, got %d", snapActive.ChaffBlocks)
	}

	// 2. Enable Dormant mode -> gap chaff MUST be completely disabled!
	shaper.SetDormant(true)
	chaffBeforeDormant := shaper.Stats().ChaffBlocks.Load()
	if !shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(9, 60)}) {
		t.Fatal("enqueue while dormant failed")
	}
	time.Sleep(120 * time.Millisecond)
	if got := shaper.Stats().ChaffBlocks.Load(); got != chaffBeforeDormant {
		t.Fatalf("gap chaff fired while dormant: before=%d after=%d", chaffBeforeDormant, got)
	}

	cancel()
	<-done

	// Verify EVERY emitted block obeyed bucket quantization and unpacked cleanly.
	mu.Lock()
	defer mu.Unlock()
	reasm := NewFragReassembler(MaxPayloadSize)
	recovered := 0
	for i, blk := range emitted {
		if !allowed[len(blk)] {
			t.Fatalf("emitted[%d] len=%d not in stealth-bucket set", i, len(blk))
		}
		items, _, err := reasm.UnpackBlock(blk)
		if err != nil {
			t.Fatalf("emitted[%d] unpack error: %v", i, err)
		}
		recovered += len(items)
	}
	if recovered != 5 {
		t.Fatalf("recovered %d packets from shaper output, want 5", recovered)
	}
}

func TestTFCShaperCBRFixedBlockAndSlowStepping(t *testing.T) {
	cfg := TFCConfig{
		Profile:             TFCProfileCBR,
		MaxBlock:            1360,
		FixedBlockSize:      1360,
		CBRRatesBytesPerSec: []int{34000, 136000}, // 25 blocks/s -> 100 blocks/s
		CBRInitialRateIndex: 0,
		CBRStepIntervalMin:  120 * time.Millisecond,
		CBRStepIntervalMax:  150 * time.Millisecond,
	}

	var mu sync.Mutex
	var emitted [][]byte
	shaper, err := NewTFCShaper(cfg, func(block []byte) error {
		cp := append([]byte(nil), block...)
		mu.Lock()
		emitted = append(emitted, cp)
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- shaper.Run(ctx)
	}()

	// Phase 1 (idle): emits fixed 1360B chaff blocks and holds initial rate before step window.
	time.Sleep(90 * time.Millisecond)
	if shaper.CurrentCBRRate() != 34000 {
		t.Fatalf("CBR rate changed prematurely before step window: got %d want 34000", shaper.CurrentCBRRate())
	}
	if shaper.Stats().ChaffBlocks.Load() == 0 {
		t.Fatal("expected CBR idle chaff blocks > 0 when queue empty")
	}

	// Phase 2 (sustained demand exceeding 75% of 34000 B/s): should step up to 136000 B/s after step window!
	sentPayloads := make([][]byte, 0, 12)
	for i := 0; i < 12; i++ {
		p := makePatternPacket(byte(i+10), 1500) // > 1360B -> exercises CBR fragmentation + carry-over!
		sentPayloads = append(sentPayloads, p)
		if err := shaper.EnqueueBlocking(ctx, TFCItem{SubType: SubIPComplete, Data: p}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		if shaper.CurrentCBRRate() == 136000 && shaper.CBRStepCount() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if shaper.CurrentCBRRate() != 136000 || shaper.CBRStepCount() < 1 {
		t.Fatalf("CBR failed to step up under high demand: rate=%d steps=%d",
			shaper.CurrentCBRRate(), shaper.CBRStepCount())
	}

	// Wait for all 12 real packets (18,000 payload bytes) to be emitted, then verify slow step-down when idle.
	drainDeadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(drainDeadline) {
		if shaper.Stats().PayloadBytes.Load() >= uint64(len(sentPayloads)*1500) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	stepDownDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(stepDownDeadline) {
		if shaper.CurrentCBRRate() == 34000 && shaper.CBRStepCount() >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if shaper.CurrentCBRRate() != 34000 || shaper.CBRStepCount() < 2 {
		t.Fatalf("CBR failed to step back down when idle: rate=%d steps=%d",
			shaper.CurrentCBRRate(), shaper.CBRStepCount())
	}

	// Enter Dormant -> idle chaff pauses!
	shaper.SetDormant(true)
	time.Sleep(50 * time.Millisecond)
	chaffAtSleep := shaper.Stats().ChaffBlocks.Load()
	time.Sleep(120 * time.Millisecond)
	if got := shaper.Stats().ChaffBlocks.Load(); got != chaffAtSleep {
		t.Fatalf("CBR emitted chaff while dormant: before=%d after=%d", chaffAtSleep, got)
	}

	cancel()
	<-done

	// Verify EVERY single CBR block is strictly 1360B and all 12 fragmented 1500B packets reassemble with 0 corruption!
	mu.Lock()
	defer mu.Unlock()
	reasm := NewFragReassembler(MaxPayloadSize)
	var gotPayloads [][]byte
	for i, blk := range emitted {
		if len(blk) != 1360 {
			t.Fatalf("CBR emitted[%d] size=%d, MUST be strictly 1360", i, len(blk))
		}
		items, _, err := reasm.UnpackBlock(blk)
		if err != nil {
			t.Fatalf("CBR emitted[%d] unpack error: %v", i, err)
		}
		for _, it := range items {
			if it.SubType == SubIPComplete {
				gotPayloads = append(gotPayloads, it.Data)
			}
		}
	}
	if len(gotPayloads) != len(sentPayloads) {
		t.Fatalf("CBR recovered %d packets, want %d", len(gotPayloads), len(sentPayloads))
	}
	for i := range sentPayloads {
		if !bytes.Equal(gotPayloads[i], sentPayloads[i]) {
			t.Fatalf("CBR packet[%d] corrupted during fragmentation/reassembly", i)
		}
	}
}

// --- 3. Bidirectional Health State Machine Tests (Active Blackhole + All 3 Negative Controls) ---

func TestHealthActiveTXOneWayBlackholeUnder10s(t *testing.T) {
	// Wire codec round-trip check for CtrlPing / CtrlPong.
	pingBytes := EncodeCtrlPing(42, 9876543210)
	pSeq, pMono, err := DecodeCtrlPing(pingBytes)
	if err != nil || pSeq != 42 || pMono != 9876543210 {
		t.Fatalf("CtrlPing round-trip failed: seq=%d mono=%d err=%v", pSeq, pMono, err)
	}
	pongBytes := EncodeCtrlPong(pSeq, pMono)
	rSeq, rMono, err := DecodeCtrlPong(pongBytes)
	if err != nil || rSeq != 42 || rMono != 9876543210 {
		t.Fatalf("CtrlPong round-trip failed: seq=%d mono=%d err=%v", rSeq, rMono, err)
	}
	if _, _, err := DecodeCtrlPing(pongBytes); err == nil {
		t.Fatal("DecodeCtrlPing accepted CtrlPong bytes")
	}
	if _, _, err := DecodeCtrlPong(pingBytes); err == nil {
		t.Fatal("DecodeCtrlPong accepted CtrlPing bytes")
	}

	t0 := time.Unix(1_700_000_000, 0)
	cfg := DefaultHealthConfig() // ActiveTxWindow=2s, TxSilenceProbe=3s, PongTimeout=2.5s, MaxMissedPongs=2
	h, err := NewLaneHealthAt(2, cfg, t0)
	if err != nil {
		t.Fatal(err)
	}
	if h.State() != LaneConnecting {
		t.Fatalf("initial state = %v, want connecting", h.State())
	}

	h.OnConnected(t0)
	if h.State() != LaneHealthy {
		t.Fatalf("post-connect state = %v, want healthy", h.State())
	}

	// Simulate sustained active TX (every 200ms) with a complete 1-way blackhole (ZERO RX from peer).
	var ping1At, degradedAt, ping2At, blackholedAt time.Time
	var ping1Seq, ping2Seq uint32

	for step := 1; step <= 100; step++ { // 0.1s ticks up to 10.0s
		now := t0.Add(time.Duration(step) * 100 * time.Millisecond)
		if step%2 == 0 {
			h.OnTx(now)
			// Verify strict separation: OnTx MUST NOT advance lastRxValidAt!
			if snap := h.Snapshot(); !snap.LastRxValidAt.Equal(t0) {
				t.Fatalf("OnTx polluted LastRxValidAt: got %v want %v", snap.LastRxValidAt, t0)
			}
		}

		act := h.Evaluate(now)
		if act.SendPing && ping1At.IsZero() {
			ping1At = now
			ping1Seq = act.PingSeq
			if act.Reason != "active_tx_silence" {
				t.Fatalf("ping #1 reason = %q, want active_tx_silence", act.Reason)
			}
		} else if act.SendPing && ping2At.IsZero() {
			ping2At = now
			ping2Seq = act.PingSeq
			if act.State != LaneDegraded || !act.StateChanged {
				t.Fatalf("ping #2 should coincide with Healthy->Degraded transition: %+v", act)
			}
			degradedAt = now
		}
		if act.State == LaneBlackholed && blackholedAt.IsZero() {
			blackholedAt = now
			break
		}
	}

	if ping1At.IsZero() || ping2At.IsZero() || blackholedAt.IsZero() {
		t.Fatalf("incomplete blackhole progression: ping1=%v ping2=%v blackholed=%v", ping1At, ping2At, blackholedAt)
	}
	if ping2Seq != ping1Seq+1 {
		t.Fatalf("ping seq did not advance monotonically: ping1=%d ping2=%d", ping1Seq, ping2Seq)
	}
	if d1 := ping1At.Sub(t0); d1 != 3*time.Second {
		t.Fatalf("ping #1 fired at %v, want 3s", d1)
	}
	if d2 := degradedAt.Sub(t0); d2 != 5500*time.Millisecond {
		t.Fatalf("degraded + ping #2 fired at %v, want 5.5s", d2)
	}
	detectElapsed := blackholedAt.Sub(t0)
	if detectElapsed != 8*time.Second || detectElapsed > 10*time.Second {
		t.Fatalf("blackhole detection took %v, want 8s (<= 10s)", detectElapsed)
	}
	if h.State() != LaneBlackholed {
		t.Fatalf("final state = %v, want blackholed", h.State())
	}
}

func TestHealthUnsolicitedRxDoesNotMaskInFlightPingBlackhole(t *testing.T) {
	// Scenario A: Active-TX silence triggers Ping #1 at t=3.0s; local->peer is 1-way
	// blackholed while peer->local remains open and delivers unsolicited valid frames
	// (e.g. peer downlink data or peer's own CtrlPing) every 500ms plus a bogus Pong seq.
	// Unsolicited RX MUST NOT clear probeInFlight or reset missedPongs: lane MUST reach
	// LaneDegraded at t=5.5s (Ping #2) and LaneBlackholed at t=8.0s!
	t.Run("active_tx_probe_survives_unsolicited_rx", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		cfg := DefaultHealthConfig()
		h, err := NewLaneHealthAt(1, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		h.OnConnected(t0)

		var ping1At, ping2At, blackholedAt time.Time
		for step := 1; step <= 100; step++ { // 100ms ticks up to 10s
			now := t0.Add(time.Duration(step) * 100 * time.Millisecond)
			if step%2 == 0 {
				h.OnTx(now)
			}
			// Once Ping #1 is in flight, flood unsolicited peer RX every 500ms AND a bogus seq Pong.
			if !ping1At.IsZero() && step%5 == 0 {
				h.OnRxValid(now)
				if _, ok := h.OnPong(99999, 0, now); ok {
					t.Fatal("OnPong accepted mismatched seq=99999")
				}
			}

			act := h.Evaluate(now)
			if act.SendPing && ping1At.IsZero() {
				ping1At = now
			} else if act.SendPing && ping2At.IsZero() {
				ping2At = now
				if act.State != LaneDegraded || act.Reason != "pong_timeout_retry" {
					t.Fatalf("unexpected Ping #2 action: %+v", act)
				}
			}
			if act.State == LaneBlackholed && blackholedAt.IsZero() {
				blackholedAt = now
				break
			}
		}

		if ping1At.Sub(t0) != 3*time.Second {
			t.Fatalf("ping #1 fired at %v, want 3s", ping1At.Sub(t0))
		}
		if ping2At.Sub(t0) != 5500*time.Millisecond {
			t.Fatalf("ping #2 fired at %v, want 5.5s (unsolicited RX masked Ping #1 timeout)", ping2At.Sub(t0))
		}
		if blackholedAt.Sub(t0) != 8*time.Second {
			t.Fatalf("blackholed at %v, want 8s (unsolicited RX masked 1-way TX blackhole)", blackholedAt.Sub(t0))
		}
		if h.State() != LaneBlackholed {
			t.Fatalf("final state = %v, want blackholed", h.State())
		}
	})

	// Scenario B: Idle keepalive probe in flight MUST also reach LaneBlackholed
	// if peer sends unsolicited frames while never replying with a matching CtrlPong.
	t.Run("idle_keepalive_probe_survives_unsolicited_rx", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		cfg := DefaultHealthConfig()
		cfg.IdleKeepaliveMin = 12 * time.Second
		cfg.IdleKeepaliveMax = 12 * time.Second
		h, err := NewLaneHealthAt(0, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		h.OnConnected(t0)

		// Trigger idle keepalive Ping #1 at t=12s.
		act1 := h.Evaluate(t0.Add(12 * time.Second))
		if !act1.SendPing || act1.Reason != "idle_keepalive" {
			t.Fatalf("expected idle_keepalive Ping #1 at 12s, got %+v", act1)
		}

		// Peer sends unsolicited RX during Ping #1 wait (no matching CtrlPong).
		h.OnRxValid(t0.Add(13 * time.Second))
		h.OnRxValid(t0.Add(14 * time.Second))

		// At 14.5s (12s + 2.5s PongTimeout): Ping #1 MUST time out -> LaneDegraded + Ping #2.
		act2 := h.Evaluate(t0.Add(14500 * time.Millisecond))
		if !act2.SendPing || act2.State != LaneDegraded || act2.Reason != "pong_timeout_retry" {
			t.Fatalf("expected LaneDegraded + Ping #2 at 14.5s despite unsolicited RX, got %+v", act2)
		}

		// Peer sends more unsolicited RX during Ping #2 wait.
		h.OnRxValid(t0.Add(15 * time.Second))
		h.OnRxValid(t0.Add(16 * time.Second))

		// At 17.0s (14.5s + 2.5s): Ping #2 MUST time out -> LaneBlackholed.
		act3 := h.Evaluate(t0.Add(17 * time.Second))
		if act3.State != LaneBlackholed || act3.Reason != "pong_timeout_blackholed" {
			t.Fatalf("expected LaneBlackholed at 17s despite unsolicited RX, got %+v", act3)
		}
	})
}

func TestHealthNegativeControlsZeroFalseKills(t *testing.T) {
	// Negative Control (a): Sustained asymmetric download
	// Bulk Lane 2 transmits continuously for 60s; ALL inner TCP ACKs return on Lane 0,
	// so Bulk Lane 2 receives ZERO inner data packets — ONLY directed CtrlPong replies
	// on Bulk Lane 2 when Bulk Lane 2 emits CtrlPing!
	t.Run("a_sustained_asymmetric_download", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		cfg := DefaultHealthConfig()
		bulkLane, err := NewLaneHealthAt(2, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		lane0, err := NewLaneHealthAt(0, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		bulkLane.OnConnected(t0)
		lane0.OnConnected(t0)

		type inflightPong struct {
			deliverAt time.Time
			seq       uint32
			monoNs    int64
		}
		var pending []inflightPong
		const linkRTT = 50 * time.Millisecond

		for step := 1; step <= 600; step++ { // 60s at 100ms ticks
			now := t0.Add(time.Duration(step) * 100 * time.Millisecond)

			// Sustained downlink TX on Bulk Lane 2; inner TCP ACKs arrive ONLY on Lane 0.
			bulkLane.OnTx(now)
			lane0.OnRxValid(now)

			// Deliver any scheduled CtrlPong replies on Bulk Lane 2.
			var remaining []inflightPong
			for _, p := range pending {
				if !now.Before(p.deliverAt) {
					rtt, ok := bulkLane.OnPong(p.seq, p.monoNs, p.deliverAt)
					if !ok {
						t.Fatalf("bulkLane.OnPong rejected valid seq=%d", p.seq)
					}
					if rtt != linkRTT {
						t.Fatalf("bulkLane RTT = %v, want %v", rtt, linkRTT)
					}
				} else {
					remaining = append(remaining, p)
				}
			}
			pending = remaining

			act := bulkLane.Evaluate(now)
			if act.SendPing {
				if act.Reason != "active_tx_silence" {
					t.Fatalf("unexpected ping reason during active TX: %q", act.Reason)
				}
				pending = append(pending, inflightPong{
					deliverAt: now.Add(linkRTT),
					seq:       act.PingSeq,
					monoNs:    act.PingMonoNs,
				})
			}
			if act.State != LaneHealthy {
				t.Fatalf("FALSE KILL/DEGRADE during asymmetric download at t=%v: state=%v act=%+v",
					now.Sub(t0), act.State, act)
			}
		}

		snap := bulkLane.Snapshot()
		if snap.PingsSent < 15 || snap.PongsReceived < 15 {
			t.Fatalf("expected periodic directed probes during 60s asymmetric download, got pings=%d pongs=%d",
				snap.PingsSent, snap.PongsReceived)
		}
		if snap.BlackholeCount != 0 || snap.MissedPongs != 0 {
			t.Fatalf("unexpected misses/blackholes during asymmetric download: %+v", snap)
		}
		if snap.RTT != linkRTT {
			t.Fatalf("EWMA RTT = %v, want %v", snap.RTT, linkRTT)
		}
	})

	// Negative Control (b): Extended idle period (both active-idle [12s..25s] and dormant [60s..90s]).
	t.Run("b_idle_period_active_and_dormant", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		cfg := DefaultHealthConfig()
		h, err := NewLaneHealthAt(0, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		h.OnConnected(t0)

		lastProbeAt := t0
		idleProbes := 0
		for sec := 1; sec <= 120; sec++ {
			now := t0.Add(time.Duration(sec) * time.Second)
			act := h.Evaluate(now)
			if act.SendPing {
				if act.Reason != "idle_keepalive" {
					t.Fatalf("expected idle_keepalive during idle, got %q", act.Reason)
				}
				gap := now.Sub(lastProbeAt)
				if gap < cfg.IdleKeepaliveMin || gap > cfg.IdleKeepaliveMax+time.Second {
					t.Fatalf("idle keepalive interval %v outside [%v..%v]", gap, cfg.IdleKeepaliveMin, cfg.IdleKeepaliveMax)
				}
				lastProbeAt = now
				idleProbes++
				if _, ok := h.OnPong(act.PingSeq, act.PingMonoNs, now.Add(40*time.Millisecond)); !ok {
					t.Fatal("OnPong failed on idle keepalive")
				}
			}
			if act.State != LaneHealthy {
				t.Fatalf("FALSE KILL/DEGRADE during active idle at %ds: %v", sec, act.State)
			}
		}
		if idleProbes < 4 {
			t.Fatalf("expected >=4 idle keepalives in 120s, got %d", idleProbes)
		}

		// Switch to dormant mode -> keepalive cadence widens to [60s..90s], zero false kills.
		dormantStart := t0.Add(120 * time.Second)
		h.SetDormant(true, dormantStart)
		dormantProbes := 0
		for sec := 1; sec <= 240; sec++ {
			now := dormantStart.Add(time.Duration(sec) * time.Second)
			act := h.Evaluate(now)
			if act.SendPing {
				if act.Reason != "dormant_keepalive" {
					t.Fatalf("expected dormant_keepalive while dormant, got %q", act.Reason)
				}
				dormantProbes++
				if _, ok := h.OnPong(act.PingSeq, act.PingMonoNs, now.Add(40*time.Millisecond)); !ok {
					t.Fatal("OnPong failed on dormant keepalive")
				}
			}
			if act.State != LaneHealthy {
				t.Fatalf("FALSE KILL/DEGRADE during dormant idle at +%ds: %v", sec, act.State)
			}
		}
		if dormantProbes < 2 || dormantProbes > 4 {
			t.Fatalf("expected 2..4 dormant keepalives in 240s, got %d", dormantProbes)
		}
	})

	// Negative Control (c): Moderate congestion
	// High RTT (800ms < 2.5s PongTimeout), temporary sojourn spike > 150ms (triggers Degraded then recovers),
	// AND a single transient dropped Ping #1 whose retry Ping #2 succeeds -> ZERO false Blackhole kills!
	t.Run("c_moderate_congestion", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		cfg := DefaultHealthConfig()
		h, err := NewLaneHealthAt(1, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		h.OnConnected(t0)

		// Push sojourn p95 to 180ms (> 150ms) -> enters LaneDegraded, NOT LaneBlackholed.
		for i := 0; i < 32; i++ {
			h.RecordSojourn(180 * time.Millisecond)
		}
		h.Evaluate(t0)
		if h.SojournP95Ms() < 150.0 {
			t.Fatalf("expected sojourn p95 >= 150ms, got %.2f", h.SojournP95Ms())
		}
		if h.State() != LaneDegraded {
			t.Fatalf("expected LaneDegraded under 180ms sojourn, got %v", h.State())
		}

		// Congestion eases -> sojourn drops to 20ms across ring -> recovers to LaneHealthy!
		for i := 0; i < cfg.SojournWindowSize; i++ {
			h.RecordSojourn(20 * time.Millisecond)
		}
		h.Evaluate(t0)
		if h.State() != LaneHealthy {
			t.Fatalf("expected recovery to LaneHealthy after sojourn eased, got %v", h.State())
		}

		// Active TX with 800ms congested RTT and 1 transiently lost Ping #1 -> Ping #2 succeeds -> NO Blackhole!
		var pendingSeq uint32
		var pendingMono int64
		var replyAt time.Time
		droppedFirstPing := false
		sawDegraded := false

		for step := 1; step <= 200; step++ { // 20s at 100ms ticks
			now := t0.Add(time.Duration(step) * 100 * time.Millisecond)
			h.OnTx(now)

			if pendingSeq != 0 && !now.Before(replyAt) {
				if _, ok := h.OnPong(pendingSeq, pendingMono, replyAt); !ok {
					t.Fatalf("OnPong failed for seq=%d", pendingSeq)
				}
				pendingSeq = 0
			}

			act := h.Evaluate(now)
			if act.State == LaneDegraded {
				sawDegraded = true
			}
			if act.State == LaneBlackholed {
				t.Fatalf("FALSE BLACKHOLE KILL under moderate congestion at t=%v: %+v", now.Sub(t0), act)
			}
			if act.SendPing {
				if !droppedFirstPing {
					// Drop Ping #1 once to simulate transient congestion loss.
					droppedFirstPing = true
					continue
				}
				// Reply to Ping #2 and all subsequent pings with high 800ms congested RTT.
				pendingSeq = act.PingSeq
				pendingMono = act.PingMonoNs
				replyAt = now.Add(800 * time.Millisecond)
			}
		}

		if !sawDegraded {
			t.Fatal("expected transient LaneDegraded on single lost Ping #1")
		}
		if h.State() != LaneHealthy {
			t.Fatalf("expected LaneHealthy after Ping #2 recovery, got %v", h.State())
		}
		if h.Snapshot().BlackholeCount != 0 {
			t.Fatalf("expected 0 blackholes under moderate congestion, got %d", h.Snapshot().BlackholeCount)
		}
	})
}

// --- 4. Lifecycle & Dual-Mode DormantController Tests ---

func TestDormantControllerModesAnd24hOverhead(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)

	// Mode 1: "keep_lane0" (default) — supports BOTH client-initiated AND server-initiated instant wake!
	t.Run("keep_lane0_bidirectional_wake", func(t *testing.T) {
		cfg := DefaultLifecycleConfig() // DormantMode="keep_lane0", DormantAfter=3m, Keepalive=60s..90s
		dc, err := NewDormantController(cfg, t0)
		if err != nil {
			t.Fatal(err)
		}

		// Still active at 2m59s.
		tr := dc.Evaluate(t0.Add(2*time.Minute + 59*time.Second))
		if tr.Changed || tr.Dormant || !dc.ChaffAllowed() || !dc.BulkLanesActive() {
			t.Fatalf("entered dormant prematurely at 2m59s: %+v", tr)
		}

		// Enters dormant at 3m00s: closes bulk lanes, keeps Lane 0, pauses chaff & standby probes.
		tSleep := t0.Add(3 * time.Minute)
		tr = dc.Evaluate(tSleep)
		if !tr.Changed || !tr.Dormant || !tr.CloseBulkLanes || tr.CloseLane0 || !tr.PauseChaff || !tr.PauseStandby {
			t.Fatalf("keep_lane0 sleep transition mismatch: %+v", tr)
		}
		if dc.ChaffAllowed() || dc.StandbyProbesAllowed() || dc.BulkLanesActive() || !dc.Lane0Active() {
			t.Fatal("keep_lane0 dormant capability flags incorrect")
		}

		// Wake #1: Client-initiated outbound TUN packet -> instant wake (Lane 0 already open!).
		tWakeClient := tSleep.Add(45 * time.Second)
		tr = dc.RecordClientTraffic(tWakeClient)
		if !tr.Changed || tr.Dormant || tr.WakeDir != WakeClientTx || tr.RedialLane0 || !tr.RedialBulkLanes {
			t.Fatalf("keep_lane0 client wake mismatch: %+v", tr)
		}
		if dc.IsDormant() || !dc.ChaffAllowed() || !dc.BulkLanesActive() {
			t.Fatal("controller failed to exit dormant on client traffic")
		}

		// Sleep again after another 3m idle.
		tSleep2 := tWakeClient.Add(3 * time.Minute)
		if tr := dc.Evaluate(tSleep2); !tr.Changed || !tr.Dormant {
			t.Fatalf("second sleep transition failed: %+v", tr)
		}

		// Wake #2: Server-initiated inbound TUN packet on kept Lane 0 -> instant wake!
		tWakeServer := tSleep2.Add(5 * time.Minute)
		tr = dc.RecordServerTraffic(tWakeServer)
		if !tr.Changed || tr.Dormant || tr.WakeDir != WakeServerRx || tr.RedialLane0 || !tr.RedialBulkLanes || tr.ServerWakeBlocked {
			t.Fatalf("keep_lane0 server wake mismatch: %+v", tr)
		}
		snap := dc.Snapshot()
		if snap.SleepCount != 2 || snap.WakeCount != 2 || snap.LastWakeDir != WakeServerRx {
			t.Fatalf("unexpected dormant snapshot: %+v", snap)
		}
	})

	// Mode 2: "close_all" — true 0 B/s idle, client-initiated cold wake ONLY (server wake blocked).
	t.Run("close_all_client_only_wake", func(t *testing.T) {
		cfg := DefaultLifecycleConfig()
		cfg.DormantMode = DormantModeCloseAll
		dc, err := NewDormantController(cfg, t0)
		if err != nil {
			t.Fatal(err)
		}

		tSleep := t0.Add(3 * time.Minute)
		tr := dc.Evaluate(tSleep)
		if !tr.Changed || !tr.Dormant || !tr.CloseBulkLanes || !tr.CloseLane0 || !tr.PauseChaff || !tr.PauseStandby {
			t.Fatalf("close_all sleep transition mismatch: %+v", tr)
		}
		if dc.Lane0Active() || dc.BulkLanesActive() || dc.ChaffAllowed() {
			t.Fatal("close_all must deactivate Lane 0, bulk lanes, and chaff")
		}

		// Server-initiated wake attempt during close_all MUST NOT wake (no open TCP connection).
		tr = dc.RecordServerTraffic(tSleep.Add(2 * time.Minute))
		if tr.Changed || !tr.Dormant || !tr.ServerWakeBlocked {
			t.Fatalf("close_all unexpectedly allowed server wake: %+v", tr)
		}

		// Client-initiated outbound TUN packet triggers cold wake (RedialLane0=true, RedialBulkLanes=true).
		tr = dc.RecordClientTraffic(tSleep.Add(4 * time.Minute))
		if !tr.Changed || tr.Dormant || tr.WakeDir != WakeClientTx || !tr.RedialLane0 || !tr.RedialBulkLanes {
			t.Fatalf("close_all client cold wake mismatch: %+v", tr)
		}
	})

	// 24-hour simulated idle byte overhead verification for both modes.
	t.Run("24h_simulated_idle_byte_overhead", func(t *testing.T) {
		cfg := DefaultLifecycleConfig()
		dc, err := NewDormantController(cfg, t0)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate 24h of randomized keepalives in [60s..90s].
		const (
			// Realistic outer TLS+TCP+IP wire bytes per CtrlPing / CtrlPong:
			// 52B IP/TCP + 5B TLS hdr + 16B tag + 3B subhdr + 13B CtrlPing = 89B (or ~310B with 256B bucket).
			pingBytesTLS    = 96
			pongBytesTLS    = 96
			pingBytesBucket = 310
			pongBytesBucket = 310
		)
		var elapsed time.Duration
		probes := 0
		for elapsed < 24*time.Hour {
			d := dc.NextDormantKeepaliveDelay()
			if d < 60*time.Second || d > 90*time.Second {
				t.Fatalf("dormant keepalive delay %v out of [60s..90s]", d)
			}
			elapsed += d
			if elapsed <= 24*time.Hour {
				probes++
			}
		}

		// Expected probes in 24h for uniform [60s..90s] (mean 75s): 86400/75 = 1152 (bounds [960..1440]).
		if probes < 960 || probes > 1440 {
			t.Fatalf("simulated 24h probe count %d outside mathematical bounds [960..1440]", probes)
		}

		simKeepLane0TLS := int64(probes) * int64(pingBytesTLS+pongBytesTLS)
		simKeepLane0Bucket := int64(probes) * int64(pingBytesBucket+pongBytesBucket)
		estKeepLane0TLS := EstimateDormant24hBytes(DormantModeKeepLane0, 75*time.Second, pingBytesTLS, pongBytesTLS)
		estKeepLane0Bucket := EstimateDormant24hBytes(DormantModeKeepLane0, 75*time.Second, pingBytesBucket, pongBytesBucket)
		estCloseAll := EstimateDormant24hBytes(DormantModeCloseAll, 75*time.Second, pingBytesBucket, pongBytesBucket)

		if estCloseAll != 0 {
			t.Fatalf("close_all 24h overhead = %d, want 0", estCloseAll)
		}
		// Keep-Lane-0 24h overhead must stay well under 2 MiB/day!
		if simKeepLane0TLS > 512*1024 || simKeepLane0Bucket > 2*1024*1024 {
			t.Fatalf("keep_lane0 24h overhead too high: tls=%dB bucket=%dB", simKeepLane0TLS, simKeepLane0Bucket)
		}
		// Simulated randomized 24h total must agree closely (within 10%) with analytic estimate.
		diff := simKeepLane0Bucket - estKeepLane0Bucket
		if diff < 0 {
			diff = -diff
		}
		if float64(diff)/float64(estKeepLane0Bucket) > 0.10 {
			t.Fatalf("simulated 24h bucket bytes (%d) diverged >10%% from estimate (%d)", simKeepLane0Bucket, estKeepLane0Bucket)
		}
		t.Logf("24h dormant overhead: probes=%d keep_lane0_tls=%dB (est=%dB) keep_lane0_256bucket=%dB (est=%dB) close_all=%dB",
			probes, simKeepLane0TLS, estKeepLane0TLS, simKeepLane0Bucket, estKeepLane0Bucket, estCloseAll)
	})
}

func TestLifecycleStaggeredDialAndBidirectionalRoll(t *testing.T) {
	cfg := DefaultLifecycleConfig()
	lc, err := NewLaneLifecycle(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Staggered lazy dial delays: Lane 0 == 0, Lanes 1..4 in [400ms, 3.5s] and sorted ascending.
	delays := lc.StaggeredDialDelays(5)
	if len(delays) != 5 {
		t.Fatalf("StaggeredDialDelays(5) len = %d, want 5", len(delays))
	}
	if delays[0] != 0 {
		t.Fatalf("Lane 0 dial delay = %v, want 0", delays[0])
	}
	for i := 1; i < len(delays); i++ {
		if delays[i] < DefaultLazyDialMin || delays[i] > DefaultLazyDialMax {
			t.Fatalf("Lane %d dial delay %v out of [%v..%v]", i, delays[i], DefaultLazyDialMin, DefaultLazyDialMax)
		}
		if i > 1 && delays[i] < delays[i-1] {
			t.Fatalf("StaggeredDialDelays not sorted ascending: %v", delays)
		}
	}

	// 2. Randomized MBB roll targets: Age in [6m..15m], bidirectional Bytes in [150MiB..400MiB].
	seenAges := make(map[time.Duration]bool)
	seenBytes := make(map[int64]bool)
	for i := 0; i < 32; i++ {
		rt := lc.NewRollTarget()
		if rt.MaxAge < DefaultRollAgeMin || rt.MaxAge > DefaultRollAgeMax {
			t.Fatalf("RollTarget.MaxAge %v out of [%v..%v]", rt.MaxAge, DefaultRollAgeMin, DefaultRollAgeMax)
		}
		if rt.MaxBytes < DefaultRollBytesMin || rt.MaxBytes > DefaultRollBytesMax {
			t.Fatalf("RollTarget.MaxBytes %d out of [%d..%d]", rt.MaxBytes, DefaultRollBytesMin, DefaultRollBytesMax)
		}
		seenAges[rt.MaxAge] = true
		seenBytes[rt.MaxBytes] = true
	}
	if len(seenAges) < 4 || len(seenBytes) < 4 {
		t.Fatalf("RollTarget values not randomized: unique ages=%d unique bytes=%d", len(seenAges), len(seenBytes))
	}

	// 3. ShouldRoll counts BIDIRECTIONAL (tx + rx) bytes and connection age.
	t0 := time.Unix(1_700_000_000, 0)
	target := RollTarget{MaxAge: 10 * time.Minute, MaxBytes: 200 << 20}
	if roll, _ := lc.ShouldRoll(target, t0, t0.Add(5*time.Minute), 100<<20, 99<<20); roll {
		t.Fatal("ShouldRoll triggered below both age and bidirectional byte thresholds")
	}
	// Bidirectional sum: 60 MiB tx + 140 MiB rx == 200 MiB -> MUST trigger "bytes" roll!
	if roll, reason := lc.ShouldRoll(target, t0, t0.Add(5*time.Minute), 60<<20, 140<<20); !roll || reason != "bytes" {
		t.Fatalf("ShouldRoll bidirectional bytes got (%v, %q), want (true, bytes)", roll, reason)
	}
	// Age threshold: 10m -> MUST trigger "age" roll!
	if roll, reason := lc.ShouldRoll(target, t0, t0.Add(10*time.Minute), 1024, 1024); !roll || reason != "age" {
		t.Fatalf("ShouldRoll age got (%v, %q), want (true, age)", roll, reason)
	}

	// 4. Invalid LifecycleConfig validation.
	if _, err := NewLaneLifecycle(LifecycleConfig{DormantMode: "invalid"}); err == nil {
		t.Fatal("invalid dormant_mode accepted")
	}
	if _, err := NewLaneLifecycle(LifecycleConfig{RollAgeMin: 20 * time.Minute, RollAgeMax: 10 * time.Minute}); err == nil {
		t.Fatal("inverted RollAge range accepted")
	}
	if _, err := NewLaneLifecycle(LifecycleConfig{RollBytesMin: 500, RollBytesMax: 100}); err == nil {
		t.Fatal("inverted RollBytes range accepted")
	}
}
