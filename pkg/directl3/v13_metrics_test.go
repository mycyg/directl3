package directl3

import (
	"encoding/json"
	"errors"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestV13MetricsTrackerWraparound(t *testing.T) {
	tr := NewTCPMetricsTracker(42)
	t0 := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)

	// Baseline near uint32 wrap boundary for DataSegsOut and TotalRetrans.
	m0 := tr.Observe(TCPSample{
		At:              t0,
		Valid:           true,
		MSS:             1368,
		SRTTUs:          82000,
		RTTVarUs:        6000,
		MinRTTUs:        80000,
		RTOUs:           280000,
		SndCwnd:         120,
		Unacked:         20,
		NotsentBytes:    16384,
		BytesAcked:      1_000_000,
		BytesReceived:   500_000,
		BytesRetrans:    10_000,
		DataSegsOut:     math.MaxUint32 - 63, // wraps cleanly after +160 segs -> 96
		TotalRetrans:    math.MaxUint32 - 1,  // wraps cleanly after +4 retrans -> 2
		DeliveryRateBps: 8_000_000,
	})
	if m0.ConnInstanceID != 42 || !m0.Sample.Valid {
		t.Fatalf("unexpected baseline metrics: %+v", m0)
	}

	// Advance 250ms: +160 data segs (wrap), +4 retrans (wrap), +200_000B acked, +5_000B retrans.
	m1 := tr.Observe(TCPSample{
		At:              t0.Add(250 * time.Millisecond),
		Valid:           true,
		MSS:             1368,
		SRTTUs:          84000,
		RTTVarUs:        6500,
		MinRTTUs:        80000,
		RTOUs:           285000,
		SndCwnd:         100,
		Unacked:         25,
		NotsentBytes:    16384,
		BytesAcked:      1_200_000,
		BytesReceived:   510_000,
		BytesRetrans:    15_000,
		DataSegsOut:     96, // (MaxUint32 - 63) + 160 mod 2^32 = 96
		TotalRetrans:    2,  // (MaxUint32 - 1) + 4 mod 2^32 = 2
		DeliveryRateBps: 8_000_000,
	})

	wantRatio := 4.0 / 160.0 // 0.025 (2.5%)
	if math.Abs(m1.RetransRatio-wantRatio) > 1e-9 {
		t.Fatalf("RetransRatio = %.6f, want %.6f", m1.RetransRatio, wantRatio)
	}
	if m1.RetransSampleSegs != 160 {
		t.Fatalf("RetransSampleSegs = %d, want 160", m1.RetransSampleSegs)
	}
	wantByteRate := 5_000.0 / (200_000.0 + 5_000.0)
	if math.Abs(m1.RetransByteRate-wantByteRate) > 1e-9 {
		t.Fatalf("RetransByteRate = %.6f, want %.6f", m1.RetransByteRate, wantByteRate)
	}
	wantAckRate := float64(200_000*8) / 0.25 // 6.4 Mbps
	if math.Abs(m1.AckRateBps-wantAckRate) > 1e-6 {
		t.Fatalf("AckRateBps = %.2f, want %.2f", m1.AckRateBps, wantAckRate)
	}
	if m1.DeliveryRateBps != 8_000_000 {
		t.Fatalf("DeliveryRateBps = %.2f, want 8000000", m1.DeliveryRateBps)
	}
	if !m1.TxProgress || !m1.RxProgress || !m1.TxOutstanding {
		t.Fatalf("expected TxProgress, RxProgress, TxOutstanding all true: %+v", m1)
	}
	if m1.Stalled {
		t.Fatalf("lane with active ACK progress should not be stalled: %+v", m1)
	}
	if !m1.Congested {
		t.Fatalf("lane with 2.5%% retrans (>= 1.5%%) should be flagged Congested")
	}
}

func TestV13MetricsTrackerSmallSampleMerge(t *testing.T) {
	tr := NewTCPMetricsTracker(7)
	t0 := time.Date(2026, 12, 31, 9, 5, 0, 0, time.UTC)

	tr.Observe(TCPSample{
		At:              t0,
		Valid:           true,
		SRTTUs:          80000,
		BytesAcked:      10_000,
		BytesRetrans:    0,
		DataSegsOut:     10,
		TotalRetrans:    0,
		DeliveryRateBps: 20_000_000,
	})

	// Three small windows of 30 segs each (cumulative 90 < 100), including 3 cumulative retransmits
	// occurring in the first step. Must NOT publish a noisy RetransRatio or mark Congested before 100 segs.
	for i := 1; i <= 3; i++ {
		m := tr.Observe(TCPSample{
			At:              t0.Add(time.Duration(i) * 250 * time.Millisecond),
			Valid:           true,
			SRTTUs:          80000,
			BytesAcked:      10_000 + uint64(i)*40_000,
			BytesRetrans:    4000,
			DataSegsOut:     10 + uint32(i)*30,
			TotalRetrans:    3,
			DeliveryRateBps: 20_000_000,
		})
		if m.RetransRatio != 0 || m.RetransSampleSegs != 0 {
			t.Fatalf("step %d (<100 segs): premature RetransRatio=%.4f (segs=%d)", i, m.RetransRatio, m.RetransSampleSegs)
		}
		if m.Congested {
			t.Fatalf("step %d (<100 segs): small sample must not trigger Congested", i)
		}
	}

	// Fourth step adds 30 segs (cumulative 120 >= 100) and 0 more retrans -> 3/120 = 2.5%.
	m4 := tr.Observe(TCPSample{
		At:              t0.Add(1000 * time.Millisecond),
		Valid:           true,
		SRTTUs:          80000,
		BytesAcked:      10_000 + 160_000,
		BytesRetrans:    4000,
		DataSegsOut:     10 + 120,
		TotalRetrans:    3,
		DeliveryRateBps: 20_000_000,
	})
	wantRatio := 3.0 / 120.0
	if math.Abs(m4.RetransRatio-wantRatio) > 1e-9 {
		t.Fatalf("merged RetransRatio = %.6f, want %.6f", m4.RetransRatio, wantRatio)
	}
	if m4.RetransSampleSegs != 120 {
		t.Fatalf("RetransSampleSegs = %d, want 120", m4.RetransSampleSegs)
	}
	wantByteRate := 4000.0 / (160_000.0 + 4000.0)
	if math.Abs(m4.RetransByteRate-wantByteRate) > 1e-9 {
		t.Fatalf("merged RetransByteRate = %.6f, want %.6f", m4.RetransByteRate, wantByteRate)
	}
	if !m4.Congested {
		t.Fatalf("expected Congested=true once merged 120-seg window reaches 2.5%% retrans")
	}

	// Next clean small window (50 segs < 100) retains previous published ratio until 100 segs complete.
	m5 := tr.Observe(TCPSample{
		At:              t0.Add(1250 * time.Millisecond),
		Valid:           true,
		SRTTUs:          80000,
		BytesAcked:      10_000 + 230_000,
		BytesRetrans:    4000,
		DataSegsOut:     10 + 170,
		TotalRetrans:    3,
		DeliveryRateBps: 20_000_000,
	})
	if math.Abs(m5.RetransRatio-wantRatio) > 1e-9 {
		t.Fatalf("sub-window should retain previous published RetransRatio %.6f, got %.6f", wantRatio, m5.RetransRatio)
	}

	// Another 60 clean segs completes the new window (110 segs, 0 retrans) -> clears congestion.
	m6 := tr.Observe(TCPSample{
		At:              t0.Add(1500 * time.Millisecond),
		Valid:           true,
		SRTTUs:          80000,
		BytesAcked:      10_000 + 310_000,
		BytesRetrans:    4000,
		DataSegsOut:     10 + 230,
		TotalRetrans:    3,
		DeliveryRateBps: 20_000_000,
	})
	if m6.RetransRatio != 0 || m6.RetransSampleSegs != 110 {
		t.Fatalf("clean window expected RetransRatio=0 segs=110, got %.6f segs=%d", m6.RetransRatio, m6.RetransSampleSegs)
	}
	if m6.Congested {
		t.Fatalf("expected Congested=false after clean 110-seg window")
	}
}

func TestV13MetricsTrackerAppLimited(t *testing.T) {
	tr := NewTCPMetricsTracker(99)
	t0 := time.Date(2026, 12, 31, 9, 10, 0, 0, time.UTC)

	tr.Observe(TCPSample{
		At:              t0,
		Valid:           true,
		SRTTUs:          80000,
		BytesAcked:      0,
		DeliveryRateBps: 20_000_000, // 20 Mbps
		AppLimited:      false,
	})
	mFull := tr.Observe(TCPSample{
		At:              t0.Add(250 * time.Millisecond),
		Valid:           true,
		SRTTUs:          80000,
		BytesAcked:      625_000, // 20 Mbps over 250ms
		DeliveryRateBps: 20_000_000,
		AppLimited:      false,
	})
	if mFull.EffectiveRateBps < 19_000_000 {
		t.Fatalf("expected EffectiveRateBps ~20Mbps, got %.2f", mFull.EffectiveRateBps)
	}

	// Switch to low-demand AppLimited traffic (~32 Kbps): must flag AppLimited and
	// must NOT decay EffectiveRateBps down as if link capacity collapsed.
	mLow := tr.Observe(TCPSample{
		At:              t0.Add(500 * time.Millisecond),
		Valid:           true,
		SRTTUs:          80000,
		BytesAcked:      626_000, // +1000B in 250ms = 32 Kbps
		DeliveryRateBps: 32_000,
		AppLimited:      true,
	})
	if !mLow.AppLimited {
		t.Fatalf("expected AppLimited=true")
	}
	if mLow.EffectiveRateBps < 19_000_000 {
		t.Fatalf("AppLimited traffic must not decay EffectiveRateBps: got %.2f", mLow.EffectiveRateBps)
	}
}

func TestV13MetricsTrackerStallZeroDivAndReset(t *testing.T) {
	tr := NewTCPMetricsTracker(100)
	t0 := time.Date(2026, 12, 31, 9, 15, 0, 0, time.UTC)

	// Start completely idle.
	tr.Observe(TCPSample{
		At:            t0,
		Valid:         true,
		SRTTUs:        80000, // 80ms -> stall threshold max(250ms, 240ms) = 250ms
		Unacked:       0,
		NotsentBytes:  0,
		BytesAcked:    5000,
		BytesReceived: 1000,
	})

	// 10s later, traffic begins (Unacked > 0, NotsentBytes > 0, zero rates so far).
	// Must NOT instantaneously stall and must NOT divide by zero.
	tStart := t0.Add(10 * time.Second)
	mStart := tr.Observe(TCPSample{
		At:            tStart,
		Valid:         true,
		SRTTUs:        80000,
		Unacked:       5,
		NotsentBytes:  32768,
		BytesAcked:    5000,
		BytesReceived: 1000,
	})
	if mStart.Stalled || mStart.AckStallAge != 0 {
		t.Fatalf("idle->active transition must not trigger instant stall: %+v", mStart)
	}
	if math.IsNaN(mStart.AckRateBps) || math.IsInf(mStart.AckRateBps, 0) || mStart.KernelQueueDelay < 0 {
		t.Fatalf("invalid numeric output on zero-rate sample: %+v", mStart)
	}

	// +150ms with zero ACK progress, even with RX arriving: not stalled yet, queue delay uses stall age.
	m150 := tr.Observe(TCPSample{
		At:             tStart.Add(150 * time.Millisecond),
		Valid:          true,
		SRTTUs:         80000,
		Unacked:        5,
		NotsentBytes:   32768,
		BytesAcked:     5000,
		BytesReceived:  2000,
		LastDataRecvMs: 20,
	})
	if m150.Stalled {
		t.Fatalf("150ms < 250ms threshold should not be stalled yet: %+v", m150)
	}
	if !m150.RxProgress || m150.TxProgress {
		t.Fatalf("expected RxProgress=true, TxProgress=false: %+v", m150)
	}
	if m150.KernelQueueDelay < 150*time.Millisecond {
		t.Fatalf("zero-ACK-rate KernelQueueDelay should reflect stall age >=150ms, got %v", m150.KernelQueueDelay)
	}

	// +300ms with still zero ACK progress (even though RX kept advancing) -> Stalled & Congested!
	m300 := tr.Observe(TCPSample{
		At:             tStart.Add(300 * time.Millisecond),
		Valid:          true,
		SRTTUs:         80000,
		Unacked:        5,
		NotsentBytes:   32768,
		BytesAcked:     5000,
		BytesReceived:  3000,
		LastDataRecvMs: 10,
	})
	if !m300.Stalled || !m300.Congested {
		t.Fatalf("300ms >= 250ms without ACK progress must set Stalled & Congested: %+v", m300)
	}
	if m300.AckStallAge != 300*time.Millisecond {
		t.Fatalf("AckStallAge = %v, want 300ms", m300.AckStallAge)
	}
	if m300.KernelQueueDelay < 300*time.Millisecond {
		t.Fatalf("KernelQueueDelay = %v, want >= 300ms", m300.KernelQueueDelay)
	}

	// Duplicate/non-advancing timestamp must not panic or divide by zero.
	mDup := tr.Observe(TCPSample{
		At:           tStart.Add(300 * time.Millisecond),
		Valid:        true,
		SRTTUs:       80000,
		Unacked:      5,
		NotsentBytes: 32768,
		BytesAcked:   5000,
	})
	if math.IsNaN(mDup.AckRateBps) || math.IsInf(mDup.AckRateBps, 0) {
		t.Fatalf("zero dt produced NaN/Inf AckRateBps")
	}

	// Write stall with application WriteAge >= max(200ms, 2*SRTT).
	mWrite := tr.Update(TCPSample{
		At:            tStart.Add(400 * time.Millisecond),
		Valid:         true,
		SRTTUs:        80000,
		Unacked:       1,
		BytesAcked:    6000, // ACK moved, but write is blocked 250ms >= 200ms
		BytesReceived: 3000,
	}, true, 250*time.Millisecond)
	if !mWrite.Stalled || mWrite.WriteAge != 250*time.Millisecond {
		t.Fatalf("write stall >=200ms should mark Stalled=true: %+v", mWrite)
	}

	// Invalid sample preserves ConnInstanceID and handles writeInFlight safely.
	mInvalid := tr.Update(TCPSample{Valid: false}, false, 0)
	if mInvalid.Sample.Valid || mInvalid.ConnInstanceID != 100 {
		t.Fatalf("unexpected invalid sample result: %+v", mInvalid)
	}

	// Reset on reconnect: never inherits old counters, stall state, or retrans ratios.
	tr.Reset(101)
	mReset := tr.Latest()
	if mReset.ConnInstanceID != 101 || mReset.Stalled || mReset.Congested || mReset.RetransRatio != 0 || mReset.EffectiveRateBps != 0 {
		t.Fatalf("Reset leaked state from prior connection: %+v", mReset)
	}

	// High-SRTT stall threshold scaling (SRTT=150ms -> 3*SRTT = 450ms).
	tr.Observe(TCPSample{At: t0, Valid: true, SRTTUs: 150000, Unacked: 4, BytesAcked: 100})
	mHigh300 := tr.Observe(TCPSample{At: t0.Add(300 * time.Millisecond), Valid: true, SRTTUs: 150000, Unacked: 4, BytesAcked: 100})
	if mHigh300.Stalled {
		t.Fatalf("300ms < 3*150ms (450ms) should not be stalled yet")
	}
	mHigh500 := tr.Observe(TCPSample{At: t0.Add(500 * time.Millisecond), Valid: true, SRTTUs: 150000, Unacked: 4, BytesAcked: 100})
	if !mHigh500.Stalled {
		t.Fatalf("500ms >= 3*150ms (450ms) should be stalled")
	}
}

func TestV13MetricsTrackerConcurrentRace(t *testing.T) {
	tr := NewTCPMetricsTracker(1)
	base := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if id == 3 && i%25 == 0 {
					tr.Reset(uint64(i + 2))
					continue
				}
				tr.Update(TCPSample{
					At:              base.Add(time.Duration(i*50) * time.Millisecond),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          80000,
					Unacked:         4,
					NotsentBytes:    8192,
					BytesAcked:      uint64(i * 1500),
					DataSegsOut:     uint32(i * 2),
					DeliveryRateBps: 10_000_000,
				}, false, 0)
				_ = tr.Latest()
			}
		}(g)
	}
	wg.Wait()
}

func TestV13MetricsReadTCPSampleAndIntervals(t *testing.T) {
	if _, err := ReadTCPSample(nil); !errors.Is(err, ErrTCPInfoUnavailable) {
		t.Fatalf("ReadTCPSample(nil) err = %v, want ErrTCPInfoUnavailable", err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, err := ReadTCPSample(c1); !errors.Is(err, ErrTCPInfoUnavailable) {
		t.Fatalf("ReadTCPSample(net.Pipe) err = %v, want ErrTCPInfoUnavailable", err)
	}

	if got := TCPMetricsSamplingInterval(true, true, false); got != 100*time.Millisecond {
		t.Fatalf("suspect interval = %v, want 100ms", got)
	}
	if got := TCPMetricsSamplingInterval(true, false, false); got != 250*time.Millisecond {
		t.Fatalf("active interval = %v, want 250ms", got)
	}
	if got := TCPMetricsSamplingInterval(false, false, false); got != time.Second {
		t.Fatalf("idle interval = %v, want 1s", got)
	}
	if got := TCPMetricsSamplingInterval(false, false, true); got != 2*time.Second {
		t.Fatalf("hot standby interval = %v, want 2s", got)
	}
}

func TestV13BlockBudgetTransportAndDualCap(t *testing.T) {
	tests := []struct {
		tr   string
		want int
		ok   bool
	}{
		{TransportRealityStd, 24, true},
		{FramerReality, 24, true},
		{"", 24, true},
		{TransportLowEntropy, 19, true},
		{TransportConnectIP, 0, false},
		{"custom-unknown", 0, false},
	}
	for _, tc := range tests {
		got, ok := TransportOuterOverhead(tc.tr)
		if got != tc.want || ok != tc.ok {
			t.Errorf("TransportOuterOverhead(%q) = (%d, %v), want (%d, %v)", tc.tr, got, ok, tc.want, tc.ok)
		}
	}

	// Preserve-IP dual-cap on reality-std at MSS=1368: 1368 - 24 = 1344 (8B aligned), LegacyCap = 1424.
	b := ComputeBlockBudget(TransportRealityStd, MSSAlignmentPreserveIP, 1368, 1424, nil)
	wantBuckets := []int{256, 512, 1024, 1344, 1424}
	if b.MSS != 1368 || b.Overhead != 24 || b.AlignedCap != 1344 || b.LegacyCap != 1424 || b.AlignmentUnverified {
		t.Fatalf("unexpected reality-std preserve-ip budget: %+v", b)
	}
	if !slices.Equal(b.Buckets, wantBuckets) {
		t.Fatalf("Buckets = %v, want %v", b.Buckets, wantBuckets)
	}
	// 1341B raw IP + 3B header = 1344 fits aligned; 1380B raw IP + 3B = 1383 preserves intact in 1424.
	if b.MaxAlignedIPPayload() != 1341 {
		t.Fatalf("MaxAlignedIPPayload = %d, want 1341", b.MaxAlignedIPPayload())
	}
	if b.MaxSingleBlockIPPayload() != 1421 {
		t.Fatalf("MaxSingleBlockIPPayload = %d, want 1421", b.MaxSingleBlockIPPayload())
	}
	if b.MaxDualIPPayload() != 1419 {
		t.Fatalf("MaxDualIPPayload = %d, want 1419", b.MaxDualIPPayload())
	}
	if !b.ShouldPreserveOversize(1380 + SubEntryHeaderLen) {
		t.Fatalf("expected 1380B IP (wire 1383) to be preserved in LegacyCap without fragmentation")
	}
	if b.ShouldPreserveOversize(1341 + SubEntryHeaderLen) {
		t.Fatalf("1341B IP (wire 1344) should fit AlignedCap, not oversize")
	}

	// Low-entropy at MSS=1368: 1368 - 19 = 1349 -> 8B aligned &^ 7 = 1344.
	bLE := ComputeBlockBudget(TransportLowEntropy, MSSAlignmentPreserveIP, 1368, 1424, nil)
	if bLE.Overhead != 19 || bLE.AlignedCap != 1344 || !slices.Equal(bLE.Buckets, wantBuckets) {
		t.Fatalf("unexpected lowentropy budget: %+v", bLE)
	}

	// Unified-MTU mode drops legacy 1424 bucket so all blocks <= 1344.
	bUnified := ComputeBlockBudget(TransportRealityStd, MSSAlignmentUnifiedMTU, 1368, 1424, nil)
	wantUnified := []int{256, 512, 1024, 1344}
	if bUnified.AlignedCap != 1344 || bUnified.LegacyCap != 1344 || !slices.Equal(bUnified.Buckets, wantUnified) {
		t.Fatalf("unexpected unified-mtu budget: %+v", bUnified)
	}
	if bUnified.MaxSingleBlockIPPayload() < 1320 {
		t.Fatalf("unified-mtu 1344 must carry 1320B IPv4 intact, max=%d", bUnified.MaxSingleBlockIPPayload())
	}

	// Off mode leaves configured buckets untouched.
	bOff := ComputeBlockBudget(TransportRealityStd, MSSAlignmentOff, 1368, 1424, nil)
	if bOff.AlignedCap != 1424 || bOff.LegacyCap != 1424 || bOff.AlignmentUnverified || !slices.Equal(bOff.Buckets, DefaultStealthBuckets()) {
		t.Fatalf("unexpected off budget: %+v", bOff)
	}

	// Unknown transport marks AlignmentUnverified and keeps original config.
	bUnk := ComputeBlockBudget("unknown-tls", MSSAlignmentPreserveIP, 1368, 1424, nil)
	if !bUnk.AlignmentUnverified || bUnk.AlignedCap != 1424 || !slices.Equal(bUnk.Buckets, DefaultStealthBuckets()) {
		t.Fatalf("unexpected unverified transport budget: %+v", bUnk)
	}

	// connect-ip is N/A (mode off, not flagged unverified).
	bCIP := ComputeBlockBudget(TransportConnectIP, MSSAlignmentPreserveIP, 1368, 1424, nil)
	if bCIP.Mode != MSSAlignmentOff || bCIP.AlignmentUnverified {
		t.Fatalf("unexpected connect-ip budget: %+v", bCIP)
	}
}

func TestV13BlockBudgetPathHysteresis(t *testing.T) {
	pb := NewPathBlockBudget(1, TransportRealityStd, MSSAlignmentPreserveIP, 1424, nil)
	t0 := time.Date(2026, 12, 31, 9, 20, 0, 0, time.UTC)

	if pb.PathID() != 1 {
		t.Fatalf("PathID = %d, want 1", pb.PathID())
	}
	initB := pb.Current()
	if initB.Revision != 0 || !initB.AlignmentUnverified || initB.AlignedCap != 1424 {
		t.Fatalf("unexpected initial PathBlockBudget: %+v", initB)
	}

	// Initialize two lanes at MSS=1460 (no shrink from configured 1424 -> immediate confirm).
	b, changed := pb.ObserveLaneMSS(0, 1460, t0)
	if !changed || b.Revision != 1 || b.MSS != 1460 || b.AlignedCap != 1424 || b.AlignmentUnverified {
		t.Fatalf("lane 0 init: changed=%v budget=%+v", changed, b)
	}
	b, changed = pb.ObserveLaneMSS(1, 1460, t0.Add(time.Second))
	if changed || b.Revision != 1 {
		t.Fatalf("lane 1 same MSS should not bump revision: changed=%v rev=%d", changed, b.Revision)
	}

	// 1st anomalous dip on lane 1 (MSS=1368): MUST NOT shrink yet (needs 2-sample confirm).
	b, changed = pb.ObserveLaneMSS(1, 1368, t0.Add(2*time.Second))
	if changed || b.AlignedCap != 1424 || b.Revision != 1 {
		t.Fatalf("1st shrink sample must not apply yet: changed=%v budget=%+v", changed, b)
	}

	// An unrelated lane 0 report of 1460 MUST NOT falsely confirm lane 1's single dip.
	b, changed = pb.ObserveLaneMSS(0, 1460, t0.Add(3*time.Second))
	if changed || b.AlignedCap != 1424 {
		t.Fatalf("lane 0 sample must not confirm lane 1 dip: changed=%v budget=%+v", changed, b)
	}

	// Lane 1 recovers to 1460 before 2nd dip -> cancels pending shrink.
	b, changed = pb.ObserveLaneMSS(1, 1460, t0.Add(4*time.Second))
	if changed || b.AlignedCap != 1424 {
		t.Fatalf("recovery after single dip should keep 1424: changed=%v budget=%+v", changed, b)
	}

	// Two consecutive shrink samples on lane 1 (MSS=1368) -> confirmed shrink to 1344 dual-cap!
	b, changed = pb.ObserveLaneMSS(1, 1368, t0.Add(5*time.Second))
	if changed || b.AlignedCap != 1424 {
		t.Fatalf("1st consecutive shrink sample should wait: changed=%v budget=%+v", changed, b)
	}
	b, changed = pb.ObserveLaneMSS(1, 1368, t0.Add(6*time.Second))
	wantDual := []int{256, 512, 1024, 1344, 1424}
	if !changed || b.Revision != 2 || b.MSS != 1368 || b.AlignedCap != 1344 || b.LegacyCap != 1424 || !slices.Equal(b.Buckets, wantDual) {
		t.Fatalf("2nd consecutive shrink sample should commit 1344 dual-cap: changed=%v budget=%+v", changed, b)
	}

	// Raise hysteresis (30s stability required):
	// Lane 1 reports 1460 at t+10s -> starts 30s raise window (not raised yet).
	tRaiseStart := t0.Add(10 * time.Second)
	b, changed = pb.ObserveLaneMSS(1, 1460, tRaiseStart)
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("raise must wait 30s: changed=%v budget=%+v", changed, b)
	}
	// At +20s, a single dip back to 1368 resets the 30s stability timer.
	b, changed = pb.ObserveLaneMSS(1, 1368, tRaiseStart.Add(20*time.Second))
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("mid-window dip should hold 1344: changed=%v budget=%+v", changed, b)
	}
	// Back to 1460 at +25s -> new 30s window starts at +25s (must NOT raise at +40s).
	tRaiseRestart := tRaiseStart.Add(25 * time.Second)
	b, changed = pb.ObserveLaneMSS(1, 1460, tRaiseRestart)
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("restarted raise timer should hold 1344: changed=%v budget=%+v", changed, b)
	}
	b, changed = pb.ObserveLaneMSS(1, 1460, tRaiseRestart.Add(29*time.Second))
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("29s < 30s stability must not raise yet: changed=%v budget=%+v", changed, b)
	}
	// At +30s from restart -> confirmed raise back to 1424!
	b, changed = pb.ObserveLaneMSS(1, 1460, tRaiseRestart.Add(30*time.Second))
	if !changed || b.Revision != 3 || b.MSS != 1460 || b.AlignedCap != 1424 || !slices.Equal(b.Buckets, DefaultStealthBuckets()) {
		t.Fatalf("30s sustained stability should raise back to 1424: changed=%v budget=%+v", changed, b)
	}

	// Verify RemoveLane triggers 30s raise hysteresis rather than snapping up immediately.
	tShrink2 := tRaiseRestart.Add(35 * time.Second)
	pb.ObserveLaneMSS(1, 1368, tShrink2)
	b, changed = pb.ObserveLaneMSS(1, 1368, tShrink2.Add(time.Second))
	if !changed || b.AlignedCap != 1344 {
		t.Fatalf("expected re-shrink to 1344: changed=%v budget=%+v", changed, b)
	}
	// Verify a single deeper dip (1280) mid-raise-window both cancels the raise AND does not shrink on 1 sample.
	tRaiseDeep := tShrink2.Add(2 * time.Second)
	pb.ObserveLaneMSS(1, 1460, tRaiseDeep)
	b, changed = pb.ObserveLaneMSS(1, 1280, tRaiseDeep.Add(15*time.Second))
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("single deeper dip mid-raise should keep 1344 without shrinking: changed=%v budget=%+v", changed, b)
	}
	b, changed = pb.ObserveLaneMSS(1, 1460, tRaiseDeep.Add(31*time.Second))
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("canceled raise after deeper dip must not raise at 31s: changed=%v budget=%+v", changed, b)
	}

	// Return lane 1 to 1368 so no raise timer is running prior to RemoveLane.
	pb.ObserveLaneMSS(1, 1368, tRaiseDeep.Add(34*time.Second))
	tRem := tRaiseDeep.Add(35 * time.Second)
	b, changed = pb.RemoveLane(1, tRem)
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("removing shrunk lane must start 30s raise hysteresis, not snap immediately: changed=%v budget=%+v", changed, b)
	}
	b, changed = pb.ObserveLaneMSS(0, 1460, tRem.Add(29*time.Second))
	if changed || b.AlignedCap != 1344 {
		t.Fatalf("29s after removing shrunk lane must not raise yet: changed=%v budget=%+v", changed, b)
	}
	b, changed = pb.ObserveLaneMSS(0, 1460, tRem.Add(30*time.Second))
	if !changed || b.AlignedCap != 1424 {
		t.Fatalf("30s after removing shrunk lane, remaining lane 0 (1460) should raise to 1424: changed=%v budget=%+v", changed, b)
	}
}

func TestV13SockoptDynamicNotsentLowat(t *testing.T) {
	// Unmeasured rate -> default 32 KiB.
	for _, rate := range []float64{0, -100, math.NaN(), math.Inf(1)} {
		got, changed := DynamicNotsentLowat(rate, 0)
		if got != DefaultDynamicNotsentLowatBytes || !changed {
			t.Errorf("DynamicNotsentLowat(%v, 0) = (%d, %v), want (%d, true)", rate, got, changed, DefaultDynamicNotsentLowatBytes)
		}
	}

	// Already at 32 KiB when unmeasured -> unchanged.
	if got, changed := DynamicNotsentLowat(0, 32768); got != 32768 || changed {
		t.Fatalf("unmeasured at 32KiB = (%d, %v), want (32768, false)", got, changed)
	}

	// Degraded 1 Mbps lane from 96 KiB -> clamped to 8 KiB (delta 91.7% > 25%).
	if got, changed := DynamicNotsentLowat(1_000_000, 98304); got != MinDynamicNotsentLowatBytes || !changed {
		t.Fatalf("1Mbps from 96KiB = (%d, %v), want (%d, true)", got, changed, MinDynamicNotsentLowatBytes)
	}

	// High-speed 100 Mbps lane from 32 KiB -> clamped to 96 KiB (delta 200% > 25%).
	if got, changed := DynamicNotsentLowat(100_000_000, 32768); got != MaxDynamicNotsentLowatBytes || !changed {
		t.Fatalf("100Mbps from 32KiB = (%d, %v), want (%d, true)", got, changed, MaxDynamicNotsentLowatBytes)
	}

	// 16 Mbps -> 16e6 * 0.020 / 8 = 40000 B.
	// Exact 25% boundary: cur=32000 -> |40000-32000|/32000 = 0.25 (NOT > 25%) -> false.
	if got, changed := DynamicNotsentLowat(16_000_000, 32000); got != 32000 || changed {
		t.Fatalf("exact 25%% delta must not update: got (%d, %v), want (32000, false)", got, changed)
	}
	// Just over 25%: cur=31999 -> |40000-31999|/31999 > 0.25 -> true, new=40000.
	if got, changed := DynamicNotsentLowat(16_000_000, 31999); got != 40000 || !changed {
		t.Fatalf(">25%% delta must update: got (%d, %v), want (40000, true)", got, changed)
	}

	// UpdateNotsentLowat validation & non-TCPConn no-op safety.
	if err := UpdateNotsentLowat(nil, 0); err == nil {
		t.Fatalf("UpdateNotsentLowat(nil, 0) expected error")
	}
	if err := UpdateNotsentLowat(nil, 16384); err != nil {
		t.Fatalf("UpdateNotsentLowat(nil, 16384) unexpected err: %v", err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if err := UpdateNotsentLowat(c1, 16384); err != nil {
		t.Fatalf("UpdateNotsentLowat(pipe, 16384) unexpected err: %v", err)
	}
	if cc := ReadTCPCongestion(c1); cc != "" {
		t.Fatalf("ReadTCPCongestion(pipe) = %q, want empty", cc)
	}
	if cc := ReadTCPCongestion(nil); cc != "" {
		t.Fatalf("ReadTCPCongestion(nil) = %q, want empty", cc)
	}

	// Real loopback TCPConn sanity (works on both macOS no-op and Linux setsockopt/getsockopt).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	dialed, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	defer dialed.Close()
	if err := UpdateNotsentLowat(dialed, 32768); err != nil {
		t.Fatalf("UpdateNotsentLowat(loopback) err: %v", err)
	}
	_ = ReadTCPCongestion(dialed)
}

func TestV13MetricsStatsFieldsAndBackwardCompat(t *testing.T) {
	st := NewStats()

	// Verify zero-value snapshot omits new omitempty fields and preserves v1.2 FormatLine / Summary.
	zeroSn := st.BaseSnapshot(ModeClient, TransportRealityStd, 5)
	if zeroSn.Summary() != zeroSn.FormatLine() {
		t.Fatalf("Summary() != FormatLine()")
	}
	if !strings.Contains(zeroSn.FormatLine(), "stats mode=client transport=reality-std lanes=0/5") {
		t.Fatalf("unexpected FormatLine: %s", zeroSn.FormatLine())
	}
	rawZero, err := json.Marshal(zeroSn)
	if err != nil {
		t.Fatalf("marshal zero snapshot: %v", err)
	}
	if strings.Contains(string(rawZero), `"reconnect_reasons"`) || strings.Contains(string(rawZero), `"flow_migrations"`) {
		t.Fatalf("zero snapshot should omit omitempty v1.3 fields: %s", rawZero)
	}

	// Populate all Phase 1 telemetry fields and categorized reasons concurrently.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st.RecordReconnectReason(ReconnectReasonWriteTimeout)
			st.RecordReconnectReason("")
			st.RecordFramingErrorReason(FramingErrorReasonTLS)
			st.RecordFramingErrorReason("")
			st.SpoofNonIPv4.Add(1)
			st.SpoofInvalidIHL.Add(2)
			st.SpoofSrcMismatch.Add(3)
			st.SpoofICMPSrcMismatch.Add(4)
			st.UniqueIPDrops.Add(5)
			st.DupCopyDrops.Add(6)
			st.FlowMigrations.Add(7)
			st.EmergencyMigrations.Add(8)
			st.SoftReplacements.Add(9)
			st.WriteTimeouts.Add(10)
			st.ACKPriorityPackets.Add(11)
			st.AlignedBlocks.Add(12)
			st.OversizePreservedBlocks.Add(13)
			st.FragmentedIPPackets.Add(14)
			st.PaddingBytes.Add(15)
			st.GapChaffBytes.Add(16)
			st.GapSuppressedCongestion.Add(17)
			st.GapSuppressedLoss.Add(18)
			st.GapSuppressedBudget.Add(19)
		}()
	}
	wg.Wait()

	sn := st.BaseSnapshot(ModeClient, TransportRealityStd, 5)
	if sn.ReconnectReasons[ReconnectReasonWriteTimeout] != 4 || sn.ReconnectReasons[ReconnectReasonOther] != 4 {
		t.Fatalf("unexpected ReconnectReasons: %+v", sn.ReconnectReasons)
	}
	if sn.FramingErrorReasons[FramingErrorReasonTLS] != 4 || sn.FramingErrorReasons[FramingErrorReasonOther] != 4 {
		t.Fatalf("unexpected FramingErrorReasons: %+v", sn.FramingErrorReasons)
	}
	if sn.SpoofNonIPv4 != 4 || sn.SpoofInvalidIHL != 8 || sn.SpoofSrcMismatch != 12 || sn.SpoofICMPSrcMismatch != 16 ||
		sn.UniqueIPDrops != 20 || sn.DupCopyDrops != 24 || sn.FlowMigrations != 28 || sn.EmergencyMigrations != 32 ||
		sn.SoftReplacements != 36 || sn.WriteTimeouts != 40 || sn.ACKPriorityPackets != 44 || sn.AlignedBlocks != 48 ||
		sn.OversizePreservedBlocks != 52 || sn.FragmentedIPPackets != 56 || sn.PaddingBytes != 60 || sn.GapChaffBytes != 64 ||
		sn.GapSuppressedCongestion != 68 || sn.GapSuppressedLoss != 72 || sn.GapSuppressedBudget != 76 {
		t.Fatalf("unexpected Phase 1 counter values: %+v", sn)
	}

	// Mutating snapshot maps must not mutate internal Stats maps.
	sn.ReconnectReasons["tampered"] = 999
	sn2 := st.BaseSnapshot(ModeClient, TransportRealityStd, 5)
	if _, leaked := sn2.ReconnectReasons["tampered"]; leaked {
		t.Fatalf("snapshot map was not cloned")
	}

	// Verify per-lane metrics population & JSON round-trip.
	laneSnap := LaneStatsSnapshot{LaneID: 1, State: "degraded"}
	PopulateLaneMetrics(&laneSnap, 777, &LaneMetrics{
		Sample: TCPSample{
			Valid:        true,
			MSS:          1368,
			NotsentBytes: 16384,
		},
		RetransRatio:     0.036,
		AckRateBps:       956_000,
		DeliveryRateBps:  1_200_000,
		KernelQueueDelay: 137 * time.Millisecond,
		Stalled:          true,
		Congested:        true,
	}, "bbr")
	sn2.Lanes = []LaneStatsSnapshot{laneSnap}

	encoded, err := json.Marshal(sn2)
	if err != nil {
		t.Fatalf("marshal full snapshot: %v", err)
	}
	var decoded StatsSnapshot
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal full snapshot: %v", err)
	}
	if len(decoded.Lanes) != 1 {
		t.Fatalf("expected 1 lane in decoded snapshot")
	}
	dl := decoded.Lanes[0]
	if dl.ConnInstanceID != 777 || dl.OuterMSS != 1368 || !dl.TCPInfoValid ||
		math.Abs(dl.RetransRatio-0.036) > 1e-9 || dl.AckRateBps != 956_000 ||
		dl.DeliveryRateBps != 1_200_000 || dl.NotsentBytes != 16384 ||
		math.Abs(dl.KernelQueueMs-137.0) > 1e-6 || !dl.Stalled || !dl.Congested || dl.ActualCC != "bbr" {
		t.Fatalf("per-lane JSON round-trip mismatch: %+v", dl)
	}
}
