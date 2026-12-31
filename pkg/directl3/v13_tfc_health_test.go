package directl3

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildV13IPv4TCP(
	srcIP, dstIP [4]byte,
	srcPort, dstPort uint16,
	seq, ack uint32,
	flags uint8,
	window uint16,
	tcpOpts []byte,
	payload []byte,
) []byte {
	// Pad TCP options to 4-byte boundary with EOL (0x00) if caller did not align.
	opts := append([]byte(nil), tcpOpts...)
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	tcpHdrLen := 20 + len(opts)
	totalLen := 20 + tcpHdrLen + len(payload)
	pkt := make([]byte, totalLen)

	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = ProtoTCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], IPv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], ack)
	pkt[32] = byte((tcpHdrLen / 4) << 4)
	pkt[33] = flags
	binary.BigEndian.PutUint16(pkt[34:36], window)
	copy(pkt[40:40+len(opts)], opts)
	copy(pkt[40+len(opts):], payload)
	return pkt
}

// --- 1. PacketMeta TCP ACK/SACK/ECE/CWR & Malformed Option Tests ---

func TestV13PacketMetaTCPParsingAndMalformedOptions(t *testing.T) {
	src := [4]byte{10, 88, 0, 2}
	dst := [4]byte{93, 184, 216, 34}

	// 1. Plain pure ACK with ECE and CWR.
	pureAck := buildV13IPv4TCP(src, dst, 51000, 443, 100, 5000, TCPFlagACK|TCPFlagECE|TCPFlagCWR, 65535, nil, nil)
	m := ParseAndClassify(pureAck)
	if !m.ValidTCPHeader || !m.IsPureACK || m.HasSACK || !m.HasECE || !m.HasCWR {
		t.Fatalf("pure ACK metadata mismatch: %+v", m)
	}
	if m.TCPSeq != 100 || m.TCPAck != 5000 || m.TCPWindow != 65535 || m.PayloadLen != 0 {
		t.Fatalf("pure ACK fields mismatch: seq=%d ack=%d win=%d pay=%d", m.TCPSeq, m.TCPAck, m.TCPWindow, m.PayloadLen)
	}

	// 2. Data-bearing ACK is NOT a pure ACK.
	dataAck := buildV13IPv4TCP(src, dst, 51000, 443, 100, 5000, TCPFlagACK|TCPFlagPSH, 32768, nil, []byte("payload"))
	if dm := ParseAndClassify(dataAck); !dm.ValidTCPHeader || dm.IsPureACK || dm.PayloadLen != 7 {
		t.Fatalf("data ACK misclassified: %+v", dm)
	}

	// 3. SYN, SYN-ACK, FIN-ACK, RST-ACK with 0 payload are NOT pure ACKs.
	for _, tc := range []struct {
		name  string
		flags uint8
	}{
		{"SYN", TCPFlagSYN},
		{"SYN-ACK", TCPFlagSYN | TCPFlagACK},
		{"FIN-ACK", TCPFlagFIN | TCPFlagACK},
		{"RST-ACK", TCPFlagRST | TCPFlagACK},
		{"NO-ACK", TCPFlagPSH},
	} {
		p := buildV13IPv4TCP(src, dst, 51000, 443, 1, 1, tc.flags, 16384, nil, nil)
		if cm := ParseAndClassify(p); !cm.ValidTCPHeader || cm.IsPureACK {
			t.Fatalf("%s misclassified: valid=%v pureACK=%v", tc.name, cm.ValidTCPHeader, cm.IsPureACK)
		}
	}

	// 4. Fragmented IPv4 packet carrying TCP ACK MUST NOT be marked PureACK or ValidTCPHeader.
	fragPkt := append([]byte(nil), pureAck...)
	binary.BigEndian.PutUint16(fragPkt[6:8], 0x2000) // MF bit set
	if fm := ParseAndClassify(fragPkt); !fm.Fragmented || fm.ValidTCPHeader || fm.IsPureACK {
		t.Fatalf("fragmented TCP misclassified: %+v", fm)
	}

	// 5. Invalid TCP dataOff (< 20 or exceeding TotalLen).
	badSmallOff := append([]byte(nil), pureAck...)
	badSmallOff[32] = 0x40 // 16 bytes < 20
	if bm := ParseAndClassify(badSmallOff); bm.ValidTCPHeader || bm.IsPureACK || bm.HasSACK {
		t.Fatalf("dataOff<20 unexpectedly valid: %+v", bm)
	}
	badLargeOff := append([]byte(nil), pureAck...)
	badLargeOff[32] = 0xf0 // 60 bytes > 20 available
	if bm := ParseAndClassify(badLargeOff); bm.ValidTCPHeader || bm.IsPureACK || bm.HasSACK {
		t.Fatalf("dataOff>TotalLen unexpectedly valid: %+v", bm)
	}

	// 6. Valid TCP options with SACK (Kind=5): 1 block (len=10) and 2 blocks (len=18).
	sack1Opts := []byte{
		1, 1, // NOP, NOP
		5, 10, 0, 0, 0x10, 0x00, 0, 0, 0x15, 0x00, // SACK 1 block
	}
	sack1Pkt := buildV13IPv4TCP(src, dst, 51000, 443, 100, 5000, TCPFlagACK, 32768, sack1Opts, nil)
	if sm := ParseAndClassify(sack1Pkt); !sm.ValidTCPHeader || !sm.IsPureACK || !sm.HasSACK {
		t.Fatalf("1-block SACK pure ACK failed: %+v", sm)
	}

	sack2Opts := []byte{
		8, 10, 1, 2, 3, 4, 5, 6, 7, 8, // Timestamp (len 10)
		1, 1, // NOP, NOP
		5, 18, // SACK 2 blocks (16 bytes)
		0, 0, 0x10, 0, 0, 0, 0x15, 0,
		0, 0, 0x20, 0, 0, 0, 0x25, 0,
	}
	sack2Pkt := buildV13IPv4TCP(src, dst, 51000, 443, 100, 5000, TCPFlagACK, 32768, sack2Opts, nil)
	if sm := ParseAndClassify(sack2Pkt); !sm.ValidTCPHeader || !sm.IsPureACK || !sm.HasSACK {
		t.Fatalf("2-block SACK after Timestamp failed: %+v", sm)
	}

	// Valid SACK followed by EOL (Kind=0) then trailing garbage bytes (must stop at EOL!).
	eolOpts := []byte{
		5, 10, 0, 0, 1, 0, 0, 0, 2, 0,
		0,       // EOL
		99, 0, 0, 0, 0, // Garbage after EOL must be ignored
	}
	eolPkt := buildV13IPv4TCP(src, dst, 51000, 443, 100, 5000, TCPFlagACK, 32768, eolOpts, nil)
	if sm := ParseAndClassify(eolPkt); !sm.ValidTCPHeader || !sm.HasSACK {
		t.Fatalf("SACK before EOL failed: %+v", sm)
	}

	// SACK-Permitted (Kind=4, Len=2) is NOT a SACK block (Kind=5).
	sackPermOpts := []byte{2, 4, 0x05, 0xb4, 4, 2, 1, 1}
	sackPermPkt := buildV13IPv4TCP(src, dst, 51000, 443, 100, 5000, TCPFlagACK, 32768, sackPermOpts, nil)
	if sm := ParseAndClassify(sackPermPkt); !sm.ValidTCPHeader || sm.HasSACK {
		t.Fatalf("SACK-Permitted (Kind=4) falsely flagged HasSACK: %+v", sm)
	}

	// 7. Malformed TCP options: strict bounds, zero/one length (no infinite loop), invalid SACK len.
	malformedCases := []struct {
		name string
		opts []byte
	}{
		{"sack_len_0", []byte{5, 0, 0, 0}},
		{"sack_len_1", []byte{5, 1, 0, 0}},
		{"sack_len_2_zero_blocks", []byte{5, 2, 1, 1}},
		{"sack_len_6_bad_mod8", []byte{5, 6, 1, 2, 3, 4, 1, 1}},
		{"sack_len_14_bad_mod8", []byte{5, 14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 1, 1}},
		{"sack_len_exceeds_buf", []byte{1, 1, 5, 18, 0, 0, 1, 0}},
		{"unknown_opt_len_0_before_sack", []byte{99, 0, 5, 10, 0, 0, 1, 0, 0, 0, 2, 0}},
		{"truncated_opt_no_len_byte", []byte{1, 1, 1, 5}},
		{"opt_overflows_header", []byte{8, 40, 1, 2}},
	}
	for _, tc := range malformedCases {
		p := buildV13IPv4TCP(src, dst, 51000, 443, 100, 5000, TCPFlagACK, 32768, tc.opts, nil)
		mm := ParseAndClassify(p)
		if mm.HasSACK {
			t.Errorf("%s: malformed TCP options falsely set HasSACK=true", tc.name)
		}
	}
}

func TestV13DupACKTracker(t *testing.T) {
	src := [4]byte{10, 88, 0, 2}
	dst := [4]byte{1, 1, 1, 1}
	tracker := NewDupACKTracker(4)

	ackPkt := func(sIP, dIP [4]byte, sp, dp uint16, ack uint32, win uint16, flags uint8, pay []byte) PacketMeta {
		return ParseAndClassify(buildV13IPv4TCP(sIP, dIP, sp, dp, 10, ack, flags, win, nil, pay))
	}

	// 1st pure ACK establishes baseline.
	r := tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 32768, TCPFlagACK, nil))
	if r.IsDupACK || r.DupCount != 0 || r.WindowUpdate {
		t.Fatalf("1st pure ACK unexpected: %+v", r)
	}
	// 2nd & 3rd consecutive identical pure ACKs -> DupACK count 1, 2.
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 32768, TCPFlagACK, nil))
	if !r.IsDupACK || r.DupCount != 1 {
		t.Fatalf("2nd pure ACK got %+v, want IsDupACK=true DupCount=1", r)
	}
	// Reverse direction pure ACK on same ports MUST NOT interfere with forward streak.
	rev := tracker.Observe(ackPkt(dst, src, 443, 40000, 9999, 16384, TCPFlagACK, nil))
	if rev.IsDupACK || rev.DupCount != 0 {
		t.Fatalf("reverse direction ACK unexpected: %+v", rev)
	}
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 32768, TCPFlagACK, nil))
	if !r.IsDupACK || r.DupCount != 2 {
		t.Fatalf("3rd pure ACK got %+v, want IsDupACK=true DupCount=2", r)
	}

	// Window update (same ACK, changed window) MUST NOT count as DupACK and resets streak.
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 65535, TCPFlagACK, nil))
	if r.IsDupACK || !r.WindowUpdate || r.WindowReopen || r.DupCount != 0 {
		t.Fatalf("window update got %+v, want WindowUpdate=true IsDupACK=false", r)
	}
	// Next identical pure ACK after window update starts count at 1.
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 65535, TCPFlagACK, nil))
	if !r.IsDupACK || r.DupCount != 1 {
		t.Fatalf("post-window-update dup ACK got %+v, want DupCount=1", r)
	}

	// Zero-window advertisements are flow control, NOT loss DupACKs; reopening detects WindowReopen.
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 0, TCPFlagACK, nil))
	if r.IsDupACK || !r.WindowUpdate {
		t.Fatalf("window close got %+v", r)
	}
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 0, TCPFlagACK, nil))
	if r.IsDupACK {
		t.Fatalf("repeated zero-window ACK falsely classified as DupACK: %+v", r)
	}
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 8192, TCPFlagACK, nil))
	if r.IsDupACK || !r.WindowUpdate || !r.WindowReopen {
		t.Fatalf("window reopen got %+v, want WindowReopen=true", r)
	}

	// Data-bearing segment breaks DupACK streak.
	_ = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 8192, TCPFlagACK, []byte("abc")))
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 8192, TCPFlagACK, nil))
	if r.IsDupACK {
		t.Fatalf("pure ACK after data segment falsely classified as DupACK: %+v", r)
	}

	// FIN / RST / SYN reset and remove flow entry.
	_ = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 8192, TCPFlagACK, nil)) // dupCount=1
	_ = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 8192, TCPFlagFIN|TCPFlagACK, nil))
	r = tracker.Observe(ackPkt(src, dst, 40000, 443, 1000, 8192, TCPFlagACK, nil))
	if r.IsDupACK {
		t.Fatalf("FIN did not reset DupACK state: %+v", r)
	}

	// Bounded LRU eviction (capacity = 4).
	tracker.Reset()
	for port := uint16(1); port <= 6; port++ {
		_ = tracker.Observe(ackPkt(src, dst, port, 443, 500, 16384, TCPFlagACK, nil))
	}
	if tracker.Len() != 4 {
		t.Fatalf("LRU Len = %d, want 4", tracker.Len())
	}
	// Port 1 was evicted, so observing it again is a fresh baseline (IsDupACK=false).
	if res := tracker.Observe(ackPkt(src, dst, 1, 443, 500, 16384, TCPFlagACK, nil)); res.IsDupACK {
		t.Fatalf("evicted LRU flow unexpectedly matched as DupACK: %+v", res)
	}
	// Port 6 is still resident, so observing it again IS a DupACK.
	if res := tracker.Observe(ackPkt(src, dst, 6, 443, 500, 16384, TCPFlagACK, nil)); !res.IsDupACK || res.DupCount != 1 {
		t.Fatalf("resident MRU flow failed DupACK detection: %+v", res)
	}
}

// --- 2. Adaptive PongTimeout, Per-Ping Deadline, TCP Progress & Blackhole Tests ---

func TestV13HealthAdaptivePongTimeoutAndDeadlineConsistency(t *testing.T) {
	// Zero-value HealthConfig helper defaults.
	var zeroCfg HealthConfig
	if zeroCfg.EffectiveDataWriteTimeout() != DefaultDataWriteTimeout {
		t.Fatalf("EffectiveDataWriteTimeout = %v, want %v", zeroCfg.EffectiveDataWriteTimeout(), DefaultDataWriteTimeout)
	}
	if zeroCfg.EffectiveControlWriteTimeout() != DefaultControlWriteTimeout {
		t.Fatalf("EffectiveControlWriteTimeout = %v, want %v", zeroCfg.EffectiveControlWriteTimeout(), DefaultControlWriteTimeout)
	}
	if zeroCfg.EffectiveNoProgressTimeout() != DefaultNoProgressTimeout {
		t.Fatalf("EffectiveNoProgressTimeout = %v, want %v", zeroCfg.EffectiveNoProgressTimeout(), DefaultNoProgressTimeout)
	}
	if zeroCfg.EffectiveSoftReplaceAfter() != DefaultSoftReplaceAfter {
		t.Fatalf("EffectiveSoftReplaceAfter = %v, want %v", zeroCfg.EffectiveSoftReplaceAfter(), DefaultSoftReplaceAfter)
	}

	t0 := time.Unix(1_700_000_000, 0)

	// Adaptive disabled keeps static PongTimeout even with large TCP hints.
	staticCfg := DefaultHealthConfig()
	hs, err := NewLaneHealthAt(0, staticCfg, t0)
	if err != nil {
		t.Fatal(err)
	}
	hs.OnConnected(t0)
	hs.UpdateTCPHint(TCPProgressHint{Valid: true, SRTT: 900 * time.Millisecond, RTO: 2 * time.Second, QueueDelay: time.Second})
	if got := hs.EffectivePongTimeout(t0); got != DefaultPongTimeout {
		t.Fatalf("static mode EffectivePongTimeout = %v, want %v", got, DefaultPongTimeout)
	}

	// Adaptive enabled formula checks.
	cfg := DefaultHealthConfig()
	cfg.AdaptivePongTimeout = true
	h, err := NewLaneHealthAt(1, cfg, t0)
	if err != nil {
		t.Fatal(err)
	}
	h.OnConnected(t0)

	// No samples yet -> falls back to cfg.PongTimeout (2.5s).
	if got := h.EffectivePongTimeout(t0); got != DefaultPongTimeout {
		t.Fatalf("no-sample EffectivePongTimeout = %v, want %v", got, DefaultPongTimeout)
	}

	// Low RTT clamps to PongTimeoutMin (1.5s).
	h.UpdateTCPHint(TCPProgressHint{
		Valid:  true,
		SRTT:   30 * time.Millisecond,
		RTTVar: 5 * time.Millisecond,
		RTO:    200 * time.Millisecond,
	})
	if got := h.EffectivePongTimeout(t0); got != 1500*time.Millisecond {
		t.Fatalf("low-RTT EffectivePongTimeout = %v, want 1.5s", got)
	}

	// Moderate RTT/RTO + QueueDelay: max(1.5s, 3*400ms+4*100ms=1.6s, 2*900ms=1.8s) + 500ms = 2.3s.
	h.UpdateTCPHint(TCPProgressHint{
		Valid:      true,
		SRTT:       400 * time.Millisecond,
		RTTVar:     100 * time.Millisecond,
		RTO:        900 * time.Millisecond,
		QueueDelay: 500 * time.Millisecond,
	})
	if got := h.EffectivePongTimeout(t0); got != 2300*time.Millisecond {
		t.Fatalf("moderate EffectivePongTimeout = %v, want 2.3s", got)
	}

	// QueueDelay boost capped at 1.5s: max(1.5s, 1.1s, 1.6s) + min(1.5s, 4s) = 3.1s.
	h.UpdateTCPHint(TCPProgressHint{
		Valid:      true,
		SRTT:       300 * time.Millisecond,
		RTTVar:     50 * time.Millisecond,
		RTO:        800 * time.Millisecond,
		QueueDelay: 4 * time.Second,
	})
	if got := h.EffectivePongTimeout(t0); got != 3100*time.Millisecond {
		t.Fatalf("queue-capped EffectivePongTimeout = %v, want 3.1s", got)
	}

	// Extreme RTT/RTO clamps to PongTimeoutMax (5s).
	h.UpdateTCPHint(TCPProgressHint{
		Valid:      true,
		SRTT:       2 * time.Second,
		RTTVar:     500 * time.Millisecond,
		RTO:        3 * time.Second,
		QueueDelay: 2 * time.Second,
	})
	if got := h.EffectivePongTimeout(t0); got != 5*time.Second {
		t.Fatalf("max-clamped EffectivePongTimeout = %v, want 5s", got)
	}

	// Per-ping deadline consistency: Ping #1 issued with 2.0s timeout MUST keep
	// its 2.0s deadline even if EffectivePongTimeout changes to 5.0s or 1.5s mid-flight!
	h.UpdateTCPHint(TCPProgressHint{
		Valid:  true,
		SRTT:   500 * time.Millisecond,
		RTTVar: 125 * time.Millisecond, // 3*500 + 4*125 = 2.0s
		RTO:    800 * time.Millisecond,
	})
	if got := h.EffectivePongTimeout(t0); got != 2*time.Second {
		t.Fatalf("setup timeout = %v, want 2s", got)
	}
	seq1, mono1, ok := h.TriggerProbe(t0)
	if !ok {
		t.Fatal("TriggerProbe #1 failed")
	}
	// Shrink EffectivePongTimeout to 1.5s while Ping #1 is in flight.
	h.UpdateTCPHint(TCPProgressHint{Valid: true, SRTT: 20 * time.Millisecond, RTO: 100 * time.Millisecond})
	if h.EffectivePongTimeout(t0.Add(time.Second)) != 1500*time.Millisecond {
		t.Fatal("expected current EffectivePongTimeout to drop to 1.5s")
	}
	// At t0 + 1.9s (> new 1.5s timeout, < Ping #1's frozen 2.0s deadline):
	// Evaluate MUST NOT time out, and OnPong MUST ACCEPT!
	if act := h.Evaluate(t0.Add(1900 * time.Millisecond)); act.State != LaneHealthy || act.SendPing {
		t.Fatalf("Evaluate timed out Ping #1 using mutated timeout instead of frozen deadline: %+v", act)
	}
	if _, ok := h.OnPong(seq1, mono1, t0.Add(1950*time.Millisecond)); !ok {
		t.Fatal("OnPong rejected Ping #1 before its frozen 2.0s deadline")
	}

	// Verify BaseRTT uses max(PongSRTT, TCPInfoSRTT): Ping #1's 1950ms Pong RTT raises
	// EffectivePongTimeout to PongTimeoutMax (5s) even when TCPInfo SRTT is 500ms.
	h.UpdateTCPHint(TCPProgressHint{Valid: true, SRTT: 500 * time.Millisecond, RTTVar: 125 * time.Millisecond})
	if got := h.EffectivePongTimeout(t0.Add(2 * time.Second)); got != 5*time.Second {
		t.Fatalf("BaseRTT max(PongSRTT=1.95s, TCP=500ms) got %v, want 5s", got)
	}

	// Reverse direction on fresh connection: issue Ping #2 with frozen 2.0s deadline,
	// then raise EffectivePongTimeout to 5.0s while in flight.
	t1 := t0.Add(10 * time.Second)
	h.OnConnected(t1)
	h.UpdateTCPHint(TCPProgressHint{
		Valid:  true,
		SRTT:   500 * time.Millisecond,
		RTTVar: 125 * time.Millisecond,
		RTO:    800 * time.Millisecond,
	})
	if got := h.EffectivePongTimeout(t1); got != 2*time.Second {
		t.Fatalf("Ping #2 setup timeout = %v, want 2s", got)
	}
	seq2, mono2, ok := h.TriggerProbe(t1)
	if !ok {
		t.Fatal("TriggerProbe #2 failed")
	}
	h.UpdateTCPHint(TCPProgressHint{Valid: true, SRTT: 2 * time.Second, RTO: 3 * time.Second, QueueDelay: time.Second})
	if got := h.EffectivePongTimeout(t1.Add(time.Second)); got != 5*time.Second {
		t.Fatalf("expected mutated EffectivePongTimeout = 5s, got %v", got)
	}
	// At exact frozen deadline t1 + 2.0s: OnPong MUST reject as late AND Evaluate MUST time out!
	if _, ok := h.OnPong(seq2, mono2, t1.Add(2*time.Second)); ok {
		t.Fatal("OnPong accepted Ping #2 at/after its frozen 2.0s deadline despite higher current timeout")
	}
	if act := h.Evaluate(t1.Add(2 * time.Second)); act.State != LaneDegraded || !act.SendPing {
		t.Fatalf("Evaluate failed to time out Ping #2 at its frozen 2.0s deadline: %+v", act)
	}

	// Async probe mode (as used by pool.go): Pong arriving between startProbe and waitForPong succeeds,
	// and after waitForPong both OnPong and Evaluate enforce the exact per-ping deadline.
	ha, err := NewLaneHealthAt(2, cfg, t0)
	if err != nil {
		t.Fatal(err)
	}
	ha.asyncProbe = true
	ha.OnConnected(t0)
	ha.UpdateTCPHint(TCPProgressHint{Valid: true, SRTT: 500 * time.Millisecond, RTTVar: 125 * time.Millisecond})
	aseq, _, ok := ha.TriggerProbe(t0)
	if !ok {
		t.Fatal("async TriggerProbe failed")
	}
	amono := ha.startProbe(aseq, t0.Add(100*time.Millisecond))
	ha.waitForPong(t0.Add(150 * time.Millisecond)) // deadline = t0 + 2150ms
	ha.UpdateTCPHint(TCPProgressHint{Valid: true, SRTT: 2 * time.Second, RTO: 3 * time.Second})
	if act := ha.Evaluate(t0.Add(2149 * time.Millisecond)); act.State != LaneHealthy {
		t.Fatalf("async Evaluate timed out early: %+v", act)
	}
	if _, ok := ha.OnPong(aseq, amono, t0.Add(2150*time.Millisecond)); ok {
		t.Fatal("async OnPong accepted Pong at exact deadline")
	}
	if act := ha.Evaluate(t0.Add(2150 * time.Millisecond)); act.State != LaneDegraded || !act.SendPing {
		t.Fatalf("async Evaluate missed exact deadline: %+v", act)
	}
}

func TestV13HealthDelayedPongWithTCPProgressNoFalseBlackhole(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	cfg := DefaultHealthConfig()
	cfg.AdaptivePongTimeout = true
	h, err := NewLaneHealthAt(1, cfg, t0)
	if err != nil {
		t.Fatal(err)
	}
	h.OnConnected(t0)

	softReplaceCount := 0
	var lastSeq uint32
	var lastMono int64

	// Simulate 20s of active TX with delayed/lost Pongs while outer TCP ACK progress
	// keeps advancing every tick (e.g. control HOL blocking under lossy bulk load).
	for step := 1; step <= 200; step++ { // 100ms ticks
		now := t0.Add(time.Duration(step) * 100 * time.Millisecond)
		h.OnTx(now)
		h.UpdateTCPHint(TCPProgressHint{
			Valid:           true,
			SRTT:            120 * time.Millisecond,
			RTTVar:          40 * time.Millisecond,
			RTO:             400 * time.Millisecond,
			QueueDelay:      200 * time.Millisecond,
			TxOutstanding:   true,
			LastAckProgress: now.Add(-150 * time.Millisecond), // advancing well within 6s NoProgressTimeout
			RxProgress:      false,
			RetransRatio:    0.03,
		})

		act := h.Evaluate(now)
		if act.State == LaneBlackholed {
			t.Fatalf("FALSE BLACKHOLE KILL at t=%v while TCP ACK progress was advancing: %+v", now.Sub(t0), act)
		}
		if act.SendPing {
			lastSeq = act.PingSeq
			lastMono = act.PingMonoNs
		}
		if act.SoftReplace {
			softReplaceCount++
			if act.State != LaneDegraded {
				t.Fatalf("SoftReplace expected LaneDegraded, got %v", act.State)
			}
			if act.Reason != "pong_timeout_tcp_progress_soft_replace" {
				t.Fatalf("SoftReplace reason = %q, want pong_timeout_tcp_progress_soft_replace", act.Reason)
			}
		}
	}

	if softReplaceCount < 2 {
		t.Fatalf("expected repeated SoftReplace signals, got %d", softReplaceCount)
	}
	if h.State() != LaneDegraded {
		t.Fatalf("final state = %v, want LaneDegraded", h.State())
	}
	if h.Snapshot().BlackholeCount != 0 {
		t.Fatalf("BlackholeCount = %d, want 0", h.Snapshot().BlackholeCount)
	}

	// Eventually receiving a valid Pong recovers cleanly to LaneHealthy.
	if _, ok := h.OnPong(lastSeq, lastMono, t0.Add(20*time.Second+50*time.Millisecond)); !ok {
		t.Fatal("OnPong recovery failed")
	}
	if h.State() != LaneHealthy || h.Snapshot().MissedPongs != 0 {
		t.Fatalf("expected clean recovery to LaneHealthy, got %+v", h.Snapshot())
	}
}

func TestV13HealthTrueOneWayBlackholeUnder10sWithTCPHints(t *testing.T) {
	// Case A: Moderate adaptive timeout (~1.8s), TxOutstanding=true, LastAckProgress
	// frozen at t0, RxProgress=true (reverse traffic MUST NOT clear forward blackhole).
	t.Run("rx_progress_does_not_mask_forward_blackhole", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		cfg := DefaultHealthConfig()
		cfg.AdaptivePongTimeout = true
		h, err := NewLaneHealthAt(1, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		h.OnConnected(t0)

		var blackholedAt time.Time
		for step := 1; step <= 100; step++ {
			now := t0.Add(time.Duration(step) * 100 * time.Millisecond)
			h.OnTx(now)
			// Continuous unsolicited reverse RX & TCP RxProgress=true!
			if step%3 == 0 {
				h.OnRxValid(now)
			}
			h.UpdateTCPHint(TCPProgressHint{
				Valid:           true,
				SRTT:            200 * time.Millisecond,
				RTTVar:          50 * time.Millisecond,
				RTO:             600 * time.Millisecond,
				TxOutstanding:   true,
				LastAckProgress: t0, // Frozen at t0!
				RxProgress:      true,
			})
			act := h.Evaluate(now)
			if act.State == LaneBlackholed {
				blackholedAt = now
				break
			}
		}
		if blackholedAt.IsZero() {
			t.Fatalf("failed to detect 1-way TX blackhole within 10s; state=%v", h.State())
		}
		if elapsed := blackholedAt.Sub(t0); elapsed > 10*time.Second {
			t.Fatalf("blackhole detection took %v > 10s", elapsed)
		}
	})

	// Case B: High adaptive timeout (5s = PongTimeoutMax) still detects a true 1-way
	// blackhole in <= 10s because TxOutstanding + >= 6s no ACK progress confirms on Ping #1 timeout!
	t.Run("high_adaptive_timeout_still_detects_under_10s", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		cfg := DefaultHealthConfig()
		cfg.AdaptivePongTimeout = true
		h, err := NewLaneHealthAt(2, cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		h.OnConnected(t0)

		var blackholedAt time.Time
		for step := 1; step <= 100; step++ {
			now := t0.Add(time.Duration(step) * 100 * time.Millisecond)
			h.OnTx(now)
			h.UpdateTCPHint(TCPProgressHint{
				Valid:           true,
				SRTT:            1500 * time.Millisecond,
				RTTVar:          400 * time.Millisecond,
				RTO:             2500 * time.Millisecond,
				QueueDelay:      1500 * time.Millisecond, // clamps to 5s PongTimeoutMax
				TxOutstanding:   true,
				LastAckProgress: t0,
				RxProgress:      true,
			})
			act := h.Evaluate(now)
			if act.State == LaneBlackholed {
				blackholedAt = now
				break
			}
		}
		if blackholedAt.IsZero() {
			t.Fatalf("high-timeout 1-way blackhole not detected within 10s; state=%v", h.State())
		}
		if elapsed := blackholedAt.Sub(t0); elapsed != 8*time.Second || elapsed > 10*time.Second {
			t.Fatalf("high-timeout blackhole detected at %v, want 8s (<= 10s)", elapsed)
		}
	})
}

// --- 3. TFCShaper ACK Priority Bypass & Bounded Burst Tests ---

func TestV13TFCShaperACKPriorityBypassAndBoundedBurst(t *testing.T) {
	// Verify both stealth-bucket and perf profiles enforce:
	// - ACK items enqueued via EnqueueACK bypass queued bulk backlog in inCh.
	// - Bounded burst of 8 consecutive ACKs yields to inCh before ACK #9 (no bulk starvation).
	for _, profile := range []string{TFCProfileStealthBucket, TFCProfilePerf} {
		t.Run(profile, func(t *testing.T) {
			cfg := DefaultTFCConfig()
			cfg.Profile = profile
			cfg.DisableGapChaff = true
			cfg.AggWindow = 20 * time.Millisecond

			var mu sync.Mutex
			var emitted [][]byte
			doneAll := make(chan struct{})
			const totalBulk = 12
			const totalACK = 12
			var seenItems atomic.Int32

			shaper, err := NewTFCShaper(cfg, func(block []byte) error {
				cp := append([]byte(nil), block...)
				mu.Lock()
				emitted = append(emitted, cp)
				mu.Unlock()
				reasm := NewFragReassembler(MaxPayloadSize)
				items, _, uerr := reasm.UnpackBlock(cp)
				if uerr != nil {
					return uerr
				}
				if seenItems.Add(int32(len(items))) == totalBulk+totalACK {
					close(doneAll)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}

			// Pre-fill bulk backlog FIRST, then enqueue 12 ACKs into ackInCh BEFORE starting Run.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			for i := 0; i < totalBulk; i++ {
				pkt := make([]byte, 800)
				pkt[0] = 'B'
				pkt[1] = byte(i)
				if !shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: pkt}) {
					t.Fatalf("bulk enqueue %d failed", i)
				}
			}
			for i := 0; i < totalACK; i++ {
				pkt := make([]byte, 52)
				pkt[0] = 'A'
				pkt[1] = byte(i)
				if err := shaper.EnqueueACK(ctx, TFCItem{SubType: SubIPComplete, Data: pkt}); err != nil {
					t.Fatalf("EnqueueACK %d failed: %v", i, err)
				}
			}

			runDone := make(chan error, 1)
			go func() {
				runDone <- shaper.Run(ctx)
			}()

			select {
			case <-doneAll:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for all items (got %d/%d)", seenItems.Load(), totalBulk+totalACK)
			}
			cancel()
			<-runDone

			// Unpack emitted blocks in exact wire order and inspect packet kinds.
			mu.Lock()
			blocksCopy := append([][]byte(nil), emitted...)
			mu.Unlock()

			reasm := NewFragReassembler(MaxPayloadSize)
			var order []byte
			for _, blk := range blocksCopy {
				items, _, err := reasm.UnpackBlock(blk)
				if err != nil {
					t.Fatalf("UnpackBlock err: %v", err)
				}
				for _, it := range items {
					order = append(order, it.Data[0])
				}
			}
			if len(order) != totalBulk+totalACK {
				t.Fatalf("decoded %d items, want %d", len(order), totalBulk+totalACK)
			}
			// First 8 items MUST be ACKs (bypassing bulk backlog).
			for i := 0; i < DefaultTFCMaxACKBurst; i++ {
				if order[i] != 'A' {
					t.Fatalf("order[%d]=%c, want 'A' (ACK priority violated); full order=%s", i, order[i], string(order))
				}
			}
			// Item #8 (9th item, 0-indexed) MUST be Bulk (bounded burst of 8 yields to inCh).
			if order[DefaultTFCMaxACKBurst] != 'B' {
				t.Fatalf("order[%d]=%c, want 'B' (bounded burst yield violated); full order=%s",
					DefaultTFCMaxACKBurst, order[DefaultTFCMaxACKBurst], string(order))
			}
			// Remaining 4 ACKs MUST immediately preempt the rest of the bulk backlog.
			for i := DefaultTFCMaxACKBurst + 1; i < DefaultTFCMaxACKBurst+1+(totalACK-DefaultTFCMaxACKBurst); i++ {
				if order[i] != 'A' {
					t.Fatalf("order[%d]=%c, want 'A' after bounded yield; full order=%s", i, order[i], string(order))
				}
			}
		})
	}

	// Verify an ACK arriving mid-AggWindow flushes immediately without waiting for AggWindow.
	cfg := DefaultTFCConfig()
	cfg.DisableGapChaff = true
	cfg.AggWindow = 80 * time.Millisecond
	flushed := make(chan time.Time, 4)
	shaper, err := NewTFCShaper(cfg, func(block []byte) error {
		select {
		case flushed <- time.Now():
		default:
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- shaper.Run(ctx) }()

	tStart := time.Now()
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(1, 200)})
	time.Sleep(5 * time.Millisecond)
	if err := shaper.EnqueueACK(ctx, TFCItem{SubType: SubIPComplete, Data: makePatternPacket(2, 52)}); err != nil {
		t.Fatal(err)
	}
	select {
	case ts := <-flushed:
		if dt := ts.Sub(tStart); dt >= 50*time.Millisecond {
			t.Fatalf("ACK waited for AggWindow (elapsed %v >= 50ms)", dt)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for ACK immediate flush")
	}
	cancel()
	<-runDone
}

// --- 4. Adaptive Gap Chaff Suppression & 5s Stepwise Recovery Tests ---

func TestV13AdaptiveGapChaffSuppressionAndRecovery(t *testing.T) {
	// 1. Deterministic controller state-machine test (exact 5s stepwise recovery).
	t0 := time.Unix(1_700_000_000, 0)
	ctrl := newAdaptiveChaffController(5 * time.Second)

	// High loss -> immediate ChaffSuppressed (reason loss).
	st, rsn := ctrl.update(ShaperPressure{RetransRatio: 0.02}, t0)
	if st != ChaffSuppressed || rsn != chaffSuppressLoss {
		t.Fatalf("loss escalation got (%v, %v), want (suppressed, loss)", st, rsn)
	}

	// Pressure clears at t+1s: stays Suppressed until 5s sustained low pressure (t+6s).
	if st, _ = ctrl.update(ShaperPressure{}, t0.Add(1*time.Second)); st != ChaffSuppressed {
		t.Fatalf("premature recovery at start of low pressure: %v", st)
	}
	if st, _ = ctrl.update(ShaperPressure{}, t0.Add(5900*time.Millisecond)); st != ChaffSuppressed {
		t.Fatalf("premature recovery at +4.9s: %v", st)
	}
	// At +5.0s sustained low pressure (t+6s): steps Suppressed -> Reduced ONLY (not straight to Normal!).
	if st, _ = ctrl.update(ShaperPressure{}, t0.Add(6*time.Second)); st != ChaffReduced {
		t.Fatalf("expected stepwise recovery to ChaffReduced at +5s, got %v", st)
	}
	// Stays Reduced at +9.9s (3.9s after stepping to Reduced).
	if st, _ = ctrl.update(ShaperPressure{}, t0.Add(10900*time.Millisecond)); st != ChaffReduced {
		t.Fatalf("premature recovery to Normal at +4.9s: %v", st)
	}
	// At +5.0s more (t+11s): steps Reduced -> Normal!
	if st, _ = ctrl.update(ShaperPressure{}, t0.Add(11*time.Second)); st != ChaffNormal {
		t.Fatalf("expected recovery to ChaffNormal at +10s, got %v", st)
	}

	// Mid-recovery spike resets recovery clock immediately.
	ctrl.update(ShaperPressure{OldestQueueWait: 30 * time.Millisecond}, t0.Add(20*time.Second))
	ctrl.update(ShaperPressure{}, t0.Add(21*time.Second))
	ctrl.update(ShaperPressure{}, t0.Add(25*time.Second)) // 4s low
	if st, rsn = ctrl.update(ShaperPressure{ExpansionRatio: 1.30}, t0.Add(25500*time.Millisecond)); st != ChaffSuppressed || rsn != chaffSuppressBudget {
		t.Fatalf("budget spike got (%v, %v)", st, rsn)
	}
	ctrl.update(ShaperPressure{}, t0.Add(26*time.Second))
	if st, _ = ctrl.update(ShaperPressure{}, t0.Add(29*time.Second)); st != ChaffSuppressed {
		t.Fatalf("recovery timer was not reset after spike: %v", st)
	}

	// 2. Live TFCShaper test: suppression counters (loss, congestion, budget), reduced cap=1,
	//    and stepwise recovery back to Normal using deterministic virtual clock on shaper.
	cfg := TFCConfig{
		Profile:           TFCProfileStealthBucket,
		MaxBlock:          1424,
		Buckets:           []int{256, 512, 1024, 1424},
		AggWindow:         2 * time.Millisecond,
		GapChaffMinBlocks: 3,
		GapChaffMaxBlocks: 3,
		GapChaffMinDelay:  8 * time.Millisecond,
		GapChaffMaxDelay:  12 * time.Millisecond,
	}

	var clockMu sync.Mutex
	simNow := t0
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return simNow
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		simNow = ts
		clockMu.Unlock()
	}

	var pMu sync.Mutex
	curPressure := ShaperPressure{RetransRatio: 0.02} // Suppressed due to loss
	setPressure := func(p ShaperPressure) {
		pMu.Lock()
		curPressure = p
		pMu.Unlock()
	}

	shaper, err := NewTFCShaper(cfg, func(block []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	shaper.nowFn = getNow
	shaper.SetPressureFunc(func() ShaperPressure {
		pMu.Lock()
		defer pMu.Unlock()
		return curPressure
	})

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- shaper.Run(ctx) }()

	// Burst #1 under Loss suppression -> 0 gap chaff, GapSuppressedLoss >= 1.
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(1, 120), Immediate: true})
	time.Sleep(40 * time.Millisecond)
	if snap := shaper.StatsSnapshot(); snap.GapChaffBlocks != 0 || snap.GapSuppressedLoss == 0 || shaper.ChaffState() != ChaffSuppressed {
		t.Fatalf("loss suppression failed: state=%v snap=%+v", shaper.ChaffState(), snap)
	}

	// Burst #2 under Congestion suppression -> 0 gap chaff, GapSuppressedCongestion >= 1.
	setPressure(ShaperPressure{OldestQueueWait: 30 * time.Millisecond})
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(2, 120), Immediate: true})
	time.Sleep(40 * time.Millisecond)
	if snap := shaper.StatsSnapshot(); snap.GapChaffBlocks != 0 || snap.GapSuppressedCongestion == 0 {
		t.Fatalf("congestion suppression failed: snap=%+v", snap)
	}

	// Burst #3 under Budget suppression -> 0 gap chaff, GapSuppressedBudget >= 1.
	setPressure(ShaperPressure{ExpansionRatio: 1.35})
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(3, 120), Immediate: true})
	time.Sleep(40 * time.Millisecond)
	if snap := shaper.StatsSnapshot(); snap.GapChaffBlocks != 0 || snap.GapSuppressedBudget == 0 {
		t.Fatalf("budget suppression failed: snap=%+v", snap)
	}

	// Clear pressure and advance clock step-by-step:
	// First sample starts low-pressure timer at t0+1s (still Suppressed).
	setPressure(ShaperPressure{})
	setNow(t0.Add(1 * time.Second))
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(4, 120), Immediate: true})
	time.Sleep(30 * time.Millisecond)
	if shaper.ChaffState() != ChaffSuppressed || shaper.Stats().GapChaffBlocks.Load() != 0 {
		t.Fatalf("unexpected early recovery: state=%v gapBlocks=%d", shaper.ChaffState(), shaper.Stats().GapChaffBlocks.Load())
	}

	// Advance +5s to t0+6s -> steps Suppressed -> ChaffReduced (burst capped to <= 1 block!).
	setNow(t0.Add(6 * time.Second))
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(5, 120), Immediate: true})
	time.Sleep(50 * time.Millisecond)
	if shaper.ChaffState() != ChaffReduced {
		t.Fatalf("expected ChaffReduced after 5s low pressure, got %v", shaper.ChaffState())
	}
	// Verify Reduced mode NEVER emits > 1 gap chaff block per burst (despite GapChaffMinBlocks=3!).
	reducedEmitted := uint64(0)
	const reducedTrials = 24
	for i := 0; i < reducedTrials; i++ {
		before := shaper.Stats().GapChaffBlocks.Load()
		shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(byte(i+10), 120), Immediate: true})
		time.Sleep(25 * time.Millisecond)
		delta := shaper.Stats().GapChaffBlocks.Load() - before
		if delta > 1 {
			t.Fatalf("ChaffReduced emitted %d gap chaff blocks in one burst, want <= 1", delta)
		}
		reducedEmitted += delta
	}
	if reducedEmitted == 0 || reducedEmitted == reducedTrials {
		t.Fatalf("ChaffReduced probability did not halve as expected: %d/%d bursts emitted", reducedEmitted, reducedTrials)
	}

	// Advance another +5s to t0+11s -> steps ChaffReduced -> ChaffNormal (emits full 3 gap blocks!).
	setNow(t0.Add(11 * time.Second))
	beforeNormal := shaper.Stats().GapChaffBlocks.Load()
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(99, 120), Immediate: true})
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if shaper.Stats().GapChaffBlocks.Load()-beforeNormal >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if shaper.ChaffState() != ChaffNormal {
		t.Fatalf("expected ChaffNormal after second 5s window, got %v", shaper.ChaffState())
	}
	if got := shaper.Stats().GapChaffBlocks.Load() - beforeNormal; got != 3 {
		t.Fatalf("ChaffNormal emitted %d gap chaff blocks, want 3", got)
	}

	// Verify exact accounting identity: ChaffBytes == PaddingBytes + GapChaffBytes.
	snap := shaper.StatsSnapshot()
	if snap.PaddingBytes+snap.GapChaffBytes != snap.ChaffBytes {
		t.Fatalf("chaff split mismatch: padding=%d + gap=%d != chaff=%d",
			snap.PaddingBytes, snap.GapChaffBytes, snap.ChaffBytes)
	}
	if snap.GapChaffBytes == 0 || snap.PaddingBytes == 0 {
		t.Fatalf("expected non-zero PaddingBytes and GapChaffBytes: %+v", snap)
	}

	cancel()
	<-runDone
}

// --- 5. Dual-Cap MSS Quantization & SubDualIP Dynamic Shrink Tests ---

func TestV13DualCapMSSQuantizationAndSubDualIPProtection(t *testing.T) {
	cfg := DefaultTFCConfig() // stealth-bucket, MaxBlock=1424, [256, 512, 1024, 1424]
	packer, err := NewTFCPacker(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := packer.SetDynamicBudget(1344, 1424, []int{256, 512, 1024, 1344, 1424}); err != nil {
		t.Fatalf("SetDynamicBudget(1344, 1424) failed: %v", err)
	}

	// 1. 1380B full IP packet (wireLen=1383) emits intact into 1424B with ZERO AGGFRAG fragments!
	pkt1380 := makePatternPacket(1, 1380)
	blocks, err := packer.PackBatch([]TFCItem{{SubType: SubIPComplete, Data: pkt1380}})
	if err != nil {
		t.Fatalf("PackBatch(1380B) err: %v", err)
	}
	if len(blocks) != 1 || len(blocks[0]) != 1424 {
		t.Fatalf("1380B dual-cap produced %d blocks (lens=%v), want 1 block of 1424B", len(blocks), blockLens(blocks))
	}
	snap := packer.Stats().Snapshot()
	if snap.FragmentedIPPackets != 0 || snap.FragmentedPackets != 0 {
		t.Fatalf("1380B under dual-cap 1344/1424 triggered fragmentation: %+v", snap)
	}
	if snap.OversizePreservedBlocks != 1 || snap.AlignedBlocks != 0 {
		t.Fatalf("1380B block counters mismatch: aligned=%d oversize=%d", snap.AlignedBlocks, snap.OversizePreservedBlocks)
	}
	reasm := NewFragReassembler(MaxPayloadSize)
	dec, _, err := reasm.UnpackBlock(blocks[0])
	if err != nil || len(dec) != 1 || !bytes.Equal(dec[0].Data, pkt1380) {
		t.Fatalf("1380B reassembly mismatch: dec=%d err=%v", len(dec), err)
	}

	// 2. 1341B IP packet (wireLen=1344) aligns cleanly into 1344B with 0 padding!
	pkt1341 := makePatternPacket(2, 1341)
	blocks, err = packer.PackBatch([]TFCItem{{SubType: SubIPComplete, Data: pkt1341}})
	if err != nil {
		t.Fatalf("PackBatch(1341B) err: %v", err)
	}
	if len(blocks) != 1 || len(blocks[0]) != 1344 {
		t.Fatalf("1341B produced %v, want [1344]", blockLens(blocks))
	}
	snap = packer.Stats().Snapshot()
	if snap.AlignedBlocks != 1 || snap.OversizePreservedBlocks != 1 || snap.FragmentedIPPackets != 0 {
		t.Fatalf("post-1341B stats mismatch: %+v", snap)
	}

	// 3. Two 700B packets (703+703=1406 > 1344) MUST NOT overflow into 1424B; each stays <= 1344B!
	p700a := makePatternPacket(3, 700)
	p700b := makePatternPacket(4, 700)
	blocks, err = packer.PackBatch([]TFCItem{
		{SubType: SubIPComplete, Data: p700a},
		{SubType: SubIPComplete, Data: p700b},
	})
	if err != nil {
		t.Fatalf("PackBatch(2x700B) err: %v", err)
	}
	if len(blocks) != 2 || len(blocks[0]) != 1024 || len(blocks[1]) != 1024 {
		t.Fatalf("2x700B produced %v, want [1024 1024] (aligned <= 1344)", blockLens(blocks))
	}

	// 4. Jumbo 4200B packet (> 1424) fragments cleanly into <= 1344B aligned blocks.
	pkt4200 := makePatternPacket(5, 4200)
	blocks, err = packer.PackBatch([]TFCItem{{SubType: SubIPComplete, Data: pkt4200}})
	if err != nil {
		t.Fatalf("PackBatch(4200B) err: %v", err)
	}
	for i, blk := range blocks {
		if len(blk) > 1344 {
			t.Fatalf("fragment block[%d] len=%d > alignedCap 1344", i, len(blk))
		}
	}
	var gotJumbo []DecodedItem
	for _, blk := range blocks {
		d, _, uerr := reasm.UnpackBlock(blk)
		if uerr != nil {
			t.Fatalf("jumbo unpack err: %v", uerr)
		}
		gotJumbo = append(gotJumbo, d...)
	}
	if len(gotJumbo) != 1 || !bytes.Equal(gotJumbo[0].Data, pkt4200) {
		t.Fatal("jumbo 4200B reassembly failed")
	}
	if packer.Stats().FragmentedIPPackets.Load() != 1 {
		t.Fatalf("FragmentedIPPackets = %d, want 1", packer.Stats().FragmentedIPPackets.Load())
	}

	// 5. SubDualIP MUST NEVER silently degrade into un-deduped SubIPComplete when dynamic cap shrinks!
	// (a) Under dual-cap 1344/1424, a 1380B SubDualIP (wireLen=1385) stays SubDualIP in 1424B.
	dual1380 := makePatternPacket(6, 1380)
	blocks, err = packer.PackBatch([]TFCItem{{SubType: SubDualIP, DedupID: 0x4242, Data: dual1380}})
	if err != nil {
		t.Fatalf("PackBatch(SubDualIP 1380B) err: %v", err)
	}
	dec, _, err = reasm.UnpackBlock(blocks[0])
	if err != nil || len(dec) != 1 || dec[0].SubType != SubDualIP || dec[0].DedupID != 0x4242 || !bytes.Equal(dec[0].Data, dual1380) {
		t.Fatalf("SubDualIP 1380B degraded or corrupted: %+v err=%v", dec, err)
	}

	// (b) Even if dynamic cap shrinks all the way to 1024/1024, an already-queued 1200B SubDualIP
	//     (which fit origPackCap=1424) MUST STILL emit intact as SubDualIP (never SubIPComplete)!
	if err := packer.SetDynamicBudget(1024, 1024, []int{256, 512, 1024}); err != nil {
		t.Fatalf("SetDynamicBudget(1024, 1024) failed: %v", err)
	}
	dual1200 := makePatternPacket(7, 1200)
	blocks, err = packer.PackBatch([]TFCItem{{SubType: SubDualIP, DedupID: 0x7777, Data: dual1200}})
	if err != nil {
		t.Fatalf("PackBatch(SubDualIP 1200B after shrink) err: %v", err)
	}
	dec, _, err = reasm.UnpackBlock(blocks[0])
	if err != nil || len(dec) != 1 || dec[0].SubType != SubDualIP || dec[0].DedupID != 0x7777 || !bytes.Equal(dec[0].Data, dual1200) {
		t.Fatalf("SubDualIP silently degraded after dynamic cap shrink: %+v err=%v", dec, err)
	}

	// 6. TFCShaper applies SetDynamicBudget cleanly ONLY between batches (never mid-fragment chain).
	shaperCfg := DefaultTFCConfig()
	shaperCfg.DisableGapChaff = true
	shaperCfg.AggWindow = 2 * time.Millisecond

	var shaper *TFCShaper
	var emitMu sync.Mutex
	var shaperBlocks [][]byte
	var fragBlockSeen atomic.Int32
	allDone := make(chan struct{})
	var decodedCount atomic.Int32
	shaperReasm := NewFragReassembler(MaxPayloadSize)

	shaper, err = NewTFCShaper(shaperCfg, func(block []byte) error {
		cp := append([]byte(nil), block...)
		emitMu.Lock()
		shaperBlocks = append(shaperBlocks, cp)
		emitMu.Unlock()

		// Mid-fragment-chain: on the very first fragment block of the 4200B jumbo packet,
		// request a dynamic budget shrink to 1024/1024!
		if fragBlockSeen.Add(1) == 1 {
			if serr := shaper.SetDynamicBudget(1024, 1024, []int{256, 512, 1024}); serr != nil {
				return serr
			}
			// Must NOT mutate packer while fragment batch is active!
			if b := shaper.DynamicBudget(); b.AlignedCap != 1424 {
				t.Errorf("SetDynamicBudget applied mid-fragment-chain: alignedCap=%d want 1424", b.AlignedCap)
			}
		}

		items, _, uerr := shaperReasm.UnpackBlock(cp)
		if uerr != nil {
			return uerr
		}
		if decodedCount.Add(int32(len(items))) == 2 {
			close(allDone)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- shaper.Run(ctx) }()

	// Batch 1: 4200B jumbo packet (opens 3-block fragment chain at 1424B).
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(11, 4200), Immediate: true})
	// Wait briefly for batch 1 to complete so batch 2 runs under the new 1024 budget.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if decodedCount.Load() >= 1 && shaper.DynamicBudget().AlignedCap == 1024 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if b := shaper.DynamicBudget(); b.AlignedCap != 1024 {
		t.Fatalf("pending SetDynamicBudget did not apply after fragment chain finished: %+v", b)
	}

	// Batch 2: 900B packet must now quantize under the new 1024B budget.
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(12, 900), Immediate: true})

	select {
	case <-allDone:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for shaper batches (decoded=%d)", decodedCount.Load())
	}
	cancel()
	<-runDone

	emitMu.Lock()
	lastBlkLen := len(shaperBlocks[len(shaperBlocks)-1])
	emitMu.Unlock()
	if lastBlkLen != 1024 {
		t.Fatalf("post-update block len = %d, want 1024", lastBlkLen)
	}
}

func blockLens(blocks [][]byte) []int {
	out := make([]int, len(blocks))
	for i, b := range blocks {
		out[i] = len(b)
	}
	return out
}
