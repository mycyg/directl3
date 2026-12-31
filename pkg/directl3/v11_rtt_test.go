package directl3

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// --- 1. Zero Full-MTU 1380B Fragmentation in Default Stealth-Bucket ---

func TestV11_ZeroFullMTU1380SplitInStealthBucket(t *testing.T) {
	if DefaultTFCMaxBlock != 1424 {
		t.Fatalf("DefaultTFCMaxBlock = %d, want 1424", DefaultTFCMaxBlock)
	}
	wantBuckets := []int{256, 512, 1024, 1424}
	gotBuckets := DefaultStealthBuckets()
	if len(gotBuckets) != len(wantBuckets) {
		t.Fatalf("DefaultStealthBuckets() = %v, want %v", gotBuckets, wantBuckets)
	}
	for i := range wantBuckets {
		if gotBuckets[i] != wantBuckets[i] {
			t.Fatalf("DefaultStealthBuckets()[%d] = %d, want %d", i, gotBuckets[i], wantBuckets[i])
		}
	}

	// Pack multiple full-MTU 1380B IP and DualIP packets under default stealth-bucket.
	cfg := DefaultTFCConfig()
	packer, err := NewTFCPacker(cfg, nil)
	if err != nil {
		t.Fatalf("NewTFCPacker(DefaultTFCConfig): %v", err)
	}

	items := []TFCItem{
		{SubType: SubIPComplete, Data: makePatternPacket(1, DefaultTunMTU)},
		{SubType: SubDualIP, DedupID: 0x1001, Data: makePatternPacket(2, DefaultTunMTU)},
		{SubType: SubIPComplete, Data: makePatternPacket(3, DefaultTunMTU)},
		{SubType: SubDualIP, DedupID: 0x1002, Data: makePatternPacket(4, DefaultTunMTU)},
		{SubType: SubIPComplete, Data: makePatternPacket(5, DefaultTunMTU)},
	}

	blocks, err := packer.PackBatch(items)
	if err != nil {
		t.Fatalf("PackBatch failed: %v", err)
	}
	if len(blocks) != len(items) {
		t.Fatalf("expected %d blocks (1 per 1380B packet), got %d", len(items), len(blocks))
	}

	reasm := NewFragReassembler(MaxPayloadSize)
	var decoded []DecodedItem
	var totalWire uint64
	var totalChaff uint64

	for i, blk := range blocks {
		if len(blk) != 1424 {
			t.Fatalf("block[%d] len = %d, want exactly 1424", i, len(blk))
		}
		totalWire += uint64(len(blk))
		got, chaff, err := reasm.UnpackBlock(blk)
		if err != nil {
			t.Fatalf("block[%d] UnpackBlock failed: %v", i, err)
		}
		totalChaff += uint64(chaff)
		decoded = append(decoded, got...)
	}

	if reasm.InProgress() {
		t.Fatal("FragReassembler left with partial fragment")
	}
	if len(decoded) != len(items) {
		t.Fatalf("decoded count = %d, want %d", len(decoded), len(items))
	}
	for i, want := range items {
		if decoded[i].SubType != want.SubType || decoded[i].DedupID != want.DedupID || !bytes.Equal(decoded[i].Data, want.Data) {
			t.Fatalf("roundtrip mismatch at item[%d]", i)
		}
	}

	snap := packer.Stats().Snapshot()
	if snap.FragmentedPackets != 0 {
		t.Fatalf("FragmentedPackets = %d, want 0", snap.FragmentedPackets)
	}
	if snap.TotalWireBytes() != totalWire {
		t.Fatalf("byte conservation failed: stats=%d actual=%d", snap.TotalWireBytes(), totalWire)
	}
	if snap.ChaffBytes != totalChaff {
		t.Fatalf("chaff mismatch: stats=%d unpacked=%d", snap.ChaffBytes, totalChaff)
	}

	// Mixed small + 1380B batch must ALSO produce 0 fragmentation in stealth-bucket!
	mixedPacker, err := NewTFCPacker(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	mixedItems := []TFCItem{
		{SubType: SubIPComplete, Data: makePatternPacket(10, 52)},
		{SubType: SubIPComplete, Data: makePatternPacket(11, DefaultTunMTU)},
		{SubType: SubIPComplete, Data: makePatternPacket(12, DefaultTunMTU)},
	}
	mixedBlocks, err := mixedPacker.PackBatch(mixedItems)
	if err != nil {
		t.Fatalf("mixed PackBatch failed: %v", err)
	}
	if mixedPacker.Stats().Snapshot().FragmentedPackets != 0 {
		t.Fatalf("mixed small+1380B FragmentedPackets = %d, want 0", mixedPacker.Stats().Snapshot().FragmentedPackets)
	}
	if len(mixedBlocks) != 3 || len(mixedBlocks[0]) != 256 || len(mixedBlocks[1]) != 1424 || len(mixedBlocks[2]) != 1424 {
		t.Fatalf("unexpected mixed block sizes: %d blocks", len(mixedBlocks))
	}

	// Explicit MaxBlock: 1360 JSON override onto DefaultConfig must still work cleanly!
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	rawJSON := `{
		"mode": "client",
		"transport": "lowentropy",
		"peer_id": "peer-explicit-1360",
		"token_hex": "` + kg.TokenHex + `",
		"reality_short_id": "` + kg.ShortIDHex + `",
		"server": "127.0.0.1:443",
		"tfc": {"profile": "stealth-bucket", "max_block": 1360}
	}`
	overrideCfg := DefaultConfig()
	if err := json.Unmarshal([]byte(rawJSON), &overrideCfg); err != nil {
		t.Fatalf("unmarshal explicit max_block=1360 failed: %v", err)
	}
	if err := overrideCfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate explicit max_block=1360 failed: %v", err)
	}
	if overrideCfg.TFC.MaxBlock != 1360 || len(overrideCfg.TFC.Buckets) != 4 || overrideCfg.TFC.Buckets[3] != 1360 {
		t.Fatalf("explicit max_block=1360 normalized unexpectedly: %+v", overrideCfg.TFC)
	}
}

// --- 2. Zero-Wait Immediate Flush Bypasses AggWindow While Preserving Buckets ---

func TestV11_ImmediateFlushBypassesAggWindow(t *testing.T) {
	cfg := DefaultTFCConfig()
	cfg.AggWindow = 50 * time.Millisecond
	cfg.DisableGapChaff = true

	type emittedRec struct {
		at   time.Time
		size int
		blk  []byte
	}
	emittedCh := make(chan emittedRec, 16)

	shaper, err := NewTFCShaper(cfg, func(block []byte) error {
		cp := append([]byte(nil), block...)
		emittedCh <- emittedRec{at: time.Now(), size: len(cp), blk: cp}
		return nil
	})
	if err != nil {
		t.Fatalf("NewTFCShaper: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- shaper.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	allowed := map[int]bool{256: true, 512: true, 1024: true, 1424: true}

	// 1. Single Immediate item must emit in < 15ms (well below 50ms AggWindow) AND stay quantized.
	tStart := time.Now()
	if !shaper.Enqueue(TFCItem{
		SubType:   SubIPComplete,
		Data:      makePatternPacket(1, 60),
		Immediate: true,
	}) {
		t.Fatal("enqueue immediate item failed")
	}
	select {
	case rec := <-emittedCh:
		elapsed := rec.at.Sub(tStart)
		if elapsed >= 15*time.Millisecond {
			t.Fatalf("immediate item took %v (want < 15ms, agg_window=50ms)", elapsed)
		}
		if !allowed[rec.size] || rec.size != 256 {
			t.Fatalf("immediate item block size = %d, want 256 (bucket-quantized)", rec.size)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for immediate emit")
	}

	// 2. Non-immediate small item DOES wait on AggWindow (~50ms), proving bypass is selective.
	tBulk := time.Now()
	if !shaper.Enqueue(TFCItem{
		SubType:   SubIPComplete,
		Data:      makePatternPacket(2, 60),
		Immediate: false,
	}) {
		t.Fatal("enqueue bulk item failed")
	}
	select {
	case rec := <-emittedCh:
		elapsed := rec.at.Sub(tBulk)
		if elapsed < 35*time.Millisecond {
			t.Fatalf("non-immediate bulk item flushed too early (%v < 35ms for 50ms agg_window)", elapsed)
		}
		if !allowed[rec.size] {
			t.Fatalf("bulk item block size = %d not in stealth buckets", rec.size)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("timed out waiting for bulk emit")
	}

	// 3. Immediate item arriving while a non-immediate item is waiting in AggWindow flushes BOTH immediately!
	tMixed := time.Now()
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(3, 60), Immediate: false})
	time.Sleep(3 * time.Millisecond)
	shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: makePatternPacket(4, 60), Immediate: true})
	select {
	case rec := <-emittedCh:
		elapsed := rec.at.Sub(tMixed)
		if elapsed >= 20*time.Millisecond {
			t.Fatalf("immediate arrival failed to break AggWindow early: elapsed=%v", elapsed)
		}
		if !allowed[rec.size] {
			t.Fatalf("mixed block size = %d not in stealth buckets", rec.size)
		}
		reasm := NewFragReassembler(MaxPayloadSize)
		items, _, err := reasm.UnpackBlock(rec.blk)
		if err != nil || len(items) != 2 {
			t.Fatalf("expected 2 coalesced items, got %d err=%v", len(items), err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for immediate-woken batch")
	}
}

// --- 3. RTT-Aware Lane Selection Avoids Slow Outlier & SymFlowHash Symmetry ---

func makeTestHealthyLane(t *testing.T, id int, rtt time.Duration, hasRTT bool, degraded bool, queueDepth int) *laneSlot {
	t.Helper()
	t0 := time.Unix(1_700_000_000, 0)
	h, err := NewLaneHealthAt(id, DefaultHealthConfig(), t0)
	if err != nil {
		t.Fatal(err)
	}
	h.OnConnected(t0)
	if hasRTT {
		seq, mono, ok := h.TriggerProbe(t0)
		if !ok {
			t.Fatalf("lane %d TriggerProbe returned ok=false", id)
		}
		if gotRTT, ok := h.OnPong(seq, mono, t0.Add(rtt)); !ok || gotRTT != rtt {
			t.Fatalf("lane %d OnPong got (%v, %v), want (%v, true)", id, gotRTT, ok, rtt)
		}
		if !h.HasRTT() {
			t.Fatalf("lane %d HasRTT() = false after OnPong", id)
		}
	}
	if degraded {
		for i := 0; i < 16; i++ {
			h.RecordSojourn(200 * time.Millisecond)
		}
		h.Evaluate(t0)
		if h.State() != LaneDegraded {
			t.Fatalf("lane %d expected LaneDegraded, got %v", id, h.State())
		}
	}
	s := &laneSlot{
		id:     id,
		isBulk: id > 0,
		sendCh: make(chan outboundPacket, 128),
		health: h,
	}
	s.active.Store(&laneConn{laneID: id})
	for i := 0; i < queueDepth; i++ {
		s.sendCh <- outboundPacket{}
	}
	return s
}

func TestV11_RTTAwareLaneSelectionAvoidsSlowOutlier(t *testing.T) {
	// Verify direction-invariant SymFlowHash for IPv4 & IPv6 while FlowHash remains directional.
	srcV4 := [4]byte{10, 88, 17, 2}
	dstV4 := [4]byte{198, 51, 100, 44}
	fwdV4 := ParseAndClassify(buildIPv4TCP(srcV4, dstV4, 51234, 443, 1, TCPFlagSYN, 0, nil))
	revV4 := ParseAndClassify(buildIPv4TCP(dstV4, srcV4, 443, 51234, 1, TCPFlagSYN|TCPFlagACK, 0, nil))
	if fwdV4.SymFlowHash != revV4.SymFlowHash {
		t.Fatalf("IPv4 SymFlowHash mismatch: fwd=0x%x rev=0x%x", fwdV4.SymFlowHash, revV4.SymFlowHash)
	}
	if !fwdV4.IsTCPSYN || !revV4.IsTCPSYN || fwdV4.IsTCPFINRST {
		t.Fatalf("unexpected TCP flag classification: fwd=%+v rev=%+v", fwdV4, revV4)
	}
	finV4 := ParseAndClassify(buildIPv4TCP(srcV4, dstV4, 51234, 443, 2, TCPFlagFIN|TCPFlagACK, 0, nil))
	if !finV4.IsTCPFINRST || finV4.IsTCPSYN {
		t.Fatalf("FIN classification mismatch: %+v", finV4)
	}

	// IPv6 symmetry check.
	buildV6 := func(sLast, dLast byte, sp, dp uint16) []byte {
		p := make([]byte, 60)
		p[0] = 0x60
		p[6] = ProtoTCP
		p[8], p[23] = 0x20, sLast
		p[24], p[39] = 0x20, dLast
		binary.BigEndian.PutUint16(p[40:42], sp)
		binary.BigEndian.PutUint16(p[42:44], dp)
		p[52] = 0x50
		p[53] = TCPFlagSYN
		return p
	}
	fwdV6 := ParseAndClassify(buildV6(1, 2, 54321, 443))
	revV6 := ParseAndClassify(buildV6(2, 1, 443, 54321))
	if fwdV6.SymFlowHash != revV6.SymFlowHash {
		t.Fatalf("IPv6 SymFlowHash mismatch: fwd=0x%x rev=0x%x", fwdV6.SymFlowHash, revV6.SymFlowHash)
	}

	// 5 healthy lanes: Lane 3 is a 417ms slow outlier; Lanes 0,1,2,4 are ~250ms.
	lanes := []*laneSlot{
		makeTestHealthyLane(t, 0, 250*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 1, 252*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 2, 248*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 3, 417*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 4, 255*time.Millisecond, true, false, 0),
	}

	table := NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL)
	now := time.Now()
	counts := make(map[int]int)

	for i := 0; i < 200; i++ {
		pkt := buildIPv4TCP(srcV4, dstV4, uint16(30000+i), 443, 1, TCPFlagSYN, 0, nil)
		meta := ParseAndClassify(pkt)
		slot, inHS := table.PickOrPin(meta.SymFlowHash, len(pkt), true, false, now, lanes)
		if !inHS || slot == nil {
			t.Fatalf("flow %d failed to pin", i)
		}
		counts[slot.id]++
	}

	if counts[3] != 0 {
		t.Fatalf("slow 417ms outlier Lane 3 picked %d times, want 0 (counts=%v)", counts[3], counts)
	}
	if counts[0] != 0 {
		t.Fatalf("Lane 0 picked %d times when fast bulk lanes 1,2,4 available, want 0 (counts=%v)", counts[0], counts)
	}
	for _, id := range []int{1, 2, 4} {
		if counts[id] < 35 {
			t.Fatalf("fast bulk lane %d underutilized (%d/200 picks); counts=%v", id, counts[id], counts)
		}
	}

	// Fallback check: if Lane 0 is proven 250ms and all bulk lanes are unmeasured (+40ms > +20ms),
	// Lane 0 MUST be selected until bulk lanes have measured RTT!
	coldBulkLanes := []*laneSlot{
		makeTestHealthyLane(t, 0, 250*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 1, 0, false, false, 0),
		makeTestHealthyLane(t, 2, 0, false, false, 0),
	}
	if chosen := selectBestCoherentLane(coldBulkLanes, 0x12345678); chosen == nil || chosen.id != 0 {
		t.Fatalf("expected proven Lane 0 over unmeasured cold bulk lanes, got %v", chosen)
	}
}

// --- 4. Bidirectional Handshake Coherency & 2-Segment PQ ClientHello (Full Engine) ---

type memBlockConn struct {
	net.Conn
	peerID string
	side   string
	mu     sync.Mutex
	laneID int
	onTx   func(side string, laneID int, block []byte)
}

func (c *memBlockConn) ReadBlock() ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *memBlockConn) WriteBlock(block []byte) (int, error) {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(block)))
	wire := make([]byte, 2+len(block))
	copy(wire[:2], hdr[:])
	copy(wire[2:], block)
	if _, err := c.Conn.Write(wire); err != nil {
		return 0, err
	}

	c.mu.Lock()
	lid := c.laneID
	if lid < 0 {
		if entries, _, err := UnpackRawSubEntries(block); err == nil {
			for _, e := range entries {
				if e.SubType == SubControl {
					if msg, err := DecodeCtrlLaneInit(e.Payload); err == nil {
						lid = int(msg.LaneID)
						c.laneID = lid
					}
				}
			}
		}
	}
	c.mu.Unlock()

	if c.onTx != nil {
		cp := append([]byte(nil), block...)
		c.onTx(c.side, lid, cp)
	}
	return len(block), nil
}

func (c *memBlockConn) PeerID() string                   { return c.peerID }
func (c *memBlockConn) TransportName() string            { return TransportLowEntropy }
func (c *memBlockConn) RawConn() net.Conn                { return c.Conn }
func (c *memBlockConn) TLSState() (tls.ConnectionState, bool) { return tls.ConnectionState{}, false }

type memTestClientTransport struct {
	peerID string
	onTx   func(side string, laneID int, block []byte)
}

func (t *memTestClientTransport) Name() string { return TransportLowEntropy }
func (t *memTestClientTransport) Close() error { return nil }
func (t *memTestClientTransport) Dial(ctx context.Context, entry EntryConfig) (TransportConn, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", entry.Addr)
	if err != nil {
		return nil, err
	}
	return &memBlockConn{Conn: raw, peerID: t.peerID, side: "client", laneID: -1, onTx: t.onTx}, nil
}

type memTestServerTransport struct {
	peerID string
	onTx   func(side string, laneID int, block []byte)
}

func (t *memTestServerTransport) Name() string { return TransportLowEntropy }
func (t *memTestServerTransport) Close() error { return nil }
func (t *memTestServerTransport) Handshake(ctx context.Context, rawConn net.Conn) (TransportConn, error) {
	// Wrap server conn so ReadBlock records laneID from initial CtrlLaneInit too!
	return &memServerBlockConn{
		memBlockConn: memBlockConn{Conn: rawConn, peerID: t.peerID, side: "server", laneID: -1, onTx: t.onTx},
	}, nil
}

type memServerBlockConn struct {
	memBlockConn
}

func (c *memServerBlockConn) ReadBlock() ([]byte, error) {
	blk, err := c.memBlockConn.ReadBlock()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.laneID < 0 {
		if entries, _, err := UnpackRawSubEntries(blk); err == nil {
			for _, e := range entries {
				if e.SubType == SubControl {
					if msg, err := DecodeCtrlLaneInit(e.Payload); err == nil {
						c.laneID = int(msg.LaneID)
					}
				}
			}
		}
	}
	c.mu.Unlock()
	return blk, nil
}

func TestV11_BidirectionalHandshakeCoherencyAndTwoSegClientHello(t *testing.T) {
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	cliIP := [4]byte{10, 88, 17, 2}
	siteIP := [4]byte{198, 51, 100, 88}

	type wireAudit struct {
		side   string
		laneID int
		blkLen int
		sub    uint8
		seq    uint32
		tag    string
	}
	var (
		auditMu     sync.Mutex
		audits      []wireAudit
		badBlkSizes []int
	)
	allowedBuckets := map[int]bool{256: true, 512: true, 1024: true, 1424: true}

	onTx := func(side string, laneID int, block []byte) {
		auditMu.Lock()
		defer auditMu.Unlock()
		if !allowedBuckets[len(block)] {
			badBlkSizes = append(badBlkSizes, len(block))
		}
		entries, _, err := UnpackRawSubEntries(block)
		if err != nil {
			return
		}
		for _, e := range entries {
			var ip []byte
			switch e.SubType {
			case SubIPComplete:
				ip = e.Payload
			case SubDualIP:
				if len(e.Payload) > 2 {
					ip = e.Payload[2:]
				}
			default:
				continue
			}
			if len(ip) >= 40 && ip[9] == ProtoTCP {
				seq := binary.BigEndian.Uint32(ip[24:28])
				tag := ""
				if len(ip) > 40 {
					end := 40 + 16
					if end > len(ip) {
						end = len(ip)
					}
					tag = string(ip[40:end])
				}
				audits = append(audits, wireAudit{
					side:   side,
					laneID: laneID,
					blkLen: len(block),
					sub:    e.SubType,
					seq:    seq,
					tag:    tag,
				})
			}
		}
	}

	srvCfg := DefaultConfig()
	srvCfg.Mode = ModeServer
	srvCfg.Transport = TransportLowEntropy
	srvCfg.ListenAddrs = []string{"127.0.0.1:0"}
	srvCfg.Peers = []PeerConfig{{
		ID:         "peer-v11",
		ShortID:    kg.ShortIDHex,
		TokenHex:   kg.TokenHex,
		AssignedIP: "10.88.17.2",
	}}
	srvCfg.Lanes = 5
	srvCfg.StatsInterval = 0
	srvCfg.TFC.DisableGapChaff = true
	srvCfg.TFC.AggWindow = 25 * time.Millisecond // Large AggWindow to also verify 0-wait immediate flush!
	srvCfg.Lifecycle.DormantMode = DormantModeDisabled

	srvTun := NewPipeTun("srv-v11", DefaultTunMTU, 512)
	srvEng, err := NewEngine(srvCfg, srvTun, EngineDeps{
		ServerTransport: &memTestServerTransport{peerID: "peer-v11", onTx: onTx},
	})
	if err != nil {
		t.Fatalf("NewEngine server: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvEng.ServeListener(srvCtx, ln) }()
	defer func() {
		srvCancel()
		<-srvDone
	}()

	cliCfg := DefaultConfig()
	cliCfg.Mode = ModeClient
	cliCfg.Transport = TransportLowEntropy
	cliCfg.PeerID = "peer-v11"
	cliCfg.TokenHex = kg.TokenHex
	cliCfg.RealityShortID = kg.ShortIDHex
	cliCfg.Server = ln.Addr().String()
	cliCfg.Lanes = 5
	cliCfg.StatsInterval = 0
	cliCfg.TFC.DisableGapChaff = true
	cliCfg.TFC.AggWindow = 25 * time.Millisecond
	cliCfg.Lifecycle.LazyDialMin = 5 * time.Millisecond
	cliCfg.Lifecycle.LazyDialMax = 15 * time.Millisecond
	cliCfg.Lifecycle.DormantMode = DormantModeDisabled

	cliTun := NewPipeTun("cli-v11", DefaultTunMTU, 512)
	cliEng, err := NewEngine(cliCfg, cliTun, EngineDeps{
		ClientTransport: &memTestClientTransport{peerID: "peer-v11", onTx: onTx},
	})
	if err != nil {
		t.Fatalf("NewEngine client: %v", err)
	}

	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := make(chan error, 1)
	go func() { cliDone <- cliEng.Run(cliCtx) }()
	defer func() {
		cliCancel()
		<-cliDone
	}()

	// Wait until all 5 lanes are connected AND initial TriggerProbe has measured RTT on EVERY lane!
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pc := srvEng.PeerTable().ActiveByID("peer-v11")
		if cliEng.ActiveLaneCount() == 5 && pc != nil && pc.ActiveLaneCount() == 5 {
			allMeasured := true
			for i := 0; i < 5; i++ {
				if !cliEng.lanes[i].health.HasRTT() || !pc.lanes[i].health.HasRTT() {
					allMeasured = false
					break
				}
			}
			if allMeasured {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	pc := srvEng.PeerTable().ActiveByID("peer-v11")
	for i := 0; i < 5; i++ {
		if !cliEng.lanes[i].health.HasRTT() || !pc.lanes[i].health.HasRTT() {
			t.Fatalf("lane %d missing initial measured RTT (cli=%v srv=%v)",
				i, cliEng.lanes[i].health.HasRTT(), pc.lanes[i].health.HasRTT())
		}
	}

	readTun := func(tun *PipeTun, desc string) []byte {
		select {
		case p := <-tun.OutChan():
			return p
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s", desc)
			return nil
		}
	}

	const (
		cliPort = uint16(52001)
		srvPort = uint16(443)
	)

	// Step 1: Client -> Server TCP SYN (seq=1)
	syn := buildIPv4TCP(cliIP, siteIP, cliPort, srvPort, 1, TCPFlagSYN, 0, nil)
	if err := cliTun.Inject(syn); err != nil {
		t.Fatal(err)
	}
	readTun(srvTun, "SYN at server")

	// Step 2: Server -> Client TCP SYN-ACK (seq=10)
	synAck := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, 10, TCPFlagSYN|TCPFlagACK, 0, nil)
	if err := srvTun.Inject(synAck); err != nil {
		t.Fatal(err)
	}
	readTun(cliTun, "SYN-ACK at client")

	// Step 3: Client -> Server ACK (seq=2) + 2-segment PQ ClientHello:
	//   Seg 1: 1340B payload (1380B full MTU IP packet, TLS ClientHello header 0x16 0x03 0x01 ... 0x01)
	//   Seg 2: 400B payload (440B continuation segment, non-dual!)
	ackPkt := buildIPv4TCP(cliIP, siteIP, cliPort, srvPort, 2, TCPFlagACK, 0, nil)
	chSeg1Payload := make([]byte, 1340)
	chSeg1Payload[0] = 0x16
	chSeg1Payload[1] = 0x03
	chSeg1Payload[2] = 0x01
	chSeg1Payload[5] = 0x01
	copy(chSeg1Payload[16:], "PQ-CLIENTHELLO-1")
	chSeg1 := buildIPv4TCP(cliIP, siteIP, cliPort, srvPort, 3, TCPFlagPSH|TCPFlagACK, 0, chSeg1Payload)
	chSeg2Payload := make([]byte, 400)
	copy(chSeg2Payload, "PQ-CLIENTHELLO-2")
	chSeg2 := buildIPv4TCP(cliIP, siteIP, cliPort, srvPort, 4, TCPFlagPSH|TCPFlagACK, 0, chSeg2Payload)

	for _, p := range [][]byte{ackPkt, chSeg1, chSeg2} {
		if err := cliTun.Inject(p); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		readTun(srvTun, "client ACK/ClientHello seg")
	}

	// Step 4: Server -> Client ServerHello (160B) + 3x1380B Cert (1340B payload each) + Finished (96B)
	shPayload := make([]byte, 120)
	copy(shPayload, "TLS-SERVERHELLO!")
	srvHello := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, 11, TCPFlagPSH|TCPFlagACK, 0, shPayload)
	cert1 := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, 12, TCPFlagACK, 0, append([]byte("TLS-CERT-SEG-01!"), make([]byte, 1340-16)...))
	cert2 := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, 13, TCPFlagACK, 0, append([]byte("TLS-CERT-SEG-02!"), make([]byte, 1340-16)...))
	cert3 := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, 14, TCPFlagPSH|TCPFlagACK, 0, append([]byte("TLS-CERT-SEG-03!"), make([]byte, 1340-16)...))
	srvFin := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, 15, TCPFlagPSH|TCPFlagACK, 0, append([]byte("TLS-SRV-FINISH!!"), make([]byte, 56)...))

	for _, p := range [][]byte{srvHello, cert1, cert2, cert3, srvFin} {
		if err := srvTun.Inject(p); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		readTun(cliTun, "server TLS handshake packet")
	}

	// Step 5: Client -> Server Finished (seq=5) + HTTP GET (seq=6)
	cliFin := buildIPv4TCP(cliIP, siteIP, cliPort, srvPort, 5, TCPFlagPSH|TCPFlagACK, 0, append([]byte("TLS-CLI-FINISH!!"), make([]byte, 40)...))
	httpGet := buildIPv4TCP(cliIP, siteIP, cliPort, srvPort, 6, TCPFlagPSH|TCPFlagACK, 0, append([]byte("HTTP-GET-INDEX!!"), make([]byte, 280)...))
	for _, p := range [][]byte{cliFin, httpGet} {
		if err := cliTun.Inject(p); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		readTun(srvTun, "client Finished/HTTP GET")
	}

	// Step 6: Server -> Client HTTP 200 OK (seq=16)
	http200 := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, 16, TCPFlagPSH|TCPFlagACK, 0, append([]byte("HTTP-200-OK-BODY"), make([]byte, 1184)...))
	if err := srvTun.Inject(http200); err != nil {
		t.Fatal(err)
	}
	readTun(cliTun, "server HTTP 200 OK")

	// Verify ALL handshake + initial HTTP segments stayed on the EXACT SAME pinned lane in BOTH directions!
	auditMu.Lock()
	if len(badBlkSizes) > 0 {
		auditMu.Unlock()
		t.Fatalf("disallowed wire block sizes emitted: %v", badBlkSizes)
	}

	pinnedLane := -1
	clientSingleSeqs := map[uint32]int{}
	serverSingleSeqs := map[uint32]int{}
	ch1Lanes := map[int]bool{}
	for _, a := range audits {
		if a.side == "client" {
			if a.seq == 3 {
				ch1Lanes[a.laneID] = true
			}
			if a.seq == 2 || a.seq == 4 || a.seq == 5 || a.seq == 6 {
				clientSingleSeqs[a.seq] = a.laneID
				if pinnedLane < 0 {
					pinnedLane = a.laneID
				}
			}
		} else if a.side == "server" {
			if a.seq >= 11 && a.seq <= 16 {
				serverSingleSeqs[a.seq] = a.laneID
			}
		}
	}
	auditMu.Unlock()

	if pinnedLane < 0 {
		t.Fatal("failed to observe pinned handshake lane")
	}
	if !ch1Lanes[pinnedLane] {
		t.Fatalf("ClientHello Seg 1 (seq=3) did not transmit primary on pinnedLane=%d (saw lanes=%v)", pinnedLane, ch1Lanes)
	}
	for _, seq := range []uint32{2, 4, 5, 6} {
		if got, ok := clientSingleSeqs[seq]; !ok || got != pinnedLane {
			t.Fatalf("client handshake seq=%d routed on lane %d (ok=%v), want pinnedLane=%d", seq, got, ok, pinnedLane)
		}
	}
	for _, seq := range []uint32{11, 12, 13, 14, 15, 16} {
		if got, ok := serverSingleSeqs[seq]; !ok || got != pinnedLane {
			t.Fatalf("server handshake/Cert/HTTP200 seq=%d routed on lane %d (ok=%v), want pinnedLane=%d", seq, got, ok, pinnedLane)
		}
	}

	// Verify ZERO MTU fragmentation across ALL 5 lanes on BOTH Client and Server!
	for i := 0; i < 5; i++ {
		if f := cliEng.lanes[i].shaper.StatsSnapshot().FragmentedPackets; f != 0 {
			t.Fatalf("client lane %d FragmentedPackets = %d, want 0", i, f)
		}
		if f := pc.lanes[i].shaper.StatsSnapshot().FragmentedPackets; f != 0 {
			t.Fatalf("server lane %d FragmentedPackets = %d, want 0", i, f)
		}
	}

	// Step 7: Graduate past 24 KiB (DefaultHandshakeCoherentBytes = 24576) ->
	// Server sends 22 more 1380B bulk packets (~30 KiB), then verify PickOrPin reports
	// graduated (inHandshake=false) and client 40B pure TCP ACK moves back to Express Lane 0!
	for i := uint32(100); i < 122; i++ {
		bulk := buildIPv4TCP(siteIP, cliIP, srvPort, cliPort, i, TCPFlagACK, 0, make([]byte, 1340))
		if err := srvTun.Inject(bulk); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 22; i++ {
		readTun(cliTun, "server bulk packet")
	}

	symHash := ParseAndClassify(syn).SymFlowHash
	if _, inHS := pc.flowPin.PickOrPin(symHash, 1380, false, false, time.Now(), pc.lanes); inHS {
		t.Fatal("server flow did not graduate after >24 KiB")
	}
	if _, inHS := cliEng.flowPin.PickOrPin(symHash, 40, false, false, time.Now(), cliEng.lanes); inHS {
		t.Fatal("client flow did not graduate after receiving >24 KiB")
	}

	// Send a graduated 40B ACK from client (seq=200) -> must route to Express Lane 0!
	gradAck := buildIPv4TCP(cliIP, siteIP, cliPort, srvPort, 200, TCPFlagACK, 0, nil)
	if err := cliTun.Inject(gradAck); err != nil {
		t.Fatal(err)
	}
	readTun(srvTun, "graduated client ACK")

	auditMu.Lock()
	gradAckLane := -1
	for _, a := range audits {
		if a.side == "client" && a.seq == 200 {
			gradAckLane = a.laneID
		}
	}
	auditMu.Unlock()
	if gradAckLane != 0 {
		t.Fatalf("graduated 40B client ACK routed on lane %d, want Express Lane 0", gradAckLane)
	}

	// Still ZERO fragmentation after full handshake + 30 KiB of 1380B bulk packets!
	for i := 0; i < 5; i++ {
		if f := cliEng.lanes[i].shaper.StatsSnapshot().FragmentedPackets; f != 0 {
			t.Fatalf("post-bulk client lane %d FragmentedPackets = %d, want 0", i, f)
		}
		if f := pc.lanes[i].shaper.StatsSnapshot().FragmentedPackets; f != 0 {
			t.Fatalf("post-bulk server lane %d FragmentedPackets = %d, want 0", i, f)
		}
	}
}

// --- 5. DormantModeDisabled & Fast Wakeup Dial Delay ---

func TestV11_DormantDisabledAndFastWake(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)

	// 1. "disabled" (plus aliases "off" and "none") never enter dormant even after 24h idle.
	for _, mode := range []string{DormantModeDisabled, "off", "none", "DISABLED"} {
		cfg := DefaultLifecycleConfig()
		cfg.DormantMode = mode
		cfg.DormantAfter = 1 * time.Second
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("mode %q validation failed: %v", mode, err)
		}
		if cfg.DormantMode != DormantModeDisabled {
			t.Fatalf("mode %q normalized to %q, want %q", mode, cfg.DormantMode, DormantModeDisabled)
		}

		dc, err := NewDormantController(cfg, t0)
		if err != nil {
			t.Fatal(err)
		}
		tr := dc.Evaluate(t0.Add(24 * time.Hour))
		if tr.Changed || tr.Dormant {
			t.Fatalf("mode %q entered dormant after 24h: %+v", mode, tr)
		}
		if dc.IsDormant() || !dc.Lane0Active() || !dc.BulkLanesActive() || !dc.ChaffAllowed() || !dc.StandbyProbesAllowed() {
			t.Fatalf("mode %q capability flags incorrect", mode)
		}
	}

	// 2. WakeDialDelay defaults to [0..50ms] while cold-start StaggeredDialDelays remains [400ms..3.5s].
	lcCfg := DefaultLifecycleConfig()
	lc, err := NewLaneLifecycle(lcCfg)
	if err != nil {
		t.Fatal(err)
	}
	if lc.NextWakeDialDelay(0) != 0 {
		t.Fatalf("NextWakeDialDelay(0) = %v, want 0", lc.NextWakeDialDelay(0))
	}
	for i := 0; i < 100; i++ {
		d := lc.NextWakeDialDelay(1 + (i % 4))
		if d < 0 || d > DefaultWakeDialMax {
			t.Fatalf("NextWakeDialDelay = %v out of [0..%v]", d, DefaultWakeDialMax)
		}
	}
	coldDelays := lc.StaggeredDialDelays(5)
	for i := 1; i < len(coldDelays); i++ {
		if coldDelays[i] < DefaultLazyDialMin || coldDelays[i] > DefaultLazyDialMax {
			t.Fatalf("cold startup StaggeredDialDelays[%d] = %v out of [%v..%v]", i, coldDelays[i], DefaultLazyDialMin, DefaultLazyDialMax)
		}
	}

	// 3. JSON unmarshaling of v1.1 fields (wake_dial_min/max, handshake_coherent_bytes/ttl, rtt_probe_interval, dormant_mode).
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	rawJSON := `{
		"mode": "client",
		"transport": "lowentropy",
		"peer_id": "peer-v11-cfg",
		"token_hex": "` + kg.TokenHex + `",
		"reality_short_id": "` + kg.ShortIDHex + `",
		"server": "127.0.0.1:443",
		"handshake_coherent_bytes": 32768,
		"handshake_coherent_ttl": "12s",
		"health": {"rtt_probe_interval": "20s"},
		"lifecycle": {"dormant_mode": "off", "wake_dial_min": "5ms", "wake_dial_max": "40ms"}
	}`
	parsed := DefaultConfig()
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		t.Fatalf("unmarshal v1.1 config JSON failed: %v", err)
	}
	if err := parsed.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate v1.1 config failed: %v", err)
	}
	if parsed.HandshakeCoherentBytes != 32768 || parsed.HandshakeCoherentTTL.Duration() != 12*time.Second {
		t.Fatalf("coherent config mismatch: bytes=%d ttl=%v", parsed.HandshakeCoherentBytes, parsed.HandshakeCoherentTTL.Duration())
	}
	if parsed.Health.RTTProbeInterval != 20*time.Second {
		t.Fatalf("RTTProbeInterval = %v, want 20s", parsed.Health.RTTProbeInterval)
	}
	if parsed.Lifecycle.DormantMode != DormantModeDisabled || parsed.Lifecycle.WakeDialMin != 5*time.Millisecond || parsed.Lifecycle.WakeDialMax != 40*time.Millisecond {
		t.Fatalf("lifecycle v1.1 fields mismatch: %+v", parsed.Lifecycle)
	}

	// 4. Live Engine wakeup test: keep_lane0 wakes bulk lanes in <= WakeDialMax (not 2s LazyDialMin!).
	srvCfg := DefaultConfig()
	srvCfg.Mode = ModeServer
	srvCfg.Transport = TransportLowEntropy
	srvCfg.ListenAddrs = []string{"127.0.0.1:0"}
	srvCfg.Peers = []PeerConfig{{ID: "peer-wake", ShortID: kg.ShortIDHex, TokenHex: kg.TokenHex, AssignedIP: "10.88.17.2"}}
	srvCfg.Lanes = 3
	srvCfg.StatsInterval = 0
	srvCfg.TFC.DisableGapChaff = true

	srvTun := NewPipeTun("srv-wake", DefaultTunMTU, 128)
	srvEng, err := NewEngine(srvCfg, srvTun, EngineDeps{
		ServerTransport: &memTestServerTransport{peerID: "peer-wake"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvEng.ServeListener(srvCtx, ln) }()
	defer func() { srvCancel(); <-srvDone }()

	cliCfg := DefaultConfig()
	cliCfg.Mode = ModeClient
	cliCfg.Transport = TransportLowEntropy
	cliCfg.PeerID = "peer-wake"
	cliCfg.TokenHex = kg.TokenHex
	cliCfg.RealityShortID = kg.ShortIDHex
	cliCfg.Server = ln.Addr().String()
	cliCfg.Lanes = 3
	cliCfg.StatsInterval = 0
	cliCfg.TFC.DisableGapChaff = true
	cliCfg.Lifecycle.DormantMode = DormantModeKeepLane0
	cliCfg.Lifecycle.DormantAfter = 800 * time.Millisecond
	cliCfg.Lifecycle.LazyDialMin = 450 * time.Millisecond
	cliCfg.Lifecycle.LazyDialMax = 550 * time.Millisecond
	cliCfg.Lifecycle.WakeDialMin = 0
	cliCfg.Lifecycle.WakeDialMax = 40 * time.Millisecond

	cliTun := NewPipeTun("cli-wake", DefaultTunMTU, 128)
	cliEng, err := NewEngine(cliCfg, cliTun, EngineDeps{
		ClientTransport: &memTestClientTransport{peerID: "peer-wake"},
	})
	if err != nil {
		t.Fatal(err)
	}

	tColdStart := time.Now()
	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := make(chan error, 1)
	go func() { cliDone <- cliEng.Run(cliCtx) }()
	defer func() { cliCancel(); <-cliDone }()

	waitCond := func(timeout time.Duration, cond func() bool) bool {
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			if cond() {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}

	if !waitCond(3*time.Second, func() bool { return cliEng.ActiveLaneCount() == 3 }) {
		t.Fatalf("client failed to connect 3 lanes: active=%d", cliEng.ActiveLaneCount())
	}
	if coldElapsed := time.Since(tColdStart); coldElapsed < 400*time.Millisecond {
		t.Fatalf("cold startup did not honor LazyDialMin=450ms (elapsed=%v)", coldElapsed)
	}

	// Wait for keep_lane0 dormancy (only Lane 0 active).
	if !waitCond(3*time.Second, func() bool { return cliEng.DormantController().IsDormant() && cliEng.ActiveLaneCount() == 1 }) {
		t.Fatalf("client did not enter keep_lane0 dormancy: dormant=%v lanes=%d",
			cliEng.DormantController().IsDormant(), cliEng.ActiveLaneCount())
	}

	// Wake via outbound client packet and verify all 3 lanes redial rapidly (< 250ms, NOT 450ms..550ms!).
	tWake := time.Now()
	if err := cliTun.Inject(buildIPv4ICMP([4]byte{10, 88, 17, 2}, [4]byte{10, 88, 17, 1}, []byte("wake"))); err != nil {
		t.Fatal(err)
	}
	if !waitCond(350*time.Millisecond, func() bool { return !cliEng.DormantController().IsDormant() && cliEng.ActiveLaneCount() == 3 }) {
		t.Fatalf("bulk lanes failed fast wake within 350ms (elapsed=%v active=%d)", time.Since(tWake), cliEng.ActiveLaneCount())
	}
	if elapsed := time.Since(tWake); elapsed > 350*time.Millisecond {
		t.Fatalf("fast wake took %v, expected << 450ms LazyDialMin", elapsed)
	}
}

// --- 6. Verifier Regression Tests: Client Upload Graduation & SubDualIP Boundary Lengths ---

func TestV11_ClientUploadGraduationPreservesBulkPin(t *testing.T) {
	// Part A: Unit check on FlowCoherencyTable.
	// 1) Inbound SYN-ACK must preserve client's outbound SYN txBytes (not reset to 0!)
	//    and retransmitted SYN-ACK must not inflate rxBytes.
	// 2) Even if peer graduates early (e.g. asymmetric limit) and sends Express Lane 0 ACKs
	//    while client txBytes is in [4097..24575], client must NEVER let Lane 0 hijack its
	//    healthy bulk lane pin!
	lanes := []*laneSlot{
		makeTestHealthyLane(t, 0, 250*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 1, 250*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 2, 248*time.Millisecond, true, false, 0),
		makeTestHealthyLane(t, 3, 252*time.Millisecond, true, false, 0),
	}
	cliTable := NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL)
	srvTable := NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL)
	now := time.Now()
	const symHash uint32 = 0xfeedface

	// Client sends 60B SYN -> picks a bulk lane.
	synSlot, inHS := cliTable.PickOrPin(symHash, 60, true, false, now, lanes)
	if !inHS || synSlot == nil || synSlot.id == 0 {
		t.Fatalf("expected client SYN pinned on bulk lane, got slot=%v inHS=%v", synSlot, inHS)
	}
	// Server observes winning 60B SYN on Lane 2 and replies 60B SYN-ACK.
	srvTable.ObserveInbound(symHash, 2, 60, true, now, lanes)
	srvSynAckSlot, srvInHS := srvTable.PickOrPin(symHash, 60, true, false, now, lanes)
	if !srvInHS || srvSynAckSlot == nil || srvSynAckSlot.id != 2 {
		t.Fatalf("server SYN-ACK expected lane 2, got slot=%v inHS=%v", srvSynAckSlot, srvInHS)
	}
	// Client observes winning 60B SYN-ACK on Lane 2 (+ a duplicate retransmit).
	cliTable.ObserveInbound(symHash, 2, 60, true, now, lanes)
	cliTable.ObserveInbound(symHash, 2, 60, true, now, lanes)

	// Upload 24460B (total client tx = 60 + 24460 = 24520 < 24576).
	for rem := 24460; rem > 0; {
		chunk := 1380
		if rem < chunk {
			chunk = rem
		}
		s, hs := cliTable.PickOrPin(symHash, chunk, false, false, now, lanes)
		if !hs || s == nil || s.id != 2 {
			t.Fatalf("client upload expected lane 2 while <24KiB, got slot=%v hs=%v", s, hs)
		}
		srvTable.ObserveInbound(symHash, 2, chunk, false, now, lanes)
		rem -= chunk
	}
	// Simulate peer graduating early and sending a 40B Express Lane 0 ACK back to client!
	cliTable.ObserveInboundWithDual(symHash, 0, 40, false, false, now, lanes)

	// Client's next 1380B packet (crossing 24576B) MUST still stay on Lane 2 (NOT Lane 0!).
	crossSlot, crossHS := cliTable.PickOrPin(symHash, 1380, false, false, now, lanes)
	if !crossHS || crossSlot == nil || crossSlot.id != 2 {
		t.Fatalf("client upload crossing 24KiB hijacked onto lane %v (hs=%v), want lane 2", crossSlot, crossHS)
	}
	// Now client has graduated (txBytes = 25900 >= 24576): PickOrPin returns (nil, false),
	// and GraduatedBulkLane MUST return Lane 2 (zero mid-flow lane jump!).
	if s, hs := cliTable.PickOrPin(symHash, 1380, false, false, now, lanes); hs || s != nil {
		t.Fatalf("expected graduated client flow, got slot=%v hs=%v", s, hs)
	}
	if grad := cliTable.GraduatedBulkLane(symHash, now, lanes); grad == nil || grad.id != 2 {
		t.Fatalf("GraduatedBulkLane = %v, want lane 2", grad)
	}

	// Part B: Full in-memory Client+Server Engine upload crossing 24576B with server Lane-0 ACKs.
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	cliIP := [4]byte{10, 88, 17, 2}
	siteIP := [4]byte{198, 51, 100, 99}

	var (
		mu       sync.Mutex
		cliLanes = make(map[uint32]int)
	)
	onTx := func(side string, laneID int, block []byte) {
		if side != "client" {
			return
		}
		entries, _, err := UnpackRawSubEntries(block)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.SubType != SubIPComplete {
				continue
			}
			ip := e.Payload
			if len(ip) >= 40 && ip[9] == ProtoTCP {
				seq := binary.BigEndian.Uint32(ip[24:28])
				mu.Lock()
				cliLanes[seq] = laneID
				mu.Unlock()
			}
		}
	}

	srvCfg := DefaultConfig()
	srvCfg.Mode = ModeServer
	srvCfg.Transport = TransportLowEntropy
	srvCfg.ListenAddrs = []string{"127.0.0.1:0"}
	srvCfg.Peers = []PeerConfig{{ID: "peer-up", ShortID: kg.ShortIDHex, TokenHex: kg.TokenHex, AssignedIP: "10.88.17.2"}}
	srvCfg.Lanes = 5
	srvCfg.StatsInterval = 0
	srvCfg.TFC.DisableGapChaff = true
	srvCfg.Lifecycle.DormantMode = DormantModeDisabled

	srvTun := NewPipeTun("srv-up", DefaultTunMTU, 512)
	srvEng, err := NewEngine(srvCfg, srvTun, EngineDeps{
		ServerTransport: &memTestServerTransport{peerID: "peer-up", onTx: onTx},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvEng.ServeListener(srvCtx, ln) }()
	defer func() { srvCancel(); <-srvDone }()

	cliCfg := DefaultConfig()
	cliCfg.Mode = ModeClient
	cliCfg.Transport = TransportLowEntropy
	cliCfg.PeerID = "peer-up"
	cliCfg.TokenHex = kg.TokenHex
	cliCfg.RealityShortID = kg.ShortIDHex
	cliCfg.Server = ln.Addr().String()
	cliCfg.Lanes = 5
	cliCfg.StatsInterval = 0
	cliCfg.TFC.DisableGapChaff = true
	cliCfg.Lifecycle.LazyDialMin = 5 * time.Millisecond
	cliCfg.Lifecycle.LazyDialMax = 15 * time.Millisecond
	cliCfg.Lifecycle.DormantMode = DormantModeDisabled

	cliTun := NewPipeTun("cli-up", DefaultTunMTU, 512)
	cliEng, err := NewEngine(cliCfg, cliTun, EngineDeps{
		ClientTransport: &memTestClientTransport{peerID: "peer-up", onTx: onTx},
	})
	if err != nil {
		t.Fatal(err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := make(chan error, 1)
	go func() { cliDone <- cliEng.Run(cliCtx) }()
	defer func() { cliCancel(); <-cliDone }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pc := srvEng.PeerTable().ActiveByID("peer-up")
		if cliEng.ActiveLaneCount() == 5 && pc != nil && pc.ActiveLaneCount() == 5 {
			allRTT := true
			for i := 0; i < 5; i++ {
				if !cliEng.lanes[i].health.HasRTT() || !pc.lanes[i].health.HasRTT() {
					allRTT = false
					break
				}
			}
			if allRTT {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	readOne := func(tun *PipeTun) []byte {
		select {
		case p := <-tun.OutChan():
			return p
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for packet")
			return nil
		}
	}

	// SYN -> SYN-ACK handshake.
	_ = cliTun.Inject(buildIPv4TCP(cliIP, siteIP, 54001, 443, 1, TCPFlagSYN, 0, nil))
	readOne(srvTun)
	_ = srvTun.Inject(buildIPv4TCP(siteIP, cliIP, 443, 54001, 1, TCPFlagSYN|TCPFlagACK, 0, nil))
	readOne(cliTun)

	// Upload 26 x 1380B (~35.8 KiB) one-by-one with a 40B Server pure ACK after every single packet!
	// Once server crosses 24576B, server's 40B ACKs switch to Lane 0.
	// Client MUST stay locked on its single bulk lane (id > 0) for ALL 26 upload packets!
	payload := make([]byte, 1340)
	for seq := uint32(10); seq < 36; seq++ {
		_ = cliTun.Inject(buildIPv4TCP(cliIP, siteIP, 54001, 443, seq, TCPFlagACK, 0, payload))
		readOne(srvTun)
		_ = srvTun.Inject(buildIPv4TCP(siteIP, cliIP, 443, 54001, seq, TCPFlagACK, 0, nil))
		readOne(cliTun)
	}

	mu.Lock()
	defer mu.Unlock()
	firstLane := cliLanes[10]
	if firstLane <= 0 {
		t.Fatalf("expected upload flow pinned on bulk lane > 0, got lane %d", firstLane)
	}
	for seq := uint32(10); seq < 36; seq++ {
		if got := cliLanes[seq]; got != firstLane {
			t.Fatalf("upload seq=%d jumped from bulk lane %d to lane %d across 24 KiB graduation!", seq, firstLane, got)
		}
	}
}

func TestV11_SubDualIPBoundaryLengthsNoUnterminatedFrag(t *testing.T) {
	// Verify SubDualIP packets of lengths packCap-5 .. packCap-2 under BOTH
	// MaxBlock=1360 and MaxBlock=1424, for BOTH stealth-bucket and tfc-cbr,
	// both standalone and mixed with preceding/following packets, NEVER emit an
	// unterminated SubIPFragStart and ALWAYS reassemble cleanly with exact byte conservation.
	for _, maxBlk := range []int{1360, 1424} {
		for _, profile := range []string{TFCProfileStealthBucket, TFCProfileCBR} {
			cfg := TFCConfig{
				Profile:        profile,
				MaxBlock:       maxBlk,
				FixedBlockSize: maxBlk,
			}
			checkDualTunDelivery(t, cfg, maxBlk)
			for _, delta := range []int{5, 4, 3, 2} {
				pktLen := maxBlk - delta
				for _, withPrefix := range []bool{false, true} {
					packer, err := NewTFCPacker(cfg, nil)
					if err != nil {
						t.Fatalf("maxBlk=%d profile=%s: %v", maxBlk, profile, err)
					}

					var batch []TFCItem
					if withPrefix {
						batch = append(batch, TFCItem{SubType: SubIPComplete, Data: makePatternPacket(1, 52)})
					}
					dualData := makePatternPacket(byte(delta+10), pktLen)
					batch = append(batch,
						TFCItem{SubType: SubDualIP, DedupID: uint16(0x2000 + delta), Data: dualData},
						TFCItem{SubType: SubIPComplete, Data: makePatternPacket(99, 64)},
					)

					blocks, err := packer.PackBatch(batch)
					if err != nil {
						t.Fatalf("PackBatch(maxBlk=%d profile=%s len=%d prefix=%v) err: %v",
							maxBlk, profile, pktLen, withPrefix, err)
					}

					reasm := NewFragReassembler(MaxPayloadSize)
					var decoded []DecodedItem
					var totalWire uint64
					for bi, blk := range blocks {
						if len(blk) > maxBlk {
							t.Fatalf("block[%d] len=%d > maxBlk=%d", bi, len(blk), maxBlk)
						}
						if profile == TFCProfileCBR && len(blk) != maxBlk {
							t.Fatalf("CBR block[%d] len=%d != %d", bi, len(blk), maxBlk)
						}
						totalWire += uint64(len(blk))
						got, _, err := reasm.UnpackBlock(blk)
						if err != nil {
							t.Fatalf("UnpackBlock(maxBlk=%d profile=%s len=%d prefix=%v blk=%d) err: %v",
								maxBlk, profile, pktLen, withPrefix, bi, err)
						}
						decoded = append(decoded, got...)
					}
					if reasm.InProgress() {
						t.Fatalf("dangling fragment after batch (maxBlk=%d profile=%s len=%d prefix=%v)",
							maxBlk, profile, pktLen, withPrefix)
					}
					if len(decoded) != len(batch) {
						t.Fatalf("decoded count=%d want=%d (maxBlk=%d profile=%s len=%d prefix=%v)",
							len(decoded), len(batch), maxBlk, profile, pktLen, withPrefix)
					}
					for i, want := range batch {
						if !bytes.Equal(decoded[i].Data, want.Data) {
							t.Fatalf("payload mismatch item[%d] (maxBlk=%d profile=%s len=%d prefix=%v)",
								i, maxBlk, profile, pktLen, withPrefix)
						}
					}
					if snap := packer.Stats().Snapshot(); snap.TotalWireBytes() != totalWire {
						t.Fatalf("byte conservation failed (maxBlk=%d profile=%s len=%d): stats=%d wire=%d",
							maxBlk, profile, pktLen, snap.TotalWireBytes(), totalWire)
					}
				}
			}
		}
	}
}

// Exercise both schedulers, both shapers and the real read loops on two independent pipes.
func checkDualTunDelivery(t *testing.T, tfc TFCConfig, capacity int) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Mode = ModeClient
	cfg.Transport = TransportLowEntropy
	cfg.Lanes = 2
	cfg.PeerID = "peer"
	cfg.Server = "127.0.0.1:1"
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	cfg.RealityShortID = kg.ShortIDHex
	cfg.TokenHex = kg.TokenHex
	cfg.TFC = tfc
	cfg.TFC.DisableGapChaff = true
	cfg.TFC.CBRRatesBytesPerSec = []int{2000000}
	tun := NewPipeTun("client", 1500, 16)
	e, err := NewEngine(cfg, tun, EngineDeps{ClientTransport: &memTestClientTransport{}})
	if err != nil {
		t.Fatal(err)
	}
	pc := phasePeer(t, e.cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer pc.Revoke()
	defer cancel()
	for i, slot := range e.lanes {
		a, b := phasePipe(t)
		server, s, err := pc.AttachLane(i, e.sessionID, a)
		if err != nil {
			t.Fatal(err)
		}
		// net.Pipe has no TCP send buffer. Finish the server probe before starting the reverse one.
		answerPhasePing(t, pc, server, b, time.Second)
		b.SetReadDeadline(time.Time{})
		go pc.engine.serverReadLoop(pc, server, s, nil)
		client := newLaneConn(slot, pc.PeerID, e.sessionID, "", b, false, RollTarget{})
		e.installClientLaneConn(ctx, slot, client, false)
		limit := time.Now().Add(time.Second)
		for !slot.health.HasRTT() && time.Now().Before(limit) {
			time.Sleep(time.Millisecond)
		}
		if !slot.health.HasRTT() {
			t.Fatal("initial ping failed")
		}
		go slot.shaper.Run(ctx)
		go e.clientLaneWriteLoop(ctx, slot)
	}
	site := [4]byte{1, 2, 3, 4}
	for _, down := range []bool{false, true} {
		src, dst := pc.AssignedIP, site
		send, lanes, rx, out := e.RouteOutboundPacket, e.lanes, pc.engine.stats, pc.engine.tun.(*PipeTun).OutChan()
		if down {
			src, dst = dst, src
			send, lanes, rx, out = pc.RouteOutboundPacket, pc.lanes, e.stats, tun.OutChan()
		}
		for _, tcp := range []bool{false, true} {
			for delta := 5; delta >= 2; delta-- {
				n := capacity - delta
				pkt := buildIPv4UDP(src, dst, 1000, 53, make([]byte, n-28))
				if tcp {
					pkt = buildIPv4TCP(src, dst, 1000, 443, 1, 2, 0, make([]byte, n-40))
				}
				before := rx.DedupHits.Load()
				send(pkt)
				limit := time.Now().Add(time.Second)
				for (lanes[0].queue.Load().pending.Load() != 0 || lanes[1].queue.Load().pending.Load() != 0) && time.Now().Before(limit) {
					time.Sleep(time.Millisecond)
				}
				// The next frame cannot be read until each previous packet reached the TUN or dedup ring.
				for _, l := range lanes {
					lc := l.active.Load()
					if lc == nil || l.queue.Load().pending.Load() != 0 {
						t.Fatalf("lane %d failed to drain", l.id)
					}
					if err := lc.sendControlNow(EncodeCtrlKeepalive(1)); err != nil {
						t.Fatal(err)
					}
				}
				if len(out) != 1 || !bytes.Equal(<-out, pkt) {
					t.Fatalf("%s n=%d down=%v tcp=%v expected exactly one identical TUN packet", tfc.Profile, n, down, tcp)
				}
				want := uint64(0)
				if delta == 5 {
					want = 1
				}
				if got := rx.DedupHits.Load() - before; got != want {
					t.Fatalf("n=%d down=%v tcp=%v dedup=%d want=%d", n, down, tcp, got, want)
				}
			}
		}
	}
}
