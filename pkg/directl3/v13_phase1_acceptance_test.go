package directl3

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// v13P1WireConn wraps memBlockConn to support wire-level block capture,
// per-lane write pacing/delay injection, and selective Pong delay/drop or
// 1-way TX blackhole injection for independent Phase 1 acceptance gates.
type v13P1WireConn struct {
	*memBlockConn

	mu              sync.Mutex
	onWriteBlock    func(laneID int, block []byte) (delay time.Duration, drop bool)
	capturedBlocks  [][]byte
	capturedSeqs    []uint32
	captureEnabled  bool
	onDataEmittedAt func(laneID int, block []byte, at time.Time)
}

func (c *v13P1WireConn) WriteBlock(block []byte) (int, error) {
	c.memBlockConn.mu.Lock()
	lid := c.memBlockConn.laneID
	c.memBlockConn.mu.Unlock()

	if lid < 0 {
		if items, _, err := UnpackRawSubEntries(block); err == nil {
			for _, it := range items {
				if it.SubType == SubControl {
					if initMsg, err := DecodeCtrlLaneInit(it.Payload); err == nil {
						c.memBlockConn.mu.Lock()
						c.memBlockConn.laneID = int(initMsg.LaneID)
						lid = int(initMsg.LaneID)
						c.memBlockConn.mu.Unlock()
					}
				}
			}
		}
	}

	var delay time.Duration
	var drop bool
	c.mu.Lock()
	hook := c.onWriteBlock
	capOn := c.captureEnabled
	emitCb := c.onDataEmittedAt
	c.mu.Unlock()

	if hook != nil {
		delay, drop = hook(lid, block)
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	if capOn {
		cp := append([]byte(nil), block...)
		c.mu.Lock()
		c.capturedBlocks = append(c.capturedBlocks, cp)
		c.mu.Unlock()
	}
	if emitCb != nil {
		emitCb(lid, block, time.Now())
	}
	if drop {
		return len(block), nil
	}
	return c.memBlockConn.WriteBlock(block)
}

func (c *v13P1WireConn) snapshotCaptured() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.capturedBlocks))
	copy(out, c.capturedBlocks)
	return out
}

func v13P1HasBlockDataPayload(block []byte) bool {
	items, _, err := UnpackRawSubEntries(block)
	if err != nil {
		return false
	}
	for _, it := range items {
		if it.SubType == SubIPComplete || it.SubType == SubDualIP ||
			it.SubType == SubIPFragStart || it.SubType == SubIPFragCont || it.SubType == SubIPFragEnd {
			return true
		}
	}
	return false
}

func v13P1BlockContainsTCPSeq(block []byte, wantSeq uint32) bool {
	items, _, err := UnpackRawSubEntries(block)
	if err != nil {
		return false
	}
	for _, it := range items {
		var ip []byte
		switch it.SubType {
		case SubIPComplete:
			ip = it.Payload
		case SubDualIP:
			if len(it.Payload) > 2 {
				ip = it.Payload[2:]
			}
		}
		if len(ip) >= 40 && (ip[0]>>4) == 4 && ip[9] == ProtoTCP {
			ihl := int(ip[0]&0x0f) * 4
			if ihl >= 20 && len(ip) >= ihl+20 {
				if binary.BigEndian.Uint32(ip[ihl+4:ihl+8]) == wantSeq {
					return true
				}
			}
		}
	}
	return false
}

func v13P1BlockContainsFIN(block []byte, srcPort, dstPort uint16) bool {
	items, _, err := UnpackRawSubEntries(block)
	if err != nil {
		return false
	}
	for _, it := range items {
		var ip []byte
		switch it.SubType {
		case SubIPComplete:
			ip = it.Payload
		case SubDualIP:
			if len(it.Payload) > 2 {
				ip = it.Payload[2:]
			}
		}
		if len(ip) >= 40 && (ip[0]>>4) == 4 && ip[9] == ProtoTCP {
			ihl := int(ip[0]&0x0f) * 4
			if ihl >= 20 && len(ip) >= ihl+20 {
				sp := binary.BigEndian.Uint16(ip[ihl : ihl+2])
				dp := binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
				flags := ip[ihl+13]
				if sp == srcPort && dp == dstPort && (flags&TCPFlagFIN) != 0 {
					return true
				}
			}
		}
	}
	return false
}

// Gate 1: MSS=1368 dual-cap alignment (preserve-ip) + unified-mtu (1320/1344) + SubDualIP anti-degradation.
func TestV13P1_MSS1368DualCapAndUnifiedMTU(t *testing.T) {
	t.Run("PreserveIP_MSS1368_LiveEndToEnd", func(t *testing.T) {
		for _, transport := range []string{TransportRealityStd, TransportLowEntropy} {
			t.Run(transport, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				kg, err := Keygen()
				if err != nil {
					t.Fatal(err)
				}

				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}

				var step atomic.Uint64
				readMSS1368 := func(c net.Conn) (TCPSample, error) {
					if c == nil {
						return TCPSample{}, ErrTCPInfoUnavailable
					}
					n := step.Add(1)
					return TCPSample{
						At:              time.Now(),
						Valid:           true,
						MSS:             1368,
						SRTTUs:          40_000,
						RTTVarUs:        4_000,
						MinRTTUs:        38_000,
						RTOUs:           220_000,
						BytesAcked:      n * 32_768,
						DataSegsOut:     uint32(n * 40),
						DeliveryRateBps: 30_000_000,
					}, nil
				}

				srvCfg := DefaultConfig()
				srvCfg.Mode = ModeServer
				srvCfg.Transport = transport
				srvCfg.RealityPrivateKey = kg.PrivateKeyHex
				srvCfg.RealityDest = "example.com:443"
				srvCfg.RealityServerNames = []string{"example.com"}
				srvCfg.ListenAddrs = []string{ln.Addr().String()}
				srvCfg.Lanes = 2
				srvCfg.TunMTU = 1380
				srvCfg.TFC.Profile = TFCProfileStealthBucket
				srvCfg.TFC.MaxBlock = 1424
				srvCfg.TFC.Buckets = []int{256, 512, 1024, 1424}
				srvCfg.TFC.DisableGapChaff = true
				srvCfg.TFC.MSSAlignment = MSSAlignmentPreserveIP
				srvCfg.TCPMetrics.ActiveInterval = Duration(20 * time.Millisecond)
				srvCfg.TCPMetrics.SuspectInterval = Duration(20 * time.Millisecond)
				srvCfg.TCPMetrics.IdleInterval = Duration(20 * time.Millisecond)
				srvCfg.Peers = []PeerConfig{{ID: "peer-g1", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
				srvCfg.StatsInterval = 0

				srvTun := NewPipeTun("srv-g1", 1380, 128)
				srv, err := NewEngine(srvCfg, srvTun, EngineDeps{
					ServerTransport: &memTestServerTransport{peerID: "peer-g1"},
					ReadTCPSample:   readMSS1368,
				})
				if err != nil {
					t.Fatal(err)
				}
				srvDone := make(chan error, 1)
				go func() { srvDone <- srv.ServeListener(ctx, ln) }()
				defer func() {
					cancel()
					<-srvDone
				}()

				var wireMu sync.Mutex
				var wireBlocks [][]byte
				cliTr := &funcClientTransport{
					dialFn: func(dCtx context.Context, entry EntryConfig) (TransportConn, error) {
						var d net.Dialer
						raw, err := d.DialContext(dCtx, "tcp", entry.Addr)
						if err != nil {
							return nil, err
						}
						return &v13P1WireConn{
							memBlockConn: &memBlockConn{Conn: raw, peerID: "peer-g1", laneID: -1},
							onDataEmittedAt: func(_ int, blk []byte, _ time.Time) {
								if v13P1HasBlockDataPayload(blk) {
									wireMu.Lock()
									wireBlocks = append(wireBlocks, append([]byte(nil), blk...))
									wireMu.Unlock()
								}
							},
						}, nil
					},
				}

				cliCfg := DefaultConfig()
				cliCfg.Mode = ModeClient
				cliCfg.Transport = transport
				cliCfg.PeerID = "peer-g1"
				cliCfg.TokenHex = kg.TokenHex
				cliCfg.RealityPublicKey = kg.PublicKeyHex
				cliCfg.RealityShortID = kg.ShortIDHex
				cliCfg.RealityServerName = "example.com"
				cliCfg.Server = ln.Addr().String()
				cliCfg.Lanes = 2
				cliCfg.TunMTU = 1380
				cliCfg.TFC.Profile = TFCProfileStealthBucket
				cliCfg.TFC.MaxBlock = 1424
				cliCfg.TFC.Buckets = []int{256, 512, 1024, 1424}
				cliCfg.TFC.DisableGapChaff = true
				cliCfg.TFC.MSSAlignment = MSSAlignmentPreserveIP
				cliCfg.TFC.AggWindow = time.Millisecond
				cliCfg.TCPMetrics.ActiveInterval = Duration(20 * time.Millisecond)
				cliCfg.TCPMetrics.SuspectInterval = Duration(20 * time.Millisecond)
				cliCfg.TCPMetrics.IdleInterval = Duration(20 * time.Millisecond)
				cliCfg.Lifecycle.LazyDialMin = time.Millisecond
				cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
				cliCfg.StatsInterval = 0

				cli, err := NewEngine(cliCfg, NewPipeTun("cli-g1", 1380, 128), EngineDeps{
					ClientTransport: cliTr,
					ReadTCPSample:   readMSS1368,
				})
				if err != nil {
					t.Fatal(err)
				}
				cliDone := make(chan error, 1)
				go func() { cliDone <- cli.Run(ctx) }()
				defer func() {
					cancel()
					<-cliDone
				}()

				// Wait for 2-sample MSS=1368 shrink confirmation on both client and server.
				phaseWait(t, func() bool {
					if cli.ActiveLaneCount() != 2 || srv.ActiveLaneCount() != 2 {
						return false
					}
					cb := cli.lanes[1].shaper.DynamicBudget()
					pc := srv.peerTable.ActiveByID("peer-g1")
					if pc == nil {
						return false
					}
					sb := pc.lanes[1].shaper.DynamicBudget()
					return cb.AlignedCap == 1344 && cb.LegacyCap == 1424 &&
						sb.AlignedCap == 1344 && sb.LegacyCap == 1424 &&
						slices.Equal(cb.Buckets, []int{256, 512, 1024, 1344, 1424})
				})

				// Send exact boundary 1341B packet (3+1341 = 1344 -> aligned 1344B block)
				// and 1380B full MTU IPv4 packet (3+1380 = 1383 -> preserved intact in 1424B block, 0 frags).
				p1341 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 41001, 8080, bytes.Repeat([]byte{0xA1}, 1341-28))
				p1380 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 41002, 8080, bytes.Repeat([]byte{0xB2}, 1380-28))
				cli.RouteOutboundPacket(p1341)
				cli.RouteOutboundPacket(p1380)

				got1341, got1380 := false, false
				deadline := time.After(2 * time.Second)
				for !(got1341 && got1380) {
					select {
					case got := <-srvTun.OutChan():
						switch {
						case bytes.Equal(got, p1341):
							got1341 = true
						case bytes.Equal(got, p1380):
							got1380 = true
						default:
							t.Fatalf("unexpected payload len=%d", len(got))
						}
					case <-deadline:
						t.Fatalf("timed out waiting for p1341=%v p1380=%v", got1341, got1380)
					}
				}

				wireMu.Lock()
				blocks := append([][]byte(nil), wireBlocks...)
				wireMu.Unlock()

				saw1344, saw1424 := false, false
				for _, blk := range blocks {
					entries, _, err := UnpackRawSubEntries(blk)
					if err != nil {
						t.Fatalf("UnpackRawSubEntries: %v", err)
					}
					for _, e := range entries {
						if e.SubType == SubIPFragStart || e.SubType == SubIPFragCont || e.SubType == SubIPFragEnd {
							t.Fatalf("unexpected AGGFRAG fragment sub_type=0x%02x in preserve-ip mode (block len=%d)", e.SubType, len(blk))
						}
						if e.SubType == SubIPComplete && len(e.Payload) == 1341 {
							if len(blk) != 1344 {
								t.Fatalf("1341B packet emitted in block len=%d, want 1344", len(blk))
							}
							saw1344 = true
						}
						if e.SubType == SubIPComplete && len(e.Payload) == 1380 {
							if len(blk) != 1424 {
								t.Fatalf("1380B packet emitted in block len=%d, want 1424", len(blk))
							}
							saw1424 = true
						}
					}
				}
				if !saw1344 || !saw1424 {
					t.Fatalf("expected both 1344B aligned and 1424B preserved blocks: saw1344=%v saw1424=%v", saw1344, saw1424)
				}
				sn := cli.Snapshot()
				if sn.FragmentedIPPackets != 0 || sn.AlignedBlocks < 1 || sn.OversizePreservedBlocks < 1 {
					t.Fatalf("bad preserve-ip stats: frags=%d aligned=%d oversize=%d",
						sn.FragmentedIPPackets, sn.AlignedBlocks, sn.OversizePreservedBlocks)
				}
			})
		}
	})

	t.Run("UnifiedMTU_1320_1344_SingleBlockZeroFrags", func(t *testing.T) {
		b := ComputeBlockBudget(TransportRealityStd, MSSAlignmentUnifiedMTU, 1368, 1424, []int{256, 512, 1024, 1424})
		if b.AlignedCap != 1344 || b.LegacyCap != 1344 || !slices.Equal(b.Buckets, []int{256, 512, 1024, 1344}) {
			t.Fatalf("unexpected unified-mtu budget: %+v", b)
		}

		cfg := DefaultTFCConfig()
		cfg.Profile = TFCProfileStealthBucket
		cfg.MaxBlock = 1344
		cfg.Buckets = []int{256, 512, 1024, 1344}
		cfg.MSSAlignment = MSSAlignmentUnifiedMTU
		packer, err := NewTFCPacker(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := packer.SetDynamicBudget(b.AlignedCap, b.LegacyCap, b.Buckets); err != nil {
			t.Fatal(err)
		}

		p1320 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 42000, 443, bytes.Repeat([]byte{0xCC}, 1320-28))
		blocks, err := packer.PackBatch([]TFCItem{{SubType: SubIPComplete, Data: p1320}})
		if err != nil {
			t.Fatal(err)
		}
		if len(blocks) != 1 || len(blocks[0]) != 1344 {
			t.Fatalf("unified-mtu 1320B emitted %d blocks lens=%v, want 1 block of 1344B", len(blocks), blockLens(blocks))
		}
		entries, _, err := UnpackRawSubEntries(blocks[0])
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].SubType != SubIPComplete || !bytes.Equal(entries[0].Payload, p1320) {
			t.Fatalf("unexpected unified-mtu entries: %+v", entries)
		}
		st := packer.Stats().Snapshot()
		if st.FragmentedIPPackets != 0 || st.OversizePreservedBlocks != 0 || st.AlignedBlocks != 1 {
			t.Fatalf("unexpected unified-mtu stats: %+v", st)
		}
	})

	t.Run("SubDualIP_NeverSilentlyDegradesToUndedupedSubIPComplete", func(t *testing.T) {
		cfg := DefaultTFCConfig()
		cfg.Profile = TFCProfileStealthBucket
		cfg.MaxBlock = 1424
		cfg.Buckets = []int{256, 512, 1024, 1424}
		packer, err := NewTFCPacker(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Shrink dynamically to unified 1344/1344 while a 1380B SubDualIP (wire 1385B > 1344) is already queued.
		if err := packer.SetDynamicBudget(1344, 1344, []int{256, 512, 1024, 1344}); err != nil {
			t.Fatal(err)
		}
		if packer.CanDualSend(1340) {
			t.Fatal("CanDualSend(1340) = true under 1344 cap (wire=1345), want false")
		}
		if !packer.CanDualSend(1339) {
			t.Fatal("CanDualSend(1339) = false under 1344 cap (wire=1344), want true")
		}

		// Already-queued 1380B SubDualIP (<= origCap 1424) MUST keep SubDualIP + DedupID intact.
		ch1380 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 43000, 53, bytes.Repeat([]byte{0xDD}, 1380-28))
		const wantDedupID uint16 = 0xBEEF
		blocks, err := packer.PackBatch([]TFCItem{{SubType: SubDualIP, DedupID: wantDedupID, Data: ch1380}})
		if err != nil {
			t.Fatalf("PackBatch already-queued SubDualIP failed: %v", err)
		}
		if len(blocks) != 1 {
			t.Fatalf("expected 1 intact SubDualIP block, got %d", len(blocks))
		}
		reasm := NewFragReassembler(MaxPayloadSize)
		decoded, _, err := reasm.UnpackBlock(blocks[0])
		if err != nil {
			t.Fatal(err)
		}
		if len(decoded) != 1 || decoded[0].SubType != SubDualIP || decoded[0].DedupID != wantDedupID || !bytes.Equal(decoded[0].Data, ch1380) {
			t.Fatalf("SubDualIP silently degraded! decoded=%+v", decoded)
		}

		// Even larger SubDualIP (> origCap 1424) MUST return an explicit error rather than silently degrading.
		oversize := make([]byte, 1450)
		if _, err := packer.PackBatch([]TFCItem{{SubType: SubDualIP, DedupID: 7, Data: oversize}}); err == nil {
			t.Fatal("expected error for SubDualIP exceeding origCap under dynamic budget, got nil (silent degrade)")
		}

		// Engine-level check under unified-mtu 1344: 1340B IsDual ClientHello is NOT sent as 2 un-deduped copies.
		ecfg := DefaultConfig()
		ecfg.Lanes = 2
		ecfg.TFC.Profile = TFCProfileStealthBucket
		ecfg.TFC.MaxBlock = 1344
		ecfg.TFC.Buckets = []int{256, 512, 1024, 1344}
		ecfg.TFC.MSSAlignment = MSSAlignmentUnifiedMTU
		lanes := phaseSlots(t, ecfg)
		e := &Engine{
			cfg:        ecfg,
			sessionID:  1,
			lanes:      lanes,
			stats:      NewStats(),
			flowPin:    NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL),
			dupTracker: NewDupACKTracker(DefaultDupACKTrackerCapacity),
		}
		for _, s := range lanes {
			s.client = e
			s.mu = &e.pathMu
			s.sendPath = &e.sendPath
			lc := newLaneConn(s, "p", 1, "", nil, false, RollTarget{})
			lc.ready.Store(uint32(Verified))
			s.active.Store(lc)
		}
		chPayload := make([]byte, 1340-40)
		chPayload[0], chPayload[1], chPayload[2], chPayload[5] = 0x16, 0x03, 0x01, 0x01
		pkt1340 := buildIPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 44444, 443, 1, TCPFlagACK|TCPFlagPSH, 0, chPayload)
		e.RouteOutboundPacket(pkt1340)
		totalQueued := len(lanes[0].sendCh) + len(lanes[1].sendCh)
		if totalQueued != 1 || e.stats.DualCandidates.Load() != 0 {
			t.Fatalf("oversize 1340B IsDual under 1344 cap sent %d copies (dualCandidates=%d), want 1 single SubIPComplete copy",
				totalQueued, e.stats.DualCandidates.Load())
		}
		for _, s := range lanes {
			s.discardQueued()
		}
	})
}

// Gate 2: Exact live 3-lane fixed-path scenario (Path 1 = 1 Express + 2 Bulk,
// AdaptivePrimary=false so cross-path failover is DISABLED) A/B verification.
func TestV13P1_FixedPath3LaneAsymmetricFlowletAB(t *testing.T) {
	type abResult struct {
		elapsed            time.Duration
		delivered          int
		bulkDrops          uint64
		handshakeOnLane1   int
		postGradOnLane1    int
		postGradOnLane2    int
		finLane            int
		otherPathTraffic   int
		entrySwitches      uint64
		flowMigrations     uint64
		activePathID       uint8
		lane1MaxSojournP95 float64
	}

	runFixedPathScenario := func(t *testing.T, migrationEnabled bool) abResult {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		c, s := fourConfigs(t)
		for _, cfg := range []*Config{&c, &s} {
			cfg.Health.PongTimeout = 2 * time.Second
			cfg.Health.DataWriteTimeout = 8 * time.Second
			cfg.Health.ControlWriteTimeout = 5 * time.Second
			cfg.TFC.Profile = TFCProfilePerf
			cfg.StatsInterval = 0
		}
		c.EntryFailover.AdaptivePrimary = false // Cross-path failover strictly DISABLED!
		c.Lifecycle.LazyDialMin = time.Millisecond
		c.Lifecycle.LazyDialMax = 2 * time.Millisecond
		c.TCPMetrics.Enabled = true
		c.TCPMetrics.ActiveInterval = Duration(20 * time.Millisecond)
		c.TCPMetrics.SuspectInterval = Duration(20 * time.Millisecond)
		c.TCPMetrics.IdleInterval = Duration(20 * time.Millisecond)
		if migrationEnabled {
			c.FlowSchedule.Mode = "adaptive"
			c.FlowSchedule.Migration = true
		} else {
			c.FlowSchedule.Mode = "static"
			c.FlowSchedule.Migration = false
		}

		// Track per-connection laneID and pathID on wire for pacing + verification.
		var (
			metaMu   sync.Mutex
			connLane = make(map[net.Conn]int)
			connPath = make(map[net.Conn]uint8)
			degrade  atomic.Bool
			step     atomic.Uint64

			txMu              sync.Mutex
			handshakeOnLane1  int
			postGradOnLane1   int
			postGradOnLane2   int
			finLane           = -1
			otherPathTraffic  int
			handshakePhaseEnd atomic.Bool
		)

		const (
			flowSrcPort uint16 = 46123
			flowDstPort uint16 = 443
		)
		srcIP := [4]byte{10, 0, 0, 2}
		dstIP := [4]byte{203, 0, 113, 55}

		l := &fourLink{release: make(chan struct{}), guard: NewFallbackGuard(FallbackGuardConfig{})}
		var err error
		srvTun := NewPipeTun("exit-g2", 1380, 512)
		l.srv, err = NewEngine(s, srvTun, EngineDeps{ServerTransport: l})
		if err != nil {
			t.Fatal(err)
		}
		if err := l.srv.peerTable.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer l.srv.peerTable.CloseAll()

		readSample := func(conn net.Conn) (TCPSample, error) {
			metaMu.Lock()
			lid, ok := connLane[conn]
			metaMu.Unlock()
			if !ok {
				return TCPSample{}, ErrTCPInfoUnavailable
			}
			n := step.Add(1)
			if !degrade.Load() {
				// Startup & initial handshake pin setup: Lane 1 clean, Lane 2 slightly slower RTT
				// so initial handshake deterministically pins onto Bulk Lane 1.
				rttUs := uint32(45_000)
				if lid == 2 {
					rttUs = 85_000
				}
				return TCPSample{
					At:              time.Now(),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          rttUs,
					RTTVarUs:        4_000,
					MinRTTUs:        rttUs,
					RTOUs:           220_000,
					BytesAcked:      n * 50_000,
					DataSegsOut:     uint32(n * 120),
					DeliveryRateBps: 31_500_000,
				}, nil
			}
			if lid == 1 {
				// Degraded Lane 1: 3.6% retrans, 890 Kbps delivery, 96 KiB notsent, stalled!
				return TCPSample{
					At:              time.Now(),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          120_000,
					RTTVarUs:        20_000,
					MinRTTUs:        45_000,
					RTOUs:           450_000,
					SndCwnd:         22,
					Unacked:         18,
					NotsentBytes:    96 * 1024,
					BytesAcked:      100_000, // Frozen -> triggers ACK stall >= 250ms while degraded
					DataSegsOut:     uint32(n * 140),
					TotalRetrans:    uint32(n * 5), // ~3.57%
					DeliveryRateBps: 890_000,
				}, nil
			}
			// Healthy Lane 2 (and Express Lane 0): 1.36% retrans, 31.5 Mbps delivery.
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          45_000,
				RTTVarUs:        4_000,
				MinRTTUs:        42_000,
				RTOUs:           220_000,
				SndCwnd:         120,
				Unacked:         4,
				NotsentBytes:    2048,
				BytesAcked:      n * 80_000,
				DataSegsOut:     uint32(n * 220),
				TotalRetrans:    uint32(n * 3), // ~1.36%
				DeliveryRateBps: 31_500_000,
			}, nil
		}

		wrappedTr := &funcClientTransport{
			dialFn: func(dCtx context.Context, entry EntryConfig) (TransportConn, error) {
				tc, err := l.Dial(dCtx, entry)
				if err != nil {
					return nil, err
				}
				mbc := tc.(*memBlockConn)
				metaMu.Lock()
				connPath[mbc.Conn] = entry.PathID
				metaMu.Unlock()
				wc := &v13P1WireConn{
					memBlockConn: mbc,
					onWriteBlock: func(lid int, blk []byte) (time.Duration, bool) {
						if lid >= 0 {
							metaMu.Lock()
							connLane[mbc.Conn] = lid
							metaMu.Unlock()
						}
						if !v13P1HasBlockDataPayload(blk) {
							return 0, false
						}
						if entry.PathID != 1 {
							txMu.Lock()
							otherPathTraffic++
							txMu.Unlock()
						}
						if v13P1BlockContainsFIN(blk, flowSrcPort, flowDstPort) {
							txMu.Lock()
							finLane = lid
							txMu.Unlock()
						} else {
							txMu.Lock()
							if !handshakePhaseEnd.Load() {
								if lid == 1 {
									handshakeOnLane1++
								}
							} else {
								if lid == 1 {
									postGradOnLane1++
								} else if lid == 2 {
									postGradOnLane2++
								}
							}
							txMu.Unlock()
						}
						// Physically pace degraded Lane 1 to simulate ~890 Kbps (~10ms per 1100B pkt)
						// vs healthy Lane 2 (~0.3ms per packet, 31.5 Mbps).
						if degrade.Load() && lid == 1 {
							return 10 * time.Millisecond, false
						}
						return 0, false
					},
				}
				return wc, nil
			},
		}

		cli, err := NewEngine(c, NewPipeTun("cli-g2", 1380, 512), EngineDeps{
			ClientTransport: wrappedTr,
			ReadTCPSample:   readSample,
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cli.Run(ctx) }()
		defer func() {
			cancel()
			<-done
		}()

		phaseWait(t, func() bool {
			return cli.ActiveLaneCount() == 4 && l.srv.ActiveLaneCount() == 4 && cli.PathState().ActivePathID == 1
		})
		srcIP = l.srv.peerTable.ActiveByID("peer-alpha").AssignedIP
		// Ensure client TCP_INFO metrics have populated on Path 1 lanes 1 and 2.
		phaseWait(t, func() bool {
			l1 := cli.lanes[1].active.Load()
			l2 := cli.lanes[2].active.Load()
			return l1 != nil && l2 != nil && l1.latestMetrics() != nil && l2.latestMetrics() != nil
		})

		// Make Bulk Lane 1 the preferred coherent lane during initial handshake by
		// giving Lane 0 and Lane 2 slightly higher EWMA RTT during handshake pinning.
		cli.lanes[0].health.mu.Lock()
		cli.lanes[0].health.hasRTT = true
		cli.lanes[0].health.ewmaRTT = 90 * time.Millisecond
		cli.lanes[0].health.mu.Unlock()
		cli.lanes[1].health.mu.Lock()
		cli.lanes[1].health.hasRTT = true
		cli.lanes[1].health.ewmaRTT = 35 * time.Millisecond
		cli.lanes[1].health.mu.Unlock()
		cli.lanes[2].health.mu.Lock()
		cli.lanes[2].health.hasRTT = true
		cli.lanes[2].health.ewmaRTT = 90 * time.Millisecond
		cli.lanes[2].health.mu.Unlock()

		// Pin flow onto Bulk Lane 1 with first handshake data packet (1000B payload -> 1040B total).
		makeData := func(seq uint32) []byte {
			return buildIPv4TCP(srcIP, dstIP, flowSrcPort, flowDstPort, seq, TCPFlagACK, 0, bytes.Repeat([]byte{0x5A}, 1000))
		}
		cli.RouteOutboundPacket(makeData(1))
		select {
		case <-srvTun.OutChan():
		case <-time.After(2 * time.Second):
			t.Fatal("initial handshake packet not delivered")
		}

		// Now restore Lane 2 healthy RTT (45ms) and inject Lane 1 degradation (3.6% retrans, 890 Kbps, stalled).
		cli.lanes[2].health.mu.Lock()
		cli.lanes[2].health.ewmaRTT = 45 * time.Millisecond
		cli.lanes[2].health.mu.Unlock()
		degrade.Store(true)

		// Wait until Lane 1 metrics report Stalled=true and RetransRatio > 0.025 (3.6% target).
		phaseWait(t, func() bool {
			m1 := cli.lanes[1].active.Load().latestMetrics()
			m2 := cli.lanes[2].active.Load().latestMetrics()
			return m1 != nil && m2 != nil && m1.Stalled && m1.RetransRatio >= 0.025 && !m2.Stalled && m2.DeliveryRateBps >= 20_000_000
		})

		// (a) Send 18 more handshake packets (total = 19 * 1040B = 19760B < 24576B):
		// MUST stay strictly coherent on initial Lane 1 with 0 premature migrations!
		for seq := uint32(2); seq <= 19; seq++ {
			cli.RouteOutboundPacket(makeData(seq))
			select {
			case <-srvTun.OutChan():
			case <-time.After(2 * time.Second):
				t.Fatalf("handshake pkt %d timed out", seq)
			}
		}
		if cli.stats.FlowMigrations.Load() != 0 {
			t.Fatalf("premature migration during <24KiB handshake phase: FlowMigrations=%d", cli.stats.FlowMigrations.Load())
		}
		handshakePhaseEnd.Store(true)

		// (b) Graduate flow (>= 24 KiB) and stream 60 bulk packets + TCP FIN, measuring wall time.
		const bulkCount = 60
		tStart := time.Now()
		for seq := uint32(20); seq < 20+bulkCount; seq++ {
			cli.RouteOutboundPacket(makeData(seq))
			time.Sleep(time.Millisecond)
		}
		finPkt := buildIPv4TCP(srcIP, dstIP, flowSrcPort, flowDstPort, 20+bulkCount, TCPFlagFIN|TCPFlagACK, 0, nil)
		cli.RouteOutboundPacket(finPkt)

		delivered := 0
		gotFIN := false
		deadline := time.After(5 * time.Second)
		for uint64(delivered)+cli.stats.BulkDrops.Load() < bulkCount || !gotFIN {
			select {
			case got := <-srvTun.OutChan():
				m := ParseAndClassify(got)
				if m.Proto == ProtoTCP && m.SrcPort == flowSrcPort && (m.TCPFlags&TCPFlagFIN) != 0 {
					gotFIN = true
				} else {
					delivered++
				}
			case <-time.After(25 * time.Millisecond):
				if gotFIN && uint64(delivered)+cli.stats.BulkDrops.Load() >= bulkCount {
					break
				}
			case <-deadline:
				t.Fatalf("timed out waiting for bulk/FIN delivery (migration=%v delivered=%d drops=%d/%d gotFIN=%v)",
					migrationEnabled, delivered, cli.stats.BulkDrops.Load(), bulkCount, gotFIN)
			}
		}
		elapsed := time.Since(tStart)
		sn := cli.Snapshot()

		txMu.Lock()
		res := abResult{
			elapsed:            elapsed,
			delivered:          delivered,
			bulkDrops:          sn.BulkDrops,
			handshakeOnLane1:   handshakeOnLane1,
			postGradOnLane1:    postGradOnLane1,
			postGradOnLane2:    postGradOnLane2,
			finLane:            finLane,
			otherPathTraffic:   otherPathTraffic,
			entrySwitches:      sn.EntrySwitches,
			flowMigrations:     sn.FlowMigrations,
			activePathID:       cli.PathState().ActivePathID,
			lane1MaxSojournP95: sn.Lanes[1].SojournP95Ms,
		}
		txMu.Unlock()
		return res
	}

	resEnabled := runFixedPathScenario(t, true)
	resDisabled := runFixedPathScenario(t, false)

	t.Logf("Gate 2 A/B results:\n  Migration=ON : elapsed=%v delivered=%d/%d bulkDrops=%d hsL1=%d postL1=%d postL2=%d finLane=%d mig=%d switches=%d path=%d otherPath=%d l1SojournP95=%.1fms\n  Migration=OFF: elapsed=%v delivered=%d/%d bulkDrops=%d hsL1=%d postL1=%d postL2=%d finLane=%d mig=%d switches=%d path=%d otherPath=%d l1SojournP95=%.1fms",
		resEnabled.elapsed, resEnabled.delivered, 60, resEnabled.bulkDrops, resEnabled.handshakeOnLane1, resEnabled.postGradOnLane1, resEnabled.postGradOnLane2,
		resEnabled.finLane, resEnabled.flowMigrations, resEnabled.entrySwitches, resEnabled.activePathID, resEnabled.otherPathTraffic, resEnabled.lane1MaxSojournP95,
		resDisabled.elapsed, resDisabled.delivered, 60, resDisabled.bulkDrops, resDisabled.handshakeOnLane1, resDisabled.postGradOnLane1, resDisabled.postGradOnLane2,
		resDisabled.finLane, resDisabled.flowMigrations, resDisabled.entrySwitches, resDisabled.activePathID, resDisabled.otherPathTraffic, resDisabled.lane1MaxSojournP95)

	// (a) Handshake coherence (< 24 KiB) stayed on initial Lane 1.
	if resEnabled.handshakeOnLane1 != 19 {
		t.Fatalf("expected all 19 handshake packets on Lane 1, got %d", resEnabled.handshakeOnLane1)
	}
	// (b) Same-path migration on Path 1 with EntrySwitches==0 and zero cross-path striping.
	if resEnabled.entrySwitches != 0 || resEnabled.activePathID != 1 || resEnabled.otherPathTraffic != 0 {
		t.Fatalf("cross-path violation with AdaptivePrimary=false: switches=%d path=%d otherPathTraffic=%d",
			resEnabled.entrySwitches, resEnabled.activePathID, resEnabled.otherPathTraffic)
	}
	if resEnabled.flowMigrations < 1 || resEnabled.postGradOnLane2 < 40 {
		t.Fatalf("expected graduated flow to migrate onto healthy Lane 2: migrations=%d postL1=%d postL2=%d",
			resEnabled.flowMigrations, resEnabled.postGradOnLane1, resEnabled.postGradOnLane2)
	}
	// (c) TCP FIN strictly follows migrated Lane 2.
	if resEnabled.finLane != 2 {
		t.Fatalf("TCP FIN sent on lane %d, want migrated lane 2", resEnabled.finLane)
	}
	// (d) Measurable delivery/time/drop improvement vs migration disabled (baseline stuck on Lane 1).
	if resEnabled.delivered != 60 || resEnabled.bulkDrops != 0 {
		t.Fatalf("migration=ON expected lossless 60/60 delivery, got delivered=%d drops=%d",
			resEnabled.delivered, resEnabled.bulkDrops)
	}
	if resDisabled.flowMigrations != 0 || resDisabled.postGradOnLane2 != 0 {
		t.Fatalf("baseline with migration=false unexpectedly migrated: mig=%d postL2=%d",
			resDisabled.flowMigrations, resDisabled.postGradOnLane2)
	}
	if resEnabled.elapsed >= resDisabled.elapsed*2/3 {
		t.Fatalf("expected >=33%% faster completion with flowlet migration enabled: on=%v off=%v",
			resEnabled.elapsed, resDisabled.elapsed)
	}
}

// Gate 3: Anti-false-blackhole under 3s delayed Pongs + 3.5s slow data write while
// BytesAcked advances (0 false blackholes, 0 write timeouts, SoftReplacements >= 1),
// AND true 1-way TX blackhole detection in <= 10s even with RxProgress=true.
func TestV13P1_AntiFalseBlackholeAndSoftReplace(t *testing.T) {
	t.Run("DelayedPong3sAndSlowWrite3_5s_NoFalseBlackhole_TriggersSoftReplace", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		kg, err := Keygen()
		if err != nil {
			t.Fatal(err)
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		var (
			ackedTick     atomic.Uint64
			connSeq       atomic.Uint64
			slowWriteOnce atomic.Bool
			slowWriteDone atomic.Bool
			injectFaults  atomic.Bool
		)

		readAdvancing := func(c net.Conn) (TCPSample, error) {
			if c == nil {
				return TCPSample{}, ErrTCPInfoUnavailable
			}
			step := ackedTick.Add(1)
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          50_000,
				RTTVarUs:        5_000,
				MinRTTUs:        45_000,
				RTOUs:           220_000,
				Unacked:         8,
				BytesAcked:      step * 16_384, // TCP forward progress continuously advancing!
				DataSegsOut:     uint32(step * 24),
				DeliveryRateBps: 12_000_000,
			}, nil
		}

		// Server transport delays CtrlPong by 3s ONLY on the original Lane 1 connection
		// (identified by first 2 accepted sockets; shadow MBB replacement replies normally).
		var srvConnNum atomic.Uint64
		srvTr := &v13P1ServerTransport{
			peerID: "peer-g3a",
			onConn: func(c *v13P1ServerWireConn) {
				cid := srvConnNum.Add(1)
				c.mu.Lock()
				c.onWriteBlock = func(lid int, blk []byte) (time.Duration, bool) {
					if injectFaults.Load() && cid <= 2 && lid == 1 {
						if items, _, err := UnpackRawSubEntries(blk); err == nil && len(items) == 1 && items[0].SubType == SubControl {
							if _, _, err := DecodeCtrlPong(items[0].Payload); err == nil {
								return 3 * time.Second, false
							}
						}
					}
					return 0, false
				}
				c.mu.Unlock()
			},
		}

		srvCfg := DefaultConfig()
		srvCfg.Mode = ModeServer
		srvCfg.Transport = TransportLowEntropy
		srvCfg.ListenAddrs = []string{ln.Addr().String()}
		srvCfg.Lanes = 2
		srvCfg.TFC.Profile = TFCProfilePerf
		srvCfg.Health.AdaptivePongTimeout = false
		srvCfg.Health.PongTimeout = 2500 * time.Millisecond
		srvCfg.Health.DataWriteTimeout = 8 * time.Second
		srvCfg.Health.ControlWriteTimeout = 5 * time.Second
		srvCfg.Health.TxSilenceProbe = 1 * time.Second
		srvCfg.Health.MaxMissedPongs = 2
		srvCfg.Health.NoProgressTimeout = 6 * time.Second
		srvCfg.Health.SoftReplaceAfter = 2 * time.Second
		srvCfg.Peers = []PeerConfig{{ID: "peer-g3a", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
		srvCfg.StatsInterval = 0

		srvTun := NewPipeTun("srv-g3a", 1380, 256)
		srv, err := NewEngine(srvCfg, srvTun, EngineDeps{
			ServerTransport: srvTr,
			ReadTCPSample:   readAdvancing,
		})
		if err != nil {
			t.Fatal(err)
		}
		srvDone := make(chan error, 1)
		go func() { srvDone <- srv.ServeListener(ctx, ln) }()
		defer func() {
			cancel()
			<-srvDone
		}()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-srvTun.OutChan():
				}
			}
		}()

		cliTr := &funcClientTransport{
			dialFn: func(dCtx context.Context, entry EntryConfig) (TransportConn, error) {
				var d net.Dialer
				raw, err := d.DialContext(dCtx, "tcp", entry.Addr)
				if err != nil {
					return nil, err
				}
				cid := connSeq.Add(1)
				wc := &v13P1WireConn{
					memBlockConn: &memBlockConn{Conn: raw, peerID: "peer-g3a", laneID: -1},
				}
				wc.onWriteBlock = func(lid int, blk []byte) (time.Duration, bool) {
					// Inject one real 3.5s slow data write on initial Bulk Lane 1 connection:
					// MUST succeed with 0 write timeouts (DataWriteTimeout=8s, NOT PongTimeout=2.5s!).
					if injectFaults.Load() && cid <= 2 && lid == 1 && v13P1HasBlockDataPayload(blk) {
						if slowWriteOnce.CompareAndSwap(false, true) {
							time.Sleep(3500 * time.Millisecond)
							slowWriteDone.Store(true)
						}
					}
					return 0, false
				}
				return wc, nil
			},
		}

		cliCfg := DefaultConfig()
		cliCfg.Mode = ModeClient
		cliCfg.Transport = TransportLowEntropy
		cliCfg.PeerID = "peer-g3a"
		cliCfg.TokenHex = kg.TokenHex
		cliCfg.RealityShortID = kg.ShortIDHex
		cliCfg.Server = ln.Addr().String()
		cliCfg.Lanes = 2
		cliCfg.TFC.Profile = TFCProfilePerf
		cliCfg.Health = srvCfg.Health
		cliCfg.Health.TxSilenceProbe = 2 * time.Second
		cliCfg.TCPMetrics.ActiveInterval = Duration(50 * time.Millisecond)
		cliCfg.TCPMetrics.SuspectInterval = Duration(50 * time.Millisecond)
		cliCfg.TCPMetrics.IdleInterval = Duration(50 * time.Millisecond)
		cliCfg.Lifecycle.LazyDialMin = time.Millisecond
		cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
		cliCfg.StatsInterval = 0

		cli, err := NewEngine(cliCfg, NewPipeTun("cli-g3a", 1380, 64), EngineDeps{
			ClientTransport: cliTr,
			ReadTCPSample:   readAdvancing,
		})
		if err != nil {
			t.Fatal(err)
		}
		cliDone := make(chan error, 1)
		go func() { cliDone <- cli.Run(ctx) }()
		defer func() {
			cancel()
			<-cliDone
		}()

		phaseWait(t, func() bool {
			return cli.ActiveLaneCount() == 2 && srv.ActiveLaneCount() == 2 &&
				cli.lanes[1].active.Load() != nil && cli.lanes[1].active.Load().latestMetrics() != nil
		})
		origInstID := cli.lanes[1].active.Load().connInstanceID

		// Enable 3.5s slow data write + 3.0s delayed Pongs on original Bulk Lane 1.
		injectFaults.Store(true)
		stopTx := make(chan struct{})
		go func() {
			tk := time.NewTicker(200 * time.Millisecond)
			defer tk.Stop()
			pkt := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51000, 9001, bytes.Repeat([]byte{0x77}, 400))
			for {
				select {
				case <-stopTx:
					return
				case <-tk.C:
					cli.RouteOutboundPacket(pkt)
				}
			}
		}()
		defer close(stopTx)

		// Wait up to 15s for: (1) 3.5s slow write finished without timeout, AND
		// (2) 3s delayed Pongs triggered SoftReplacements >= 1 with new connInstanceID.
		waitDeadline := time.Now().Add(15 * time.Second)
		for {
			cur := cli.lanes[1].active.Load()
			var curID uint64
			if cur != nil {
				curID = cur.connInstanceID
			}
			if slowWriteDone.Load() && cli.stats.SoftReplacements.Load() >= 1 && curID != 0 && curID != origInstID {
				break
			}
			if time.Now().After(waitDeadline) {
				sn := cli.Snapshot()
				t.Fatalf("timed out waiting for slowWrite+SoftReplace: slowDone=%v orig=%d curID=%d sn=%+v",
					slowWriteDone.Load(), origInstID, curID, sn)
			}
			time.Sleep(25 * time.Millisecond)
		}

		sn := cli.Snapshot()
		if sn.BlackholeDetections != 0 {
			t.Fatalf("false blackhole kill while TCP ACKs advanced: BlackholeDetections=%d", sn.BlackholeDetections)
		}
		if sn.WriteTimeouts != 0 {
			t.Fatalf("3.5s data write falsely timed out (expected DataWriteTimeout=8s): WriteTimeouts=%d", sn.WriteTimeouts)
		}
		if sn.SoftReplacements < 1 {
			t.Fatalf("expected SoftReplacements >= 1, got %d", sn.SoftReplacements)
		}
	})

	t.Run("TrueOneWayTXBlackhole_EvenWithRxProgress_DetectedUnder10s", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		kg, err := Keygen()
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		var (
			blackholed atomic.Bool
			rxStep     atomic.Uint64
		)

		readBlackhole := func(c net.Conn) (TCPSample, error) {
			if c == nil {
				return TCPSample{}, ErrTCPInfoUnavailable
			}
			rx := rxStep.Add(1)
			if !blackholed.Load() {
				return TCPSample{
					At:              time.Now(),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          60_000,
					RTTVarUs:        10_000,
					MinRTTUs:        55_000,
					RTOUs:           300_000,
					Unacked:         2,
					BytesAcked:      rx * 8192,
					BytesReceived:   rx * 8192,
					DataSegsOut:     uint32(rx * 10),
					DeliveryRateBps: 10_000_000,
				}, nil
			}
			// True 1-way TX blackhole: TxOutstanding=true, BytesAcked FROZEN,
			// while BytesReceived keeps advancing (RxProgress=true)!
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          60_000,
				RTTVarUs:        10_000,
				MinRTTUs:        55_000,
				RTOUs:           1_200_000,
				Unacked:         12,
				NotsentBytes:    16384,
				BytesAcked:      100_000, // Frozen!
				BytesReceived:   rx * 16_384,
				DataSegsOut:     1000,
				DeliveryRateBps: 10_000_000,
			}, nil
		}

		srvCfg := DefaultConfig()
		srvCfg.Mode = ModeServer
		srvCfg.Transport = TransportLowEntropy
		srvCfg.ListenAddrs = []string{ln.Addr().String()}
		srvCfg.Lanes = 2
		srvCfg.TFC.Profile = TFCProfilePerf
		srvCfg.Health.AdaptivePongTimeout = true
		srvCfg.Health.PongTimeout = 2500 * time.Millisecond
		srvCfg.Health.PongTimeoutMin = 1500 * time.Millisecond
		srvCfg.Health.PongTimeoutMax = 5 * time.Second
		srvCfg.Health.TxSilenceProbe = 30 * time.Second // Keep server side open so CLIENT must detect 1-way TX blackhole!
		srvCfg.Health.MaxMissedPongs = 2
		srvCfg.Health.NoProgressTimeout = 6 * time.Second
		srvCfg.Health.SoftReplaceAfter = 2 * time.Second
		srvCfg.Peers = []PeerConfig{{ID: "peer-g3b", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
		srvCfg.StatsInterval = 0

		srvTun := NewPipeTun("srv-g3b", 1380, 256)
		srv, err := NewEngine(srvCfg, srvTun, EngineDeps{
			ServerTransport: &memTestServerTransport{peerID: "peer-g3b"},
		})
		if err != nil {
			t.Fatal(err)
		}
		srvDone := make(chan error, 1)
		go func() { srvDone <- srv.ServeListener(ctx, ln) }()
		defer func() {
			cancel()
			<-srvDone
		}()

		cliTr := &funcClientTransport{
			dialFn: func(dCtx context.Context, entry EntryConfig) (TransportConn, error) {
				if blackholed.Load() {
					// Forward path is blackholed: shadow MBB dials also cannot connect.
					return nil, net.ErrClosed
				}
				var d net.Dialer
				raw, err := d.DialContext(dCtx, "tcp", entry.Addr)
				if err != nil {
					return nil, err
				}
				wc := &v13P1WireConn{
					memBlockConn: &memBlockConn{Conn: raw, peerID: "peer-g3b", laneID: -1},
				}
				wc.onWriteBlock = func(lid int, _ []byte) (time.Duration, bool) {
					if blackholed.Load() && lid == 1 {
						// Drop all forward TX (data + CtrlPing) on Lane 1 silently!
						return 0, true
					}
					return 0, false
				}
				return wc, nil
			},
		}

		cliCfg := DefaultConfig()
		cliCfg.Mode = ModeClient
		cliCfg.Transport = TransportLowEntropy
		cliCfg.PeerID = "peer-g3b"
		cliCfg.TokenHex = kg.TokenHex
		cliCfg.RealityShortID = kg.ShortIDHex
		cliCfg.Server = ln.Addr().String()
		cliCfg.Lanes = 2
		cliCfg.TFC.Profile = TFCProfilePerf
		cliCfg.Health = srvCfg.Health
		cliCfg.Health.TxSilenceProbe = 2 * time.Second
		cliCfg.TCPMetrics.ActiveInterval = Duration(50 * time.Millisecond)
		cliCfg.TCPMetrics.SuspectInterval = Duration(50 * time.Millisecond)
		cliCfg.TCPMetrics.IdleInterval = Duration(50 * time.Millisecond)
		cliCfg.Lifecycle.LazyDialMin = time.Millisecond
		cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
		cliCfg.StatsInterval = 0

		cliTun := NewPipeTun("cli-g3b", 1380, 256)
		cli, err := NewEngine(cliCfg, cliTun, EngineDeps{
			ClientTransport: cliTr,
			ReadTCPSample:   readBlackhole,
		})
		if err != nil {
			t.Fatal(err)
		}
		cliDone := make(chan error, 1)
		go func() { cliDone <- cli.Run(ctx) }()
		defer func() {
			cancel()
			<-cliDone
		}()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-cliTun.OutChan():
				}
			}
		}()

		phaseWait(t, func() bool {
			return cli.ActiveLaneCount() == 2 && srv.ActiveLaneCount() == 2 &&
				cli.lanes[1].active.Load() != nil && cli.lanes[1].active.Load().latestMetrics() != nil
		})

		// Inject true 1-way TX blackhole on Lane 1 while server keeps sending reverse traffic (RxProgress=true).
		pc := srv.peerTable.ActiveByID("peer-g3b")
		blackholeAt := time.Now()
		blackholed.Store(true)

		stopTraffic := make(chan struct{})
		go func() {
			tk := time.NewTicker(100 * time.Millisecond)
			defer tk.Stop()
			up := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 52000, 9002, bytes.Repeat([]byte{0x33}, 500))
			down := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 9002, 52000, bytes.Repeat([]byte{0x44}, 500))
			for {
				select {
				case <-stopTraffic:
					return
				case <-tk.C:
					cli.RouteOutboundPacket(up)
					pc.RouteOutboundPacket(down)
				}
			}
		}()
		defer close(stopTraffic)

		deadline := time.Now().Add(10 * time.Second)
		for cli.stats.BlackholeDetections.Load() < 1 {
			if time.Now().After(deadline) {
				sn := cli.Snapshot()
				t.Fatalf("true 1-way TX blackhole NOT detected within 10s! sn=%+v", sn)
			}
			time.Sleep(25 * time.Millisecond)
		}
		detectElapsed := time.Since(blackholeAt)
		sn := cli.Snapshot()
		t.Logf("Gate 3b true 1-way TX blackhole detected in %v (<= 10s target), mbbFailures=%d",
			detectElapsed, sn.ReconnectReasons[ReconnectReasonMBBFailure])
		if detectElapsed > 10*time.Second {
			t.Fatalf("detection took %v > 10s", detectElapsed)
		}
		if sn.ReconnectReasons[ReconnectReasonMBBFailure] > 3 {
			t.Fatalf("client soft-replace MBB dial storm detected: mbb_failure=%d (want <= 3 with cooldown)",
				sn.ReconnectReasons[ReconnectReasonMBBFailure])
		}
	})
}

// Gate 4: Non-ECT (ECT=0) bulk saturation -> ACK/SACK preemption via ackCh +
// TFCShaper.EnqueueACK with < 10ms P95 queue wait, UniqueIPDrops vs DupCopyDrops
// separation, and AdaptiveGapChaff suppression keeping tfc_expansion_ratio <= 1.15x.
func TestV13P1_NonECTBackpressureACKPriorityAndChaff(t *testing.T) {
	t.Run("ACKPreemptionUnderECT0BulkSaturation_P95Under10ms", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		kg, err := Keygen()
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		srvCfg := DefaultConfig()
		srvCfg.Mode = ModeServer
		srvCfg.Transport = TransportLowEntropy
		srvCfg.ListenAddrs = []string{ln.Addr().String()}
		srvCfg.Lanes = 1 // Single lane forces bulk saturation + ACKs to contend on the exact same slot & shaper!
		srvCfg.TFC.Profile = TFCProfileStealthBucket
		srvCfg.TFC.DisableGapChaff = true
		srvCfg.Peers = []PeerConfig{{ID: "peer-g4a", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
		srvCfg.StatsInterval = 0

		srvTun := NewPipeTun("srv-g4a", 1380, 1024)
		srv, err := NewEngine(srvCfg, srvTun, EngineDeps{
			ServerTransport: &memTestServerTransport{peerID: "peer-g4a"},
		})
		if err != nil {
			t.Fatal(err)
		}
		srvDone := make(chan error, 1)
		go func() { srvDone <- srv.ServeListener(ctx, ln) }()
		defer func() {
			cancel()
			<-srvDone
		}()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-srvTun.OutChan():
				}
			}
		}()

		var (
			ackMu     sync.Mutex
			ackSentAt = make(map[uint32]time.Time)
			ackWaits  []time.Duration
			ackDone   = make(chan struct{}, 64)
			paceOn    atomic.Bool
		)

		cliTr := &funcClientTransport{
			dialFn: func(dCtx context.Context, entry EntryConfig) (TransportConn, error) {
				var d net.Dialer
				raw, err := d.DialContext(dCtx, "tcp", entry.Addr)
				if err != nil {
					return nil, err
				}
				wc := &v13P1WireConn{
					memBlockConn: &memBlockConn{Conn: raw, peerID: "peer-g4a", laneID: -1},
				}
				wc.onWriteBlock = func(_ int, blk []byte) (time.Duration, bool) {
					// Record ACK preemption wait time at moment block reaches transport WriteBlock.
					if items, _, err := UnpackRawSubEntries(blk); err == nil {
						now := time.Now()
						for _, it := range items {
							if it.SubType == SubIPComplete && len(it.Payload) >= 40 && it.Payload[9] == ProtoTCP {
								m := ParseAndClassify(it.Payload)
								if m.IsPureACK {
									ackMu.Lock()
									if t0, ok := ackSentAt[m.TCPAck]; ok {
										delete(ackSentAt, m.TCPAck)
										ackWaits = append(ackWaits, now.Sub(t0))
										ackDone <- struct{}{}
									}
									ackMu.Unlock()
								}
							}
						}
					}
					if paceOn.Load() && v13P1HasBlockDataPayload(blk) {
						// ~4ms per 1424B block (~2.8 Mbps): true ACK preemption waits <=1 in-flight
						// block (~4ms < 10ms P95), whereas blocking ackCh behind shaper.inCh blows past 10ms!
						return 4 * time.Millisecond, false
					}
					return 0, false
				}
				return wc, nil
			},
		}

		cliCfg := DefaultConfig()
		cliCfg.Mode = ModeClient
		cliCfg.Transport = TransportLowEntropy
		cliCfg.PeerID = "peer-g4a"
		cliCfg.TokenHex = kg.TokenHex
		cliCfg.RealityShortID = kg.ShortIDHex
		cliCfg.Server = ln.Addr().String()
		cliCfg.Lanes = 1
		cliCfg.TFC.Profile = TFCProfileStealthBucket
		cliCfg.TFC.DisableGapChaff = true
		cliCfg.TFC.AggWindow = 3 * time.Millisecond
		cliCfg.StatsInterval = 0

		cli, err := NewEngine(cliCfg, NewPipeTun("cli-g4a", 1380, 128), EngineDeps{
			ClientTransport: cliTr,
		})
		if err != nil {
			t.Fatal(err)
		}
		cliDone := make(chan error, 1)
		go func() { cliDone <- cli.Run(ctx) }()
		defer func() {
			cancel()
			<-cliDone
		}()

		phaseWait(t, func() bool {
			return cli.ActiveLaneCount() == 1 && srv.ActiveLaneCount() == 1
		})

		// Saturate Lane 0 (including shaper.inCh = 256 + sendCh!) with ECT=0 (TOS=0) bulk packets.
		paceOn.Store(true)
		bulkPkt := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 55000, 9000, bytes.Repeat([]byte{0xEE}, 1300))
		if HasECT(bulkPkt) {
			t.Fatal("test bulk packet must be ECT=0 (Not-ECT)")
		}

		stopFlood := make(chan struct{})
		go func() {
			for i := 0; i < 600; i++ {
				select {
				case <-stopFlood:
					return
				default:
					cli.RouteOutboundPacket(bulkPkt)
					if i%20 == 0 {
						time.Sleep(time.Millisecond)
					}
				}
			}
		}()
		defer close(stopFlood)

		// Wait until the lane's outbound bulk queue (shaper.inCh + sendCh) is genuinely saturated.
		phaseWait(t, func() bool {
			s := cli.lanes[0]
			return s.queue.Load().pending.Load() >= 32*1024 &&
				(len(s.shaper.inCh) >= cap(s.shaper.inCh) || len(s.sendCh) >= 16)
		})

		// Inject 25 pure ACK + SACK packets while ECT=0 bulk backlog is saturated!
		const numACKs = 25
		sackOpt := []byte{1, 1, 5, 10, 0, 0, 1, 0, 0, 0, 2, 0} // NOP, NOP, SACK(1 block)
		for i := 0; i < numACKs; i++ {
			ackNum := uint32(10000 + i)
			var opts []byte
			if i%2 == 1 {
				opts = sackOpt
			}
			ackPkt := buildV13IPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 40000, 443, 1, ackNum, TCPFlagACK, 32768, opts, nil)
			ackMu.Lock()
			ackSentAt[ackNum] = time.Now()
			ackMu.Unlock()
			cli.RouteOutboundPacket(ackPkt)
			time.Sleep(6 * time.Millisecond)
		}

		deadline := time.After(3 * time.Second)
		for got := 0; got < numACKs; got++ {
			select {
			case <-ackDone:
			case <-deadline:
				t.Fatalf("timed out waiting for priority ACKs (%d/%d emitted)", got, numACKs)
			}
		}

		ackMu.Lock()
		waits := append([]time.Duration(nil), ackWaits...)
		ackMu.Unlock()
		slices.Sort(waits)
		p95Idx := (len(waits)*95 + 99) / 100 - 1
		if p95Idx < 0 {
			p95Idx = 0
		}
		p95 := waits[p95Idx]
		t.Logf("Gate 4a ACK preemption under ECT=0 saturation: count=%d p50=%v p95=%v max=%v ACKPriorityPackets=%d",
			len(waits), waits[len(waits)/2], p95, waits[len(waits)-1], cli.stats.ACKPriorityPackets.Load())
		if cli.stats.ACKPriorityPackets.Load() < numACKs {
			t.Fatalf("ACKPriorityPackets = %d, want >= %d", cli.stats.ACKPriorityPackets.Load(), numACKs)
		}
		if p95 >= 10*time.Millisecond {
			t.Fatalf("ACK P95 queue wait under ECT=0 bulk saturation = %v, want < 10ms (waits=%v)", p95, waits)
		}
	})

	t.Run("SeparateUniqueIPDropsVsDupCopyDropsAndAdaptiveGapChaffRatio", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		kg, err := Keygen()
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		var step atomic.Uint64
		readLossy := func(c net.Conn) (TCPSample, error) {
			if c == nil {
				return TCPSample{}, ErrTCPInfoUnavailable
			}
			n := step.Add(1)
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          70_000,
				RTTVarUs:        8_000,
				MinRTTUs:        65_000,
				RTOUs:           260_000,
				Unacked:         12,
				NotsentBytes:    32 * 1024,
				BytesAcked:      n * 60_000,
				DataSegsOut:     uint32(n * 160),
				TotalRetrans:    uint32(n * 4), // 2.5% retrans -> triggers AdaptiveGapChaff suppression!
				DeliveryRateBps: 10_000_000,
			}, nil
		}

		srvCfg := DefaultConfig()
		srvCfg.Mode = ModeServer
		srvCfg.Transport = TransportRealityStd
		srvCfg.RealityPrivateKey = kg.PrivateKeyHex
		srvCfg.RealityDest = "example.com:443"
		srvCfg.RealityServerNames = []string{"example.com"}
		srvCfg.ListenAddrs = []string{ln.Addr().String()}
		srvCfg.Lanes = 3
		srvCfg.TFC.Profile = TFCProfileStealthBucket
		srvCfg.TFC.DisableGapChaff = false
		srvCfg.TFC.AdaptiveGapChaff = true
		srvCfg.TFC.MSSAlignment = MSSAlignmentPreserveIP
		srvCfg.Peers = []PeerConfig{{ID: "peer-g4b", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
		srvCfg.StatsInterval = 0

		srvTun := NewPipeTun("srv-g4b", 1380, 1024)
		srv, err := NewEngine(srvCfg, srvTun, EngineDeps{
			ServerTransport: &memTestServerTransport{peerID: "peer-g4b"},
		})
		if err != nil {
			t.Fatal(err)
		}
		srvDone := make(chan error, 1)
		go func() { srvDone <- srv.ServeListener(ctx, ln) }()
		defer func() {
			cancel()
			<-srvDone
		}()

		var rxCount atomic.Int64
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-srvTun.OutChan():
					rxCount.Add(1)
				}
			}
		}()

		cliCfg := DefaultConfig()
		cliCfg.Mode = ModeClient
		cliCfg.Transport = TransportRealityStd
		cliCfg.PeerID = "peer-g4b"
		cliCfg.TokenHex = kg.TokenHex
		cliCfg.RealityPublicKey = kg.PublicKeyHex
		cliCfg.RealityShortID = kg.ShortIDHex
		cliCfg.RealityServerName = "example.com"
		cliCfg.Server = ln.Addr().String()
		cliCfg.Lanes = 3
		cliCfg.TFC.Profile = TFCProfileStealthBucket
		cliCfg.TFC.DisableGapChaff = false // Gap chaff ENABLED so AdaptiveGapChaff MUST suppress it!
		cliCfg.TFC.AdaptiveGapChaff = true
		cliCfg.TFC.GapChaffMinDelay = 5 * time.Millisecond
		cliCfg.TFC.GapChaffMaxDelay = 10 * time.Millisecond
		cliCfg.TFC.GapChaffMinBlocks = 2
		cliCfg.TFC.GapChaffMaxBlocks = 3
		cliCfg.TFC.MSSAlignment = MSSAlignmentPreserveIP
		cliCfg.TCPMetrics.ActiveInterval = Duration(20 * time.Millisecond)
		cliCfg.TCPMetrics.SuspectInterval = Duration(20 * time.Millisecond)
		cliCfg.TCPMetrics.IdleInterval = Duration(20 * time.Millisecond)
		cliCfg.Lifecycle.LazyDialMin = time.Millisecond
		cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
		cliCfg.StatsInterval = 0

		cli, err := NewEngine(cliCfg, NewPipeTun("cli-g4b", 1380, 128), EngineDeps{
			ClientTransport: &memTestClientTransport{peerID: "peer-g4b"},
			ReadTCPSample:   readLossy,
		})
		if err != nil {
			t.Fatal(err)
		}
		cliDone := make(chan error, 1)
		go func() { cliDone <- cli.Run(ctx) }()
		defer func() {
			cancel()
			<-cliDone
		}()

		phaseWait(t, func() bool {
			if cli.ActiveLaneCount() != 3 || srv.ActiveLaneCount() != 3 {
				return false
			}
			m1 := cli.lanes[1].active.Load().latestMetrics()
			cb := cli.lanes[1].shaper.DynamicBudget()
			return m1 != nil && m1.RetransRatio >= 0.02 && cb.AlignedCap == 1344
		})

		// Send sustained large ECT=0 bulk payload (250 packets * 1340B = 335 KiB) with brief inter-burst gaps
		// where un-suppressed WTF-PAD gap chaff would otherwise fire aggressively!
		pkt := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 56000, 443, bytes.Repeat([]byte{0x99}, 1340-28))
		const totalBulk = 250
		for i := 0; i < totalBulk; i++ {
			cli.RouteOutboundPacket(pkt)
			if i%25 == 24 {
				// 15ms burst turnaround gap > GapChaffMaxDelay(10ms): tests AdaptiveGapChaff suppression!
				time.Sleep(15 * time.Millisecond)
			}
		}
		phaseWait(t, func() bool {
			return rxCount.Load() >= totalBulk
		})

		sn := cli.Snapshot()
		t.Logf("Gate 4b AdaptiveGapChaff sustained bulk: payload=%dB wire=%dB expansion=%.4fx gapChaff=%dB supLoss=%d supCong=%d supBudget=%d",
			sn.TFCPayloadBytes, sn.TFCPayloadBytes+sn.TFCChaffBytes+sn.TFCControlBytes+sn.TFCHeaderBytes,
			sn.TFCExpansionRatio, sn.GapChaffBytes, sn.GapSuppressedLoss, sn.GapSuppressedCongestion, sn.GapSuppressedBudget)
		if sn.GapSuppressedLoss+sn.GapSuppressedCongestion+sn.GapSuppressedBudget == 0 {
			t.Fatal("expected AdaptiveGapChaff suppression counters > 0 under 2.5% retrans load")
		}
		if sn.TFCExpansionRatio > 1.15 || sn.TFCExpansionRatio < 1.0 {
			t.Fatalf("sustained bulk tfc_expansion_ratio = %.4fx, want in [1.00, 1.15]", sn.TFCExpansionRatio)
		}

		// Verify separate UniqueIPDrops vs DupCopyDrops accounting on isolated slots.
		dcfg := DefaultConfig()
		dcfg.Lanes = 3
		dcfg.TFC.Profile = TFCProfilePerf
		dlanes := phaseSlots(t, dcfg)
		de := &Engine{
			cfg:        dcfg,
			sessionID:  1,
			lanes:      dlanes,
			stats:      NewStats(),
			flowPin:    NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL),
			dupTracker: NewDupACKTracker(DefaultDupACKTrackerCapacity),
		}
		for _, s := range dlanes {
			s.client = de
			s.mu = &de.pathMu
			s.sendPath = &de.sendPath
			lc := newLaneConn(s, "p", 1, "", nil, false, RollTarget{})
			lc.ready.Store(uint32(Verified))
			s.active.Store(lc)
		}
		// Partial dual drop: lane 0 open & fastest, lanes 1 & 2 full -> DupCopyDrops=1, UniqueIPDrops=0.
		dlanes[0].health.mu.Lock()
		dlanes[0].health.hasRTT = true
		dlanes[0].health.ewmaRTT = 5 * time.Millisecond
		dlanes[0].health.mu.Unlock()
		for _, id := range []int{1, 2} {
			dlanes[id].health.mu.Lock()
			dlanes[id].health.hasRTT = true
			dlanes[id].health.ewmaRTT = 80 * time.Millisecond
			dlanes[id].health.mu.Unlock()
			for len(dlanes[id].sendCh) < cap(dlanes[id].sendCh) {
				dlanes[id].sendCh <- outboundPacket{subType: SubIPComplete, data: []byte{1}}
			}
		}
		syn := buildV13IPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 41112, 443, 1, 0, TCPFlagSYN, 65535, nil, nil)
		de.RouteOutboundPacket(syn)
		if de.stats.DupCopyDrops.Load() != 1 || de.stats.UniqueIPDrops.Load() != 0 {
			t.Fatalf("partial dual drop: dup=%d unique=%d, want dup=1 unique=0",
				de.stats.DupCopyDrops.Load(), de.stats.UniqueIPDrops.Load())
		}
		// Pure unique bulk drop: send bulk packet when lanes 1 & 2 are full -> UniqueIPDrops=1, DupCopyDrops unchanged (1).
		bulk := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 55555, 8080, make([]byte, 500))
		de.RouteOutboundPacket(bulk)
		if de.stats.UniqueIPDrops.Load() != 1 || de.stats.DupCopyDrops.Load() != 1 {
			t.Fatalf("unique bulk drop: dup=%d unique=%d, want dup=1 unique=1",
				de.stats.DupCopyDrops.Load(), de.stats.UniqueIPDrops.Load())
		}
		for _, s := range dlanes {
			s.discardQueued()
		}
	})
}

// Gate 5: 4-path 9-slot AdaptivePrimary=true Grey Failure on Relay-A (Path 1 stays Verified
// yet soft-degrades with 3.6% retrans + low delivery + blackholes), Hot Standby Relay-B
// (Path 2) also degraded, Cold Standby Direct-Exit (Path 4) healthy (0.005% retrans, 73ms RTT)
// -> Path 1 transitions to PathSoftDegraded, skips Path 2, warms & promotes Path 4 via
// existing CtrlPathState (0x07) SET/ACK (EntrySwitches >= 1, both sides converge on Path 4
// with same CommittedGen, anti-flapping hold prevents immediate ping-pong).
func TestV13P1_BaseGreyFailureAdaptivePrimary(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c, s := fourConfigs(t)
	for _, cfg := range []*Config{&c, &s} {
		cfg.Health.PongTimeout = 150 * time.Millisecond
		cfg.TFC.Profile = TFCProfilePerf
		cfg.StatsInterval = 0
	}
	c.Lifecycle.LazyDialMin = time.Millisecond
	c.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c.TCPMetrics.Enabled = true
	c.TCPMetrics.ActiveInterval = Duration(25 * time.Millisecond)
	c.TCPMetrics.SuspectInterval = Duration(20 * time.Millisecond)
	c.TCPMetrics.IdleInterval = Duration(25 * time.Millisecond)
	c.TCPMetrics.HotStandbyInterval = Duration(25 * time.Millisecond)
	c.EntryFailover.AdaptivePrimary = true
	c.EntryFailover.SoftDegradeWindow = Duration(150 * time.Millisecond)
	c.EntryFailover.QualityWindow = Duration(400 * time.Millisecond)
	c.EntryFailover.SoftSwitchHold = Duration(1200 * time.Millisecond)       // Real hold window to test anti-flapping!
	c.EntryFailover.RecoveryStableWindow = Duration(2500 * time.Millisecond) // Real recovery guard!
	c.EntryFailover.StandbyFreshness = Duration(2 * time.Second)
	c.EntryFailover.FailbackCheckInterval = Duration(40 * time.Millisecond)
	c.EntryFailover.FailbackHealthyChecks = 2
	c.EntryFailover.HandshakeQuietWindow = Duration(10 * time.Millisecond)

	var (
		pathMu   sync.Mutex
		connPath = make(map[net.Conn]uint8)
		step     atomic.Uint64
		phase    atomic.Int32 // 0=healthy bootstrap, 1=grey failure, 2=Path1 healed (anti-flapping check)
	)

	readSample := func(conn net.Conn) (TCPSample, error) {
		pathMu.Lock()
		pid, ok := connPath[conn]
		pathMu.Unlock()
		if !ok {
			return TCPSample{}, ErrTCPInfoUnavailable
		}
		n := step.Add(1)
		ph := phase.Load()
		if ph == 0 {
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          75_000,
				RTTVarUs:        5_000,
				MinRTTUs:        70_000,
				RTOUs:           240_000,
				Unacked:         5,
				BytesAcked:      n * 60_000,
				DataSegsOut:     uint32(n * 120),
				DeliveryRateBps: 30_000_000,
			}, nil
		}
		switch pid {
		case 1:
			if ph == 2 {
				// Path 1 suddenly recovers cleanly -> anti-flapping hold MUST prevent immediate ping-pong!
				return TCPSample{
					At:              time.Now(),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          40_000,
					RTTVarUs:        3_000,
					MinRTTUs:        40_000,
					RTOUs:           200_000,
					Unacked:         3,
					BytesAcked:      n * 80_000,
					DataSegsOut:     uint32(n * 150),
					TotalRetrans:    0,
					DeliveryRateBps: 35_000_000,
				}, nil
			}
			// Path 1 (Relay-A): stays Verified yet soft-degrades (3.6% retrans, 890 Kbps, inflated RTT).
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          230_000,
				RTTVarUs:        45_000,
				MinRTTUs:        70_000,
				RTOUs:           600_000,
				Unacked:         20,
				NotsentBytes:    96 * 1024,
				BytesAcked:      n * 2_000,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    uint32(n * 5), // 3.57%
				DeliveryRateBps: 890_000,
			}, nil
		case 2:
			// Path 2 (Relay-B Hot Standby): ALSO degraded (4.2% retrans, 220 Kbps, 290ms SRTT).
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          290_000,
				RTTVarUs:        50_000,
				MinRTTUs:        90_000,
				RTOUs:           700_000,
				Unacked:         12,
				NotsentBytes:    64 * 1024,
				BytesAcked:      n * 500,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    uint32(n * 6), // 4.28%
				DeliveryRateBps: 220_000,
			}, nil
		case 3:
			// Path 3 (Cold Standby 1): also degraded so engine must advance past it to Path 4.
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          310_000,
				RTTVarUs:        55_000,
				MinRTTUs:        95_000,
				RTOUs:           750_000,
				Unacked:         10,
				NotsentBytes:    64 * 1024,
				BytesAcked:      n * 400,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    uint32(n * 6),
				DeliveryRateBps: 200_000,
			}, nil
		default:
			// Path 4 (Direct-Exit Cold Standby): healthy (0.005% retrans, 73ms RTT, 31.5 Mbps).
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          73_000,
				RTTVarUs:        4_000,
				MinRTTUs:        72_000,
				RTOUs:           240_000,
				Unacked:         4,
				BytesAcked:      n * 80_000,
				DataSegsOut:     uint32(n * 20_000),
				TotalRetrans:    uint32(n * 1), // 0.005%
				DeliveryRateBps: 31_500_000,
			}, nil
		}
	}

	l := &fourLink{release: make(chan struct{}), guard: NewFallbackGuard(FallbackGuardConfig{})}
	var err error
	l.srv, err = NewEngine(s, NewPipeTun("exit-g5", 1380, 32), EngineDeps{ServerTransport: l})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.srv.peerTable.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer l.srv.peerTable.CloseAll()

	wrappedTr := &funcClientTransport{
		dialFn: func(dCtx context.Context, entry EntryConfig) (TransportConn, error) {
			tc, err := l.Dial(dCtx, entry)
			if err != nil {
				return nil, err
			}
			pathMu.Lock()
			connPath[tc.RawConn()] = entry.PathID
			pathMu.Unlock()
			return tc, nil
		},
	}

	e, err := NewEngine(c, NewPipeTun("cli-g5", 1380, 32), EngineDeps{
		ClientTransport: wrappedTr,
		ReadTCPSample:   readSample,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	phaseWait(t, func() bool {
		return e.ActiveLaneCount() == 4 && l.srv.ActiveLaneCount() == 4 && e.PathState().ActivePathID == 1
	})
	if e.Snapshot().EntrySwitches != 0 {
		t.Fatalf("expected EntrySwitches == 0 after initial Path 1 convergence, got %d", e.Snapshot().EntrySwitches)
	}

	// Inject Grey Failure on Path 1 (including 2 per-path blackhole events while Path 1 stays Verified!).
	e.pathQuality.SetReferenceRate(1, 30_000_000)
	now := time.Now()
	e.pathQuality.RecordBlackhole(1, now)
	e.pathQuality.RecordBlackhole(1, now)
	phase.Store(1)

	// Confirm Path 1 enters PathSoftDegraded while its Express lane remains Verified.
	phaseWait(t, func() bool {
		q1, ok := e.pathQuality.Snapshot(1)
		return ok && q1.State == PathSoftDegraded
	})
	if e.lanes[0].usable() == nil {
		t.Fatal("Path 1 Express lane unexpectedly dropped; Grey Failure requires Path 1 to stay Verified")
	}

	// Wait for promotion to Path 4 (skipping degraded Path 2 and degraded Path 3) via CtrlPathState SET/ACK.
	promoteDeadline := time.Now().Add(4 * time.Second)
	for {
		a := e.PathState()
		b := l.srv.peerTable.ActiveByID("peer-alpha").PathState()
		if a.ActivePathID == 2 || b.ActivePathID == 2 {
			t.Fatalf("wrongly promoted degraded Hot Standby Path 2! cli=%+v srv=%+v", a, b)
		}
		if a.Pending == nil && a.ActivePathID == 4 && b.ActivePathID == 4 && a.CommittedGen == b.CommittedGen && e.lanes[8].usable() != nil {
			break
		}
		if time.Now().After(promoteDeadline) {
			q1, _ := e.pathQuality.Snapshot(1)
			q2, _ := e.pathQuality.Snapshot(2)
			q3, _ := e.pathQuality.Snapshot(3)
			q4, _ := e.pathQuality.Snapshot(4)
			t.Fatalf("did not promote to Path 4:\ncli=%+v srv=%+v sets=%v\nq1=%+v\nq2=%+v\nq3=%+v\nq4=%+v",
				a, b, []int32{l.sets[1].Load(), l.sets[2].Load(), l.sets[3].Load(), l.sets[4].Load()}, q1, q2, q3, q4)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if l.sets[4].Load() < 1 {
		t.Fatalf("expected CtrlPathState SET on Path 4, got sets[4]=%d", l.sets[4].Load())
	}
	switchesAfterPromote := e.Snapshot().EntrySwitches
	if switchesAfterPromote < 1 {
		t.Fatalf("expected EntrySwitches >= 1 after promoting Path 4, got %d", switchesAfterPromote)
	}
	exchangeFour(t, e, l)

	// Anti-flapping check: immediately heal Path 1 to pristine metrics while idle;
	// SoftSwitchHold (1.2s) + RecoveryStableWindow (2.5s) MUST prevent ping-pong!
	phase.Store(2)
	time.Sleep(600 * time.Millisecond)
	aHold := e.PathState()
	bHold := l.srv.peerTable.ActiveByID("peer-alpha").PathState()
	if aHold.ActivePathID != 4 || bHold.ActivePathID != 4 || e.Snapshot().EntrySwitches != switchesAfterPromote {
		t.Fatalf("anti-flapping violated! ping-ponged back during hold window: cli=%+v srv=%+v switches=%d->%d",
			aHold, bHold, switchesAfterPromote, e.Snapshot().EntrySwitches)
	}
	if e.pathQuality.CanFailback(4, 1, time.Now()) {
		t.Fatal("CanFailback(4, 1) returned true inside SoftSwitchHold / RecoveryStableWindow")
	}
}

type v13P1ServerTransport struct {
	peerID string
	onConn func(c *v13P1ServerWireConn)
}

func (t *v13P1ServerTransport) Name() string { return TransportLowEntropy }
func (t *v13P1ServerTransport) Close() error { return nil }
func (t *v13P1ServerTransport) Handshake(ctx context.Context, rawConn net.Conn) (TransportConn, error) {
	inner := &memServerBlockConn{
		memBlockConn: memBlockConn{Conn: rawConn, peerID: t.peerID, side: "server", laneID: -1},
	}
	wc := &v13P1ServerWireConn{memServerBlockConn: inner}
	if t.onConn != nil {
		t.onConn(wc)
	}
	return wc, nil
}

type v13P1ServerWireConn struct {
	*memServerBlockConn
	mu           sync.Mutex
	onWriteBlock func(laneID int, block []byte) (delay time.Duration, drop bool)
}

func (c *v13P1ServerWireConn) WriteBlock(block []byte) (int, error) {
	c.memServerBlockConn.mu.Lock()
	lid := c.memServerBlockConn.laneID
	c.memServerBlockConn.mu.Unlock()
	c.mu.Lock()
	hook := c.onWriteBlock
	c.mu.Unlock()
	if hook != nil {
		delay, drop := hook(lid, block)
		if delay > 0 {
			time.Sleep(delay)
		}
		if drop {
			return len(block), nil
		}
	}
	return c.memServerBlockConn.WriteBlock(block)
}
