package directl3

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestV13ConfigJSONRoundTripAndDefaults(t *testing.T) {
	// 1. DefaultConfig includes safe Phase 1 defaults without breaking legacy v1.2 behavior.
	def := DefaultConfig()
	if !def.TCPMetrics.Enabled {
		t.Fatal("DefaultConfig.TCPMetrics.Enabled = false, want true")
	}
	if !def.FlowSchedule.Migration || def.FlowSchedule.Mode != "adaptive" {
		t.Fatalf("unexpected DefaultConfig.FlowSchedule: %+v", def.FlowSchedule)
	}
	if !def.DynamicNotsentLowat {
		t.Fatal("DefaultConfig.DynamicNotsentLowat = false, want true")
	}
	if def.TFC.MSSAlignment != MSSAlignmentPreserveIP || !def.TFC.AdaptiveGapChaff {
		t.Fatalf("unexpected DefaultConfig.TFC v1.3 fields: %+v", def.TFC)
	}
	if def.Health.DataWriteTimeout != 8*time.Second || def.Health.ControlWriteTimeout != 5*time.Second {
		t.Fatalf("unexpected DefaultConfig.Health write timeouts: data=%v ctrl=%v",
			def.Health.DataWriteTimeout, def.Health.ControlWriteTimeout)
	}
	if def.EntryFailover.AdaptivePrimary {
		t.Fatal("DefaultConfig.EntryFailover.AdaptivePrimary should default to false for v1.2 compat")
	}

	// 2. Full Phase 1 JSON parsing overlaid onto DefaultConfig.
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	rawJSON := `{
		"mode": "client",
		"transport": "lowentropy",
		"peer_id": "peer-v13",
		"token_hex": "` + kg.TokenHex + `",
		"reality_short_id": "` + kg.ShortIDHex + `",
		"server": "127.0.0.1:443",
		"dynamic_notsent_lowat": true,
		"tcp_metrics": {
			"enabled": true,
			"active_interval": "200ms",
			"suspect_interval": "80ms",
			"idle_interval": "1500ms"
		},
		"tfc": {
			"profile": "stealth-bucket",
			"max_block": 1424,
			"buckets": [256, 512, 1024, 1424],
			"mss_alignment": "unified-mtu",
			"adaptive_gap_chaff": false,
			"bulk_expansion_target": 1.15
		},
		"flow_schedule": {
			"mode": "adaptive",
			"migration": true,
			"stall_min": "300ms",
			"migration_gain_ms": 30,
			"migration_gain_ratio": 1.4
		},
		"health": {
			"adaptive_pong_timeout": true,
			"pong_timeout_min": "1.5s",
			"pong_timeout_max": "5s",
			"data_write_timeout": "9s",
			"control_write_timeout": "4s",
			"no_progress_timeout": "6s",
			"soft_replace_after": "2s"
		},
		"entry_failover": {
			"adaptive_primary": true,
			"soft_degrade_window": "5s",
			"quality_window": "10s",
			"promotion_gain_ratio": 1.25,
			"promotion_gain_ms": 35,
			"soft_switch_hold": "25s"
		}
	}`

	cfg := DefaultConfig()
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		t.Fatalf("Unmarshal v1.3 JSON: %v", err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate: %v", err)
	}
	if cfg.TCPMetrics.ActiveInterval.Duration() != 200*time.Millisecond || cfg.TCPMetrics.SuspectInterval.Duration() != 80*time.Millisecond {
		t.Fatalf("TCPMetrics mismatch: %+v", cfg.TCPMetrics)
	}
	if cfg.TFC.MSSAlignment != MSSAlignmentUnifiedMTU || cfg.TFC.AdaptiveGapChaff || cfg.TFC.BulkExpansionTarget != 1.15 {
		t.Fatalf("TFC mismatch: %+v", cfg.TFC)
	}
	if !cfg.FlowSchedule.Migration || cfg.FlowSchedule.StallMin.Duration() != 300*time.Millisecond || cfg.FlowSchedule.MigrationGainMs != 30 || cfg.FlowSchedule.MigrationGainRatio != 1.4 {
		t.Fatalf("FlowSchedule mismatch: %+v", cfg.FlowSchedule)
	}
	if !cfg.Health.AdaptivePongTimeout || cfg.Health.DataWriteTimeout != 9*time.Second || cfg.Health.ControlWriteTimeout != 4*time.Second {
		t.Fatalf("Health mismatch: %+v", cfg.Health)
	}
	if !cfg.EntryFailover.AdaptivePrimary || cfg.EntryFailover.SoftDegradeWindow.Duration() != 5*time.Second ||
		cfg.EntryFailover.QualityWindow.Duration() != 10*time.Second || cfg.EntryFailover.PromotionGainMs != 35 ||
		cfg.EntryFailover.SoftSwitchHold.Duration() != 25*time.Second {
		t.Fatalf("EntryFailover mismatch: %+v", cfg.EntryFailover)
	}

	// 3. Invalid Phase 1 values rejected.
	bad := cfg
	bad.TFC.MSSAlignment = "invalid-mode"
	if err := bad.NormalizeAndValidate(); err == nil {
		t.Fatal("expected error for invalid mss_alignment")
	}
	bad2 := cfg
	bad2.FlowSchedule.Mode = "bogus"
	if err := bad2.NormalizeAndValidate(); err == nil {
		t.Fatal("expected error for invalid flow_schedule.mode")
	}
}

func TestV13TCPInfoTelemetryMSSBudgetAndLowatIntegration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}

	var (
		sampleMu sync.Mutex
		connLane = make(map[string]int) // localAddr or remoteAddr -> laneID
		seqStep  atomic.Uint64
	)

	makeSampler := func() func(net.Conn) (TCPSample, error) {
		return func(c net.Conn) (TCPSample, error) {
			if c == nil || c.LocalAddr() == nil || c.RemoteAddr() == nil {
				return TCPSample{}, ErrTCPInfoUnavailable
			}
			sampleMu.Lock()
			laneID, ok := connLane[c.LocalAddr().String()]
			if !ok {
				laneID, ok = connLane[c.RemoteAddr().String()]
			}
			sampleMu.Unlock()
			if !ok {
				return TCPSample{}, ErrTCPInfoUnavailable
			}
			step := seqStep.Add(1)
			s := TCPSample{
				At:            time.Now(),
				Valid:         true,
				MSS:           1368,
				SRTTUs:        80_000,
				RTTVarUs:      8_000,
				MinRTTUs:      75_000,
				RTOUs:         280_000,
				Unacked:       10,
				BytesAcked:    step * 50_000,
				BytesReceived: step * 10_000,
				DataSegsOut:   uint32(step * 120),
			}
			if laneID == 1 {
				// Degraded bulk lane: 3.6% retrans, cwnd=22, 890 Kbps, 96 KiB notsent.
				s.SndCwnd = 22
				s.NotsentBytes = 96 * 1024
				s.TotalRetrans = uint32(step * 4)
				s.DeliveryRateBps = 890_000
				s.BytesAcked = step * 5_000
			} else {
				// Healthy bulk/express lane: 0% retrans, 31.5 Mbps.
				s.SndCwnd = 120
				s.NotsentBytes = 4096
				s.DeliveryRateBps = 31_500_000
			}
			return s, nil
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
	srvCfg.TFC.DisableGapChaff = true
	srvCfg.TFC.MSSAlignment = MSSAlignmentPreserveIP
	srvCfg.TCPMetrics.ActiveInterval = Duration(25 * time.Millisecond)
	srvCfg.TCPMetrics.SuspectInterval = Duration(20 * time.Millisecond)
	srvCfg.TCPMetrics.IdleInterval = Duration(25 * time.Millisecond)
	srvCfg.Peers = []PeerConfig{{ID: "peer-m", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
	srvCfg.StatsInterval = 0

	srvTun := NewPipeTun("srv-m", 1380, 64)
	srv, err := NewEngine(srvCfg, srvTun, EngineDeps{
		ServerTransport: &memTestServerTransport{peerID: "peer-m"},
		ReadTCPSample:   makeSampler(),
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
			var d net.Dialer
			raw, err := d.DialContext(dCtx, "tcp", entry.Addr)
			if err != nil {
				return nil, err
			}
			return &memBlockConn{
				Conn:   raw,
				peerID: "peer-m",
				laneID: -1,
				onTx: func(_ string, laneID int, _ []byte) {
					if laneID >= 0 {
						sampleMu.Lock()
						connLane[raw.LocalAddr().String()] = laneID
						sampleMu.Unlock()
					}
				},
			}, nil
		},
	}

	cliCfg := DefaultConfig()
	cliCfg.Mode = ModeClient
	cliCfg.Transport = TransportRealityStd
	cliCfg.PeerID = "peer-m"
	cliCfg.TokenHex = kg.TokenHex
	cliCfg.RealityPublicKey = kg.PublicKeyHex
	cliCfg.RealityShortID = kg.ShortIDHex
	cliCfg.RealityServerName = "example.com"
	cliCfg.Server = ln.Addr().String()
	cliCfg.Lanes = 3
	cliCfg.TFC.Profile = TFCProfileStealthBucket
	cliCfg.TFC.DisableGapChaff = true
	cliCfg.TFC.MSSAlignment = MSSAlignmentPreserveIP
	cliCfg.TCPMetrics.ActiveInterval = Duration(25 * time.Millisecond)
	cliCfg.TCPMetrics.SuspectInterval = Duration(20 * time.Millisecond)
	cliCfg.TCPMetrics.IdleInterval = Duration(25 * time.Millisecond)
	cliCfg.Lifecycle.LazyDialMin = time.Millisecond
	cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
	cliCfg.StatsInterval = 0

	cliTun := NewPipeTun("cli-m", 1380, 64)
	cli, err := NewEngine(cliCfg, cliTun, EngineDeps{
		ClientTransport: cliTr,
		ReadTCPSample:   makeSampler(),
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- cli.Run(ctx) }()
	defer func() {
		cancel()
		<-runDone
	}()

	phaseWait(t, func() bool {
		return cli.ActiveLaneCount() == 3 && srv.ActiveLaneCount() == 3
	})

	// Wait for 2 confirming MSS=1368 samples on both client and server to tighten AlignedCap to 1344 while preserving LegacyCap=1424.
	phaseWait(t, func() bool {
		cb := cli.lanes[1].shaper.DynamicBudget()
		pc := srv.peerTable.ActiveByID("peer-m")
		if pc == nil {
			return false
		}
		sb := pc.lanes[1].shaper.DynamicBudget()
		sn := cli.Snapshot()
		return cb.AlignedCap == 1344 && cb.LegacyCap == 1424 &&
			sb.AlignedCap == 1344 && sb.LegacyCap == 1424 &&
			len(sn.Lanes) == 3 && sn.Lanes[1].TCPInfoValid && sn.Lanes[1].OuterMSS == 1368 &&
			sn.Lanes[1].ConnInstanceID > 0 && sn.Lanes[1].RetransRatio > 0.02
	})

	// Verify DynamicNotsentLowat adjusted Bulk lane 1 (890 Kbps -> 8 KiB) while Express lane 0 stayed untouched.
	lc1 := cli.lanes[1].active.Load()
	if got := lc1.currentLowat.Load(); got != MinDynamicNotsentLowatBytes {
		t.Fatalf("bulk lane 1 dynamic lowat = %d, want %d (8 KiB)", got, MinDynamicNotsentLowatBytes)
	}
	lc0 := cli.lanes[0].active.Load()
	if lc0.lastLowatAt.Load() != 0 {
		t.Fatalf("express lane 0 should never be dynamically lowat-updated")
	}

	// Send one 1380B full IP packet (preserved intact in 1424B) and one 1200B IP packet (aligned to 1344B).
	p1380 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 40001, 8080, make([]byte, 1380-28))
	p1200 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 40002, 8080, make([]byte, 1200-28))
	cli.RouteOutboundPacket(p1380)
	cli.RouteOutboundPacket(p1200)

	received := 0
	deadline := time.After(2 * time.Second)
	for received < 2 {
		select {
		case got := <-srvTun.OutChan():
			if !bytes.Equal(got, p1380) && !bytes.Equal(got, p1200) {
				t.Fatalf("unexpected payload len=%d", len(got))
			}
			received++
		case <-deadline:
			cs := cli.Snapshot()
			ss := srv.Snapshot()
			t.Fatalf("timed out waiting for packets (received=%d)\ncli=%s lanes=%+v\nsrv=%s peers=%+v",
				received, cs.FormatLine(), cs.Lanes, ss.FormatLine(), ss.Peers)
		}
	}

	sn := cli.Snapshot()
	if sn.OversizePreservedBlocks < 1 || sn.AlignedBlocks < 1 || sn.FragmentedIPPackets != 0 {
		t.Fatalf("expected preserve-ip dual-cap accounting (oversize>=1 aligned>=1 frags=0), got oversize=%d aligned=%d frags=%d",
			sn.OversizePreservedBlocks, sn.AlignedBlocks, sn.FragmentedIPPackets)
	}
}

func TestV13SeparatedWriteDeadlinesAndErrorAttribution(t *testing.T) {
	// 1. Default config MUST NOT use 2.5s PongTimeout for data or control writes.
	defH := DefaultHealthConfig()
	if got := effectiveWriteTimeout(defH, false); got != 8*time.Second {
		t.Fatalf("default data write timeout = %v, want 8s", got)
	}
	if got := effectiveWriteTimeout(defH, true); got != 5*time.Second {
		t.Fatalf("default control write timeout = %v, want 5s", got)
	}

	// 2. Explicit separated timeouts: PongTimeout=2.5s, DataWriteTimeout=320ms, ControlWriteTimeout=150ms.
	cfg := DefaultConfig()
	cfg.Lanes = 1
	cfg.TFC.Profile = TFCProfilePerf
	cfg.Health.PongTimeout = 2500 * time.Millisecond
	cfg.Health.DataWriteTimeout = 320 * time.Millisecond
	cfg.Health.ControlWriteTimeout = 150 * time.Millisecond

	pc := phasePeer(t, cfg)
	a, b := phasePipe(t)
	lc, slot, err := pc.AttachLane(0, 1, a)
	if err != nil {
		t.Fatal(err)
	}
	answerPhasePing(t, pc, lc, b, time.Second)

	t0 := time.Now()
	pc.RouteOutboundPacket(buildIPv4ICMP([4]byte{1, 2, 3, 4}, pc.AssignedIP, make([]byte, 200)))
	var prefix [1]byte
	if _, err := b.Read(prefix[:]); err != nil {
		t.Fatal(err)
	}

	// While blocked, live currentWriteAge should be non-zero and visible in snapshot.
	time.Sleep(40 * time.Millisecond)
	if inFlight, age := lc.currentWriteAge(time.Now()); !inFlight || age < 30*time.Millisecond {
		t.Fatalf("expected live writeStartedAt while blocked, got inFlight=%v age=%v", inFlight, age)
	}

	// Wait for DataWriteTimeout (320ms) to trigger well before PongTimeout (2.5s).
	phaseWait(t, func() bool {
		return slot.active.Load() == nil && pc.engine.stats.WriteTimeouts.Load() >= 1 && pc.engine.stats.FramingErrors.Load() >= 1
	})
	elapsed := time.Since(t0)
	if elapsed < 250*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("data write timeout elapsed = %v, want ~320ms (separated from 2.5s PongTimeout)", elapsed)
	}
	sn := pc.engine.Snapshot()
	if sn.WriteTimeouts < 1 || sn.FramingErrorReasons[FramingErrorReasonTimeout] < 1 {
		t.Fatalf("expected WriteTimeouts>=1 and FramingErrorReasons[timeout]>=1, got %+v", sn)
	}
}

func TestV13AntiFalseBlackholeAndSoftReplaceMBB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}

	var (
		dropPong  [3]atomic.Bool
		ackedTick atomic.Uint64
	)

	readSample := func(c net.Conn) (TCPSample, error) {
		if c == nil {
			return TCPSample{}, ErrTCPInfoUnavailable
		}
		step := ackedTick.Add(1)
		return TCPSample{
			At:              time.Now(),
			Valid:           true,
			MSS:             1368,
			SRTTUs:          40_000,
			RTTVarUs:        5_000,
			MinRTTUs:        35_000,
			RTOUs:           200_000,
			Unacked:         5,
			BytesAcked:      step * 16_384, // Advancing every sample!
			DataSegsOut:     uint32(step * 20),
			DeliveryRateBps: 10_000_000,
		}, nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srvCfg := DefaultConfig()
	srvCfg.Mode = ModeServer
	srvCfg.Transport = TransportLowEntropy
	srvCfg.ListenAddrs = []string{ln.Addr().String()}
	srvCfg.Lanes = 2
	srvCfg.TFC.Profile = TFCProfilePerf
	srvCfg.Health.AdaptivePongTimeout = true
	srvCfg.Health.TxSilenceProbe = 150 * time.Millisecond
	srvCfg.Health.PongTimeout = 200 * time.Millisecond
	srvCfg.Health.PongTimeoutMin = 150 * time.Millisecond
	srvCfg.Health.PongTimeoutMax = 250 * time.Millisecond
	srvCfg.Health.NoProgressTimeout = 5 * time.Second
	srvCfg.Peers = []PeerConfig{{ID: "peer-sr", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
	srvCfg.StatsInterval = 0

	srvTun := NewPipeTun("srv-sr", 1380, 256)
	srv, err := NewEngine(srvCfg, srvTun, EngineDeps{
		ServerTransport: &pongDropServerTransport{peerID: "peer-sr", laneDrop: &dropPong},
		ReadTCPSample:   readSample,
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

	cliTr := &memTestClientTransport{peerID: "peer-sr"}

	cliCfg := DefaultConfig()
	cliCfg.Mode = ModeClient
	cliCfg.Transport = TransportLowEntropy
	cliCfg.PeerID = "peer-sr"
	cliCfg.TokenHex = kg.TokenHex
	cliCfg.RealityShortID = kg.ShortIDHex
	cliCfg.Server = ln.Addr().String()
	cliCfg.Lanes = 2
	cliCfg.TFC.Profile = TFCProfilePerf
	cliCfg.Health = srvCfg.Health
	cliCfg.TCPMetrics.ActiveInterval = Duration(30 * time.Millisecond)
	cliCfg.TCPMetrics.SuspectInterval = Duration(25 * time.Millisecond)
	cliCfg.TCPMetrics.IdleInterval = Duration(30 * time.Millisecond)
	cliCfg.Lifecycle.LazyDialMin = time.Millisecond
	cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
	cliCfg.StatsInterval = 0

	cli, err := NewEngine(cliCfg, NewPipeTun("cli-sr", 1380, 64), EngineDeps{
		ClientTransport: cliTr,
		ReadTCPSample:   readSample,
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- cli.Run(ctx) }()
	defer func() {
		cancel()
		<-runDone
	}()

	phaseWait(t, func() bool {
		return cli.ActiveLaneCount() == 2 && srv.ActiveLaneCount() == 2 &&
			cli.lanes[1].active.Load().latestMetrics() != nil
	})
	origInstID := cli.lanes[1].active.Load().connInstanceID

	// Drop Pongs on Lane 1 while TCP ACK progress continues advancing and data is sent.
	dropPong[1].Store(true)
	stopTx := make(chan struct{})
	go func() {
		tk := time.NewTicker(40 * time.Millisecond)
		defer tk.Stop()
		pkt := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 50000, 9000, make([]byte, 400))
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

	// Expect SoftReplace MBB to swap Lane 1 to a new connInstanceID with 0 false blackholes!
	phaseWait(t, func() bool {
		cur := cli.lanes[1].active.Load()
		return cli.stats.SoftReplacements.Load() >= 1 && cur != nil && cur.connInstanceID != origInstID
	})
	dropPong[1].Store(false)

	sn := cli.Snapshot()
	if sn.BlackholeDetections != 0 {
		t.Fatalf("expected 0 false blackhole kills while TCP ACKs advanced, got %d", sn.BlackholeDetections)
	}
	if sn.SoftReplacements < 1 || sn.ReconnectReasons[ReconnectReasonSoftReplace] < 1 {
		t.Fatalf("expected SoftReplacements>=1 and ReconnectReasons[soft_replace]>=1, got %+v", sn)
	}
}

func TestV13SamePathFlowletAndStallMigration(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 3 // Lane 0 Express, Lane 1 Bulk A, Lane 2 Bulk B
	cfg.TFC.Profile = TFCProfilePerf
	cfg.FlowSchedule.Migration = true

	lanes := phaseSlots(t, cfg)
	e := &Engine{
		cfg:        cfg,
		sessionID:  1,
		lanes:      lanes,
		stats:      NewStats(),
		flowPin:    NewFlowCoherencyTable(DefaultHandshakeCoherentBytes, DefaultHandshakeCoherentTTL),
		flowSched:  NewFlowMigrationEvaluator(cfg.FlowSchedule.ToFlowScheduleConfig()),
		dupTracker: NewDupACKTracker(DefaultDupACKTrackerCapacity),
	}
	for i, s := range lanes {
		s.client = e
		s.mu = &e.pathMu
		s.sendPath = &e.sendPath
		lc := newLaneConn(s, "peer", 1, "", nil, false, RollTarget{})
		lc.ready.Store(uint32(Verified))
		s.active.Store(lc)
		s.health.mu.Lock()
		s.health.state = LaneHealthy
		s.health.hasRTT = true
		s.health.ewmaRTT = 40 * time.Millisecond
		s.health.mu.Unlock()
		_ = i
	}

	now := time.Now()
	srcIP := [4]byte{10, 0, 0, 2}
	dstIP := [4]byte{203, 0, 113, 10}
	dataPkt := func(seq uint32) []byte {
		return buildIPv4TCP(srcIP, dstIP, 45000, 443, seq, TCPFlagACK, 0, make([]byte, 1000))
	}

	// Pin flow to Bulk Lane 1 during handshake (< 24 KiB) by degrading Lane 2 briefly.
	lanes[2].health.mu.Lock()
	lanes[2].health.state = LaneDegraded
	lanes[2].health.mu.Unlock()

	e.RouteOutboundPacket(dataPkt(1))
	if len(lanes[1].sendCh) != 1 {
		t.Fatalf("expected handshake flow to pin onto Bulk Lane 1, got l1=%d l2=%d", len(lanes[1].sendCh), len(lanes[2].sendCh))
	}
	(<-lanes[1].sendCh).release()

	// Restore Lane 2 healthy & fast (31.5 Mbps), stall Lane 1 (0.89 Mbps, 3.6% retrans, 96 KiB notsent, 400ms ACK stall).
	lanes[2].health.mu.Lock()
	lanes[2].health.state = LaneHealthy
	lanes[2].health.mu.Unlock()

	m1 := LaneMetrics{
		ConnInstanceID:   lanes[1].active.Load().connInstanceID,
		Sample:           TCPSample{At: now, Valid: true, SRTTUs: 80_000, RTTVarUs: 10_000, NotsentBytes: 96 * 1024, DeliveryRateBps: 890_000},
		EffectiveRateBps: 890_000,
		RetransRatio:     0.036,
		TxOutstanding:    true,
		AckStallAge:      400 * time.Millisecond,
		Stalled:          true,
		Congested:        true,
	}
	m2 := LaneMetrics{
		ConnInstanceID:   lanes[2].active.Load().connInstanceID,
		Sample:           TCPSample{At: now, Valid: true, SRTTUs: 40_000, RTTVarUs: 4_000, NotsentBytes: 2048, DeliveryRateBps: 31_500_000},
		EffectiveRateBps: 31_500_000,
		RetransRatio:     0.0,
		TxProgress:       true,
	}
	lanes[1].active.Load().metrics.Store(&m1)
	lanes[2].active.Load().metrics.Store(&m2)

	// Part A: Still within 24 KiB handshake coherency -> MUST NOT migrate!
	for i := uint32(2); i <= 10; i++ {
		e.RouteOutboundPacket(dataPkt(i))
		if len(lanes[1].sendCh) != 1 || len(lanes[2].sendCh) != 0 {
			t.Fatalf("pkt %d migrated during 24 KiB handshake! l1=%d l2=%d", i, len(lanes[1].sendCh), len(lanes[2].sendCh))
		}
		(<-lanes[1].sendCh).release()
	}
	if e.stats.FlowMigrations.Load() != 0 {
		t.Fatalf("FlowMigrations = %d during handshake, want 0", e.stats.FlowMigrations.Load())
	}

	// Graduate the flow (>= 24 KiB).
	for i := uint32(11); i <= 26; i++ {
		e.RouteOutboundPacket(dataPkt(i))
		for _, s := range lanes {
			s.discardQueued()
		}
		if e.stats.FlowMigrations.Load() > 0 {
			break
		}
	}

	// Part B: Verify Emergency Stall migration moved graduated flow from stalled Lane 1 to healthy Lane 2!
	if e.stats.FlowMigrations.Load() < 1 || e.stats.EmergencyMigrations.Load() < 1 {
		t.Fatalf("expected graduated flow emergency migration, got migrations=%d emergency=%d",
			e.stats.FlowMigrations.Load(), e.stats.EmergencyMigrations.Load())
	}
	for _, s := range lanes {
		s.discardQueued()
	}
	e.RouteOutboundPacket(dataPkt(100))
	if len(lanes[2].sendCh) != 1 || len(lanes[1].sendCh) != 0 {
		t.Fatalf("migrated flow did not route to Lane 2: l1=%d l2=%d", len(lanes[1].sendCh), len(lanes[2].sendCh))
	}
	(<-lanes[2].sendCh).release()

	// Part C: Open AGGFRAG fragment chain on current lane MUST block migration!
	lanes[2].txFragMu.Lock()
	lanes[2].txFragConn = lanes[2].active.Load()
	lanes[2].txFragMu.Unlock()
	// Swap metrics so Lane 2 is stalled and Lane 1 is healthy.
	lanes[2].active.Load().metrics.Store(&m1)
	lanes[1].active.Load().metrics.Store(&m2)
	beforeMig := e.stats.FlowMigrations.Load()
	e.RouteOutboundPacket(dataPkt(101))
	if e.stats.FlowMigrations.Load() != beforeMig || len(lanes[2].sendCh) != 1 {
		t.Fatalf("migration split an open AGGFRAG fragment chain! mig=%d->%d l2=%d",
			beforeMig, e.stats.FlowMigrations.Load(), len(lanes[2].sendCh))
	}
	lanes[2].txFragMu.Lock()
	lanes[2].txFragConn = nil
	lanes[2].txFragMu.Unlock()
	lanes[2].discardQueued()

	// RouteView.WithBulkFilter excludes stalled Lane 2 for brand-new flows.
	e.pathMu.Lock()
	v := e.viewLocked()
	e.pathMu.Unlock()
	if len(v.PreferredBulk) != 1 || v.PreferredBulk[0].id != 1 {
		t.Fatalf("WithBulkFilter PreferredBulk = %v, want [lane 1]", v.PreferredBulk)
	}

	// Verify MigrationEmergencySevereETA survives 1-packet dequeue ripples on a
	// saturated slow lane (instead of resetting its 1s sustain timer on every dequeue).
	ev := NewFlowMigrationEvaluator(DefaultFlowScheduleConfig())
	k := FlowKey{SrcIP: srcIP, DstIP: dstIP, SrcPort: 46000, DstPort: 443, Proto: ProtoTCP}
	t0 := time.Unix(1_700_000_000, 0)
	in := FlowMigrationInput{
		Key:           k,
		PathID:        1,
		Generation:    1,
		Graduated:     true,
		CurrentLaneID: 1,
		LastDataTx:    t0,
		LastMigration: t0, // Normal migration blocked by cooldown
		PacketBytes:   1040,
	}
	slow := LaneScheduleSample{
		LaneID:              1,
		PathID:              1,
		Generation:          1,
		SRTT:                120 * time.Millisecond,
		RTTVar:              20 * time.Millisecond,
		PendingPayloadBytes: 32 * 1024,
		NotsentBytes:        96 * 1024,
		EffectiveRateBps:    890_000,
		RetransRatio:        0.036,
		Healthy:             true,
		HasInflightOrQueued: true,
	}
	fast := LaneScheduleSample{
		LaneID:           2,
		PathID:           1,
		Generation:       1,
		SRTT:             45 * time.Millisecond,
		RTTVar:           4 * time.Millisecond,
		NotsentBytes:     2048,
		EffectiveRateBps: 31_500_000,
		Healthy:          true,
	}
	var migrated MigrationReason
	for step := 0; step <= 12; step++ {
		at := t0.Add(time.Duration(step) * 100 * time.Millisecond)
		// Oscillate backlog by 1 packet (1040 B) every tick to mimic dequeue ripples on a full 32 KiB queue.
		if step%2 == 1 {
			slow.PendingPayloadBytes = 32*1024 - 1040
		} else {
			slow.PendingPayloadBytes = 32 * 1024
		}
		if d := ev.Evaluate(in, []LaneScheduleSample{slow, fast}, at); d.ShouldMigrate {
			migrated = d.Reason
			break
		}
	}
	if migrated != MigrationEmergencySevereETA {
		t.Fatalf("expected MigrationEmergencySevereETA despite 1-packet dequeue ripples, got %v", migrated)
	}
}

func TestV13PriorityACKAdaptiveChaffDRRAndSpoofClassification(t *testing.T) {
	// 1. Server spoof classification preserves strict anti-spoofing rejection.
	cfg := DefaultConfig()
	cfg.Lanes = 2
	cfg.TFC.Profile = TFCProfileStealthBucket
	cfg.TFC.AdaptiveGapChaff = true
	pc := phasePeer(t, cfg)
	a, _ := phasePipe(t)
	lc, _, err := pc.AttachLane(0, 1, a)
	if err != nil {
		t.Fatal(err)
	}

	// Non-IPv4 (IPv6 header)
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60
	pc.ValidateAndDeliverInbound(lc, DecodedItem{SubType: SubIPComplete, Data: ipv6})
	// Invalid IHL: short (< 20B)
	shortV4 := []byte{0x45, 0, 0, 10, 0, 0, 0, 0, 64, 17}
	pc.ValidateAndDeliverInbound(lc, DecodedItem{SubType: SubIPComplete, Data: shortV4})
	// Invalid IHL: ihl=60 > len=20
	badIHL := make([]byte, 20)
	badIHL[0] = 0x4f
	pc.ValidateAndDeliverInbound(lc, DecodedItem{SubType: SubIPComplete, Data: badIHL})
	// Src mismatch (UDP)
	badUDP := buildIPv4UDP([4]byte{192, 168, 1, 50}, [4]byte{8, 8, 8, 8}, 1234, 53, []byte("spoof"))
	pc.ValidateAndDeliverInbound(lc, DecodedItem{SubType: SubIPComplete, Data: badUDP})
	// ICMP src mismatch
	badICMP := buildIPv4ICMP([4]byte{192, 168, 1, 99}, [4]byte{8, 8, 8, 8}, []byte("ping"))
	pc.ValidateAndDeliverInbound(lc, DecodedItem{SubType: SubIPComplete, Data: badICMP})

	if len(pc.engine.tun.(*PipeTun).OutChan()) != 0 {
		t.Fatal("spoofed packet bypassed anti-spoofing filter!")
	}
	psn := pc.Snapshot(time.Now())
	if psn.SpoofDrops != 5 || psn.SpoofNonIPv4 != 1 || psn.SpoofInvalidIHL != 2 || psn.SpoofSrcMismatch != 1 || psn.SpoofICMPSrcMismatch != 1 {
		t.Fatalf("spoof classification mismatch: total=%d nonv4=%d ihl=%d src=%d icmp=%d",
			psn.SpoofDrops, psn.SpoofNonIPv4, psn.SpoofInvalidIHL, psn.SpoofSrcMismatch, psn.SpoofICMPSrcMismatch)
	}

	// 2. Adaptive Gap Chaff pressure callback responds to LaneMetrics.RetransRatio.
	mLoss := LaneMetrics{
		ConnInstanceID: lc.connInstanceID,
		Sample:         TCPSample{At: time.Now(), Valid: true},
		RetransRatio:   0.03,
		Congested:      true,
	}
	lc.metrics.Store(&mLoss)
	state, reason, _ := pc.lanes[0].shaper.sampleChaffState()
	if state != ChaffSuppressed || reason != chaffSuppressLoss {
		t.Fatalf("expected ChaffSuppressed(loss) under 3%% retrans, got state=%v reason=%v", state, reason)
	}

	// 3. Priority ACK routing (ackCh) & handshake-phase ACK lane preservation.
	cfg2 := DefaultConfig()
	cfg2.Lanes = 3
	cfg2.TFC.Profile = TFCProfilePerf
	lanes := phaseSlots(t, cfg2)
	e := &Engine{
		cfg:        cfg2,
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
		c := newLaneConn(s, "p", 1, "", nil, false, RollTarget{})
		c.ready.Store(uint32(Verified))
		s.active.Store(c)
	}
	// Send pure TCP ACK -> routed through ackCh and counted in ACKPriorityPackets.
	ackPkt := buildV13IPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 40000, 443, 10, 500, TCPFlagACK, 32768, nil, nil)
	e.RouteOutboundPacket(ackPkt)
	if e.stats.ACKPriorityPackets.Load() != 1 {
		t.Fatalf("ACKPriorityPackets = %d, want 1", e.stats.ACKPriorityPackets.Load())
	}

	// 4. Separate UniqueIPDrops vs DupCopyDrops on dual-send partial drop.
	// Make lane 0 fastest so copy 0 selects lane 0 (succeeds), while alt lanes 1 & 2
	// are full and drop copy 1 -> DupCopyDrops=1, UniqueIPDrops=0.
	lanes[0].health.mu.Lock()
	lanes[0].health.hasRTT = true
	lanes[0].health.ewmaRTT = 5 * time.Millisecond
	lanes[0].health.mu.Unlock()
	for _, id := range []int{1, 2} {
		lanes[id].health.mu.Lock()
		lanes[id].health.hasRTT = true
		lanes[id].health.ewmaRTT = 80 * time.Millisecond
		lanes[id].health.mu.Unlock()
		for cap(lanes[id].sendCh) > len(lanes[id].sendCh) {
			lanes[id].sendCh <- outboundPacket{subType: SubIPComplete, data: []byte{1}}
		}
	}
	lanes[0].discardQueued()
	syn := buildV13IPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 41111, 443, 1, 0, TCPFlagSYN, 65535, nil, nil)
	e.RouteOutboundPacket(syn)
	if e.stats.DupCopyDrops.Load() != 1 || e.stats.UniqueIPDrops.Load() != 0 {
		t.Fatalf("partial dual drop accounting wrong: dup=%d unique=%d (want dup=1 unique=0)",
			e.stats.DupCopyDrops.Load(), e.stats.UniqueIPDrops.Load())
	}
	for _, s := range lanes {
		s.discardQueued()
	}

	// 5. Non-ECT 64-bucket DRR fairness on a live Bulk lane protects mouse flow from elephant flood.
	lanes[1].writeLoopRunning.Store(true)
	lanes[1].fairQ.UpdateCaps(8*1024, 16) // Small cap to trigger overload
	for i := 0; i < 30; i++ {
		elephant := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 55555, 8000, make([]byte, 1000))
		e.enqueueClientOnSlot(lanes[1], outboundPacket{
			subType:  SubIPComplete,
			data:     elephant,
			flowKey:  FlowKey{SrcIP: [4]byte{10, 0, 0, 2}, DstIP: [4]byte{1, 1, 1, 1}, SrcPort: 55555, DstPort: 8000, Proto: ProtoUDP},
			flowHash: 1111,
		})
	}
	mouse := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 55556, 8000, make([]byte, 300))
	if !e.enqueueClientOnSlot(lanes[1], outboundPacket{
		subType:  SubIPComplete,
		data:     mouse,
		flowKey:  FlowKey{SrcIP: [4]byte{10, 0, 0, 2}, DstIP: [4]byte{1, 1, 1, 1}, SrcPort: 55556, DstPort: 8000, Proto: ProtoUDP},
		flowHash: 2222,
	}) {
		t.Fatal("64-bucket DRR failed to admit mouse flow by evicting elephant tail")
	}
	if e.stats.UniqueIPDrops.Load() == 0 {
		t.Fatal("expected UniqueIPDrops > 0 under elephant overload")
	}
	lanes[1].discardQueued()
}

func TestV13AdaptivePrimaryGreyFailureSkipsDegradedHotStandby(t *testing.T) {
	c, s := fourConfigs(t)
	for _, cfg := range []*Config{&c, &s} {
		cfg.Health.PongTimeout = 120 * time.Millisecond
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
	c.EntryFailover.SoftSwitchHold = Duration(200 * time.Millisecond)
	c.EntryFailover.RecoveryStableWindow = Duration(500 * time.Millisecond)
	c.EntryFailover.StandbyFreshness = Duration(2 * time.Second)
	c.EntryFailover.FailbackCheckInterval = Duration(40 * time.Millisecond)

	var (
		pathMu   sync.Mutex
		connPath = make(map[net.Conn]uint8)
		step     atomic.Uint64
		degrade  atomic.Bool
	)
	readSample := func(conn net.Conn) (TCPSample, error) {
		pathMu.Lock()
		pid, ok := connPath[conn]
		pathMu.Unlock()
		if !ok {
			return TCPSample{}, ErrTCPInfoUnavailable
		}
		n := step.Add(1)
		if !degrade.Load() {
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          45_000,
				RTTVarUs:        4_000,
				MinRTTUs:        42_000,
				RTOUs:           220_000,
				Unacked:         5,
				BytesAcked:      n * 60_000,
				DataSegsOut:     uint32(n * 120),
				DeliveryRateBps: 30_000_000,
			}, nil
		}
		switch pid {
		case 1:
			// Active Path 1 (Relay-A): Grey Failure (3.6% retrans, 240ms SRTT, 890 Kbps, 96 KiB backlog).
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          240_000,
				RTTVarUs:        45_000,
				MinRTTUs:        42_000,
				RTOUs:           600_000,
				Unacked:         20,
				NotsentBytes:    96 * 1024,
				BytesAcked:      n * 2_000,
				DataSegsOut:     uint32(n * 150),
				TotalRetrans:    uint32(n * 6),
				DeliveryRateBps: 890_000,
			}, nil
		case 2:
			// Hot Standby Path 2 (Relay-B): ALSO degraded (4% retrans, 300ms SRTT, 220 Kbps)!
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          300_000,
				RTTVarUs:        50_000,
				MinRTTUs:        90_000,
				RTOUs:           700_000,
				Unacked:         10,
				NotsentBytes:    64 * 1024,
				BytesAcked:      n * 500,
				DataSegsOut:     uint32(n * 150),
				TotalRetrans:    uint32(n * 7),
				DeliveryRateBps: 220_000,
			}, nil
		default:
			// Cold Standby Path 4 (Direct-Exit): clean & fast (45ms SRTT, 0% retrans, 31.5 Mbps).
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          45_000,
				RTTVarUs:        4_000,
				MinRTTUs:        42_000,
				RTOUs:           220_000,
				Unacked:         4,
				BytesAcked:      n * 80_000,
				DataSegsOut:     uint32(n * 150),
				TotalRetrans:    0,
				DeliveryRateBps: 31_500_000,
			}, nil
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &fourLink{release: make(chan struct{}), guard: NewFallbackGuard(FallbackGuardConfig{})}
	var err error
	l.srv, err = NewEngine(s, NewPipeTun("exit", 1380, 16), EngineDeps{ServerTransport: l})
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

	e, err := NewEngine(c, NewPipeTun("client", 1380, 16), EngineDeps{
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

	deadline := time.Now().Add(3 * time.Second)
	for !(e.ActiveLaneCount() == 4 && l.srv.ActiveLaneCount() == 4 && e.PathState().ActivePathID == 1) {
		if time.Now().After(deadline) {
			t.Fatalf("startup did not converge: cliLanes=%d srvLanes=%d path=%+v",
				e.ActiveLaneCount(), l.srv.ActiveLaneCount(), e.PathState())
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Path 3 (Cold 1: SG_Alt) is offline; trigger Grey Failure on Path 1 + degraded Hot Standby Path 2!
	l.down[3].Store(true)
	e.pathQuality.SetReferenceRate(1, 30_000_000)
	degrade.Store(true)

	// End-to-end automatic promotion: client must detect Path 1 PathSoftDegraded,
	// skip degraded Hot Standby Path 2 and down Cold Standby Path 3, warm & verify
	// Cold Standby Path 4 (Direct-Exit), and commit Path 4 via CtrlPathState (0x07) SET/ACK!
	expectDeadline := time.Now().Add(3 * time.Second)
	for {
		a, b := e.PathState(), l.srv.peerTable.ActiveByID("peer-alpha").PathState()
		if a.Pending == nil && a.ActivePathID == 4 && b.ActivePathID == 4 && a.CommittedGen == b.CommittedGen && e.lanes[8].usable() != nil {
			break
		}
		if time.Now().After(expectDeadline) {
			now := time.Now()
			q1, _ := e.pathQuality.Snapshot(1)
			q2, _ := e.pathQuality.Snapshot(2)
			q3, _ := e.pathQuality.Snapshot(3)
			q4, _ := e.pathQuality.Snapshot(4)
			e.pathMu.Lock()
			req, fail := e.warm.requested, e.warm.failed
			e.pathMu.Unlock()
			t.Fatalf("did not promote to Path 4:\npath=%+v srvPath=%+v\nl7=%v l8=%v req=%v fail=%v\nq1=%+v\nq2=%+v\nq3=%+v\nq4=%+v\nnow=%v",
				a, b, e.lanes[7].usable() != nil, e.lanes[8].usable() != nil, req, fail, q1, q2, q3, q4, now)
		}
		time.Sleep(5 * time.Millisecond)
	}
	exchangeFour(t, e, l)

	// Quality-gated failback: while Path 1 is still PathSoftDegraded, CanFailback MUST be false.
	if e.pathQuality.CanFailback(4, 1, time.Now()) {
		t.Fatal("CanFailback returned true while Path 1 is still PathSoftDegraded")
	}
}

type funcClientTransport struct {
	dialFn func(ctx context.Context, entry EntryConfig) (TransportConn, error)
}

func (f *funcClientTransport) Name() string { return TransportLowEntropy }
func (f *funcClientTransport) Close() error { return nil }
func (f *funcClientTransport) Dial(ctx context.Context, entry EntryConfig) (TransportConn, error) {
	return f.dialFn(ctx, entry)
}

type pongDropServerTransport struct {
	peerID   string
	laneDrop *[3]atomic.Bool
}

func (t *pongDropServerTransport) Name() string { return TransportLowEntropy }
func (t *pongDropServerTransport) Close() error { return nil }
func (t *pongDropServerTransport) Handshake(ctx context.Context, rawConn net.Conn) (TransportConn, error) {
	inner := &memServerBlockConn{
		memBlockConn: memBlockConn{Conn: rawConn, peerID: t.peerID, side: "server", laneID: -1},
	}
	return &pongDropTransportConn{memServerBlockConn: inner, laneDrop: t.laneDrop}, nil
}

type pongDropTransportConn struct {
	*memServerBlockConn
	laneDrop *[3]atomic.Bool
}

func (c *pongDropTransportConn) WriteBlock(block []byte) (int, error) {
	c.mu.Lock()
	lid := c.laneID
	c.mu.Unlock()
	if lid >= 0 && lid < len(c.laneDrop) && c.laneDrop[lid].Load() {
		if items, _, err := UnpackRawSubEntries(block); err == nil && len(items) == 1 && items[0].SubType == SubControl {
			if _, _, err := DecodeCtrlPong(items[0].Payload); err == nil {
				return len(block), nil
			}
		}
	}
	return c.memServerBlockConn.WriteBlock(block)
}
