package directl3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func v13TwentySlotConfigs(t *testing.T) (Config, Config) {
	t.Helper()
	return exampleConfigs(t, ".v13-4path-20slot")
}

func TestV13P2ConfigValidationAnd20SlotExamples(t *testing.T) {
	c, s := v13TwentySlotConfigs(t)
	if c.LayoutVersion != LayoutVersionV2 || s.LayoutVersion != LayoutVersionV2 {
		t.Fatalf("expected LayoutVersionV2, got client=%d server=%d", c.LayoutVersion, s.LayoutVersion)
	}
	if c.Lanes != MaxLayoutLanesV13 || s.Lanes != MaxLayoutLanesV13 {
		t.Fatalf("expected 20 lanes, got client=%d server=%d", c.Lanes, s.Lanes)
	}
	if c.layout == nil || s.layout == nil || c.layout.Digest != s.layout.Digest || c.layout.Version != LayoutVersionV2 {
		t.Fatalf("20-slot layout mismatch: client=%+v server=%+v", c.layout, s.layout)
	}
	if !c.LaneScaling.Enabled || c.LaneScaling.ActiveExpress != 1 || c.LaneScaling.ActiveBulk != 4 || c.LaneScaling.HotExpress != 1 {
		t.Fatalf("unexpected lane_scaling: %+v", c.LaneScaling)
	}

	// Server accepts compat_layout_v1 alongside V2 20-slot primary layout.
	sCompat := s
	sCompat.CompatLayoutV1 = v12NineSlotLayout()
	if err := sCompat.NormalizeAndValidate(); err != nil {
		t.Fatalf("server with compat_layout_v1 failed: %v", err)
	}
	if sCompat.compatLayoutV1 == nil || sCompat.compatLayoutV1.Version != LayoutVersionV1 || len(sCompat.compatLayoutV1.Lanes) != 9 {
		t.Fatalf("unexpected compatLayoutV1: %+v", sCompat.compatLayoutV1)
	}
	if sCompat.compatLayoutV1.Digest == sCompat.layout.Digest {
		t.Fatal("V1 and V2 layout digests must never collide")
	}

	// Strict V1 <= 16 enforcement: LayoutVersionV1 with 20 lanes must fail.
	badV1 := c
	badV1.LayoutVersion = LayoutVersionV1
	if err := badV1.NormalizeAndValidate(); err == nil {
		t.Fatal("LayoutVersionV1 unexpectedly accepted 20 lanes")
	}

	// LayoutVersionV2 without path_layout must fail.
	badNoLayout := DefaultConfig()
	badNoLayout.Mode = ModeClient
	badNoLayout.Transport = TransportLowEntropy
	badNoLayout.PeerID = "p1"
	badNoLayout.TokenHex = c.TokenHex
	badNoLayout.RealityShortID = c.RealityShortID
	badNoLayout.Server = "127.0.0.1:443"
	badNoLayout.LayoutVersion = LayoutVersionV2
	if err := badNoLayout.NormalizeAndValidate(); err == nil {
		t.Fatal("LayoutVersionV2 without path_layout unexpectedly succeeded")
	}

	// compat_layout_v1 referencing an unmapped path_id on server must fail.
	badCompat := s
	badCompat.ListenAddrs = []string{":443", ":8443"}
	badCompat.ListenPaths = map[uint16]uint8{443: 1, 8443: 2}
	badCompat.PathLayout = []LaneSpec{
		{ID: 0, PathID: 1, Role: RoleExpress},
		{ID: 1, PathID: 1, Role: RoleBulk},
		{ID: 2, PathID: 2, Role: RoleExpress},
		{ID: 3, PathID: 2, Role: RoleBulk},
	}
	badCompat.CompatLayoutV1 = v12NineSlotLayout() // references paths 3 and 4
	if err := badCompat.NormalizeAndValidate(); err == nil {
		t.Fatal("compat_layout_v1 with unmapped path_ids unexpectedly succeeded")
	}
}

type p2FourLink struct {
	memTestClientTransport
	srv               *Engine
	down              [5]atomic.Bool
	blockFeatures     atomic.Bool
	featuresBeforeCAP atomic.Bool
	dropSecond        atomic.Bool
	secondPongCh      chan struct{}
	secondPongOnce    sync.Once

	mu           sync.Mutex
	srvConnPath  map[net.Conn]uint8
	cliConnPath  map[net.Conn]uint8
	userTxByPath [5]atomic.Uint64
	setsByPath   [5]atomic.Uint32
}

type p2Wire struct {
	net.Conn
	pathID       uint8
	port         int
	server       bool
	link         *p2FourLink
	sharedCAPAck *atomic.Bool
}

func (w *p2Wire) LocalAddr() net.Addr { return &net.TCPAddr{Port: w.port} }
func (w *p2Wire) Write(b []byte) (int, error) {
	if len(b) > 2 {
		items, _, err := UnpackRawSubEntries(b[2:])
		if err == nil {
			for _, it := range items {
				if it.SubType == SubControl && len(it.Payload) > 0 {
					op := it.Payload[0]
					if op == CtrlPathState {
						if m, err := DecodeCtrlPathState(it.Payload, !w.server); err == nil {
							if m.Flags == PathCAPAck && w.sharedCAPAck != nil {
								w.sharedCAPAck.Store(true)
							}
							if m.Flags == PathSet && !w.server {
								w.link.setsByPath[m.PathID].Add(1)
							}
						}
					}
					if op == CtrlFeatures {
						if w.link.blockFeatures.Load() {
							return len(b), nil
						}
					}
					if op == CtrlPong && w.server {
						if seq, _, err := DecodeCtrlPong(it.Payload); err == nil && seq == 2 && w.link.dropSecond.CompareAndSwap(true, false) {
							w.link.secondPongOnce.Do(func() {
								if w.link.secondPongCh != nil {
									close(w.link.secondPongCh)
								}
							})
							return len(b), nil
						}
					}
				} else if it.SubType == SubIPComplete || it.SubType == SubDualIP {
					w.link.userTxByPath[w.pathID].Add(1)
				}
			}
		}
	}
	return w.Conn.Write(b)
}

func (l *p2FourLink) Handshake(ctx context.Context, raw net.Conn) (TransportConn, error) {
	peerID := "peer-alpha"
	if pc, ok := raw.(*p2PeerTaggedConn); ok && pc.peerID != "" {
		peerID = pc.peerID
	}
	return (&memTestServerTransport{peerID: peerID}).Handshake(ctx, raw)
}

type p2PeerTaggedConn struct {
	*p2Wire
	peerID string
}

func (l *p2FourLink) DialForPeer(ctx context.Context, entry EntryConfig, peerID string) (TransportConn, error) {
	id := entry.PathID
	if l.down[id].Load() {
		return nil, net.ErrClosed
	}
	// Use real loopback TCP sockets via net.Listen/Dial or in-memory net.Pipe?
	// Loopback TCP eliminates any unbuffered pipe stalls during bursty 16 KiB probes
	// and mirrors production full-duplex behavior cleanly!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr == nil {
			srvCh <- c
		} else {
			srvCh <- nil
		}
	}()

	cliRaw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	srvRaw := <-srvCh
	if srvRaw == nil {
		cliRaw.Close()
		return nil, net.ErrClosed
	}

	port := int(listenPort(entry.Addr))
	var seenCAPAck atomic.Bool
	sw := &p2Wire{Conn: srvRaw, pathID: id, port: port, server: true, link: l, sharedCAPAck: &seenCAPAck}
	cw := &p2Wire{Conn: cliRaw, pathID: id, port: port, server: false, link: l, sharedCAPAck: &seenCAPAck}

	l.mu.Lock()
	if l.srvConnPath == nil {
		l.srvConnPath = make(map[net.Conn]uint8)
	}
	if l.cliConnPath == nil {
		l.cliConnPath = make(map[net.Conn]uint8)
	}
	l.srvConnPath[sw] = id
	l.srvConnPath[srvRaw] = id
	l.cliConnPath[cw] = id
	l.cliConnPath[cliRaw] = id
	l.mu.Unlock()

	srvTagged := &p2PeerTaggedConn{p2Wire: sw, peerID: peerID}
	l.mu.Lock()
	l.srvConnPath[srvTagged] = id
	l.mu.Unlock()

	go l.srv.handleServerConn(ctx, srvTagged)

	return &memBlockConn{
		Conn:   cw,
		peerID: peerID,
		laneID: -1,
		onTx: func(_ string, _ int, block []byte) {
			items, _, err := UnpackRawSubEntries(block)
			if err != nil {
				return
			}
			for _, it := range items {
				if it.SubType == SubControl && len(it.Payload) > 0 && it.Payload[0] == CtrlFeatures {
					if !seenCAPAck.Load() {
						l.featuresBeforeCAP.Store(true)
					}
				}
			}
		},
	}, nil
}

func (l *p2FourLink) Dial(ctx context.Context, entry EntryConfig) (TransportConn, error) {
	return l.DialForPeer(ctx, entry, "peer-alpha")
}

func TestV13P2Elastic20SlotSteadyStatePromotionAndReclamation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c, s := v13TwentySlotConfigs(t)
	for _, cfg := range []*Config{&c, &s} {
		cfg.Transport = TransportLowEntropy
		cfg.Health.PongTimeout = 200 * time.Millisecond
		cfg.Health.AdaptivePongTimeout = false
		cfg.TFC.Profile = TFCProfilePerf
		cfg.StatsInterval = 0
		cfg.DrainIdle = Duration(60 * time.Millisecond)
		cfg.DrainMax = Duration(2 * time.Second)
	}
	c.Lifecycle.LazyDialMin = time.Millisecond
	c.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c.EntryFailover.AdaptivePrimary = false // Isolate pure elastic LanePlan scaling first.
	c.EntryFailover.RecoveryStableWindow = Duration(200 * time.Millisecond)

	link := &p2FourLink{}
	var err error
	link.srv, err = NewEngine(s, NewPipeTun("exit-p2", 1380, 64), EngineDeps{ServerTransport: link})
	if err != nil {
		t.Fatal(err)
	}
	if err := link.srv.peerTable.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer link.srv.peerTable.CloseAll()

	cli, err := NewEngine(c, NewPipeTun("cli-p2", 1380, 64), EngineDeps{ClientTransport: link})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	// 1. Steady-state on 20-slot layout MUST be exactly 6 live sockets (5 active on Path 1 + 1 hot Express on Path 2).
	phaseWait(t, func() bool {
		return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
			cli.PathState().ActivePathID == 1 && cli.Snapshot().NegotiatedFeatures == Phase2FeatureBits
	})
	// Confirm exact slot membership: slots 0..4 (Path 1) + slot 5 (Path 2 Express); 6..19 closed.
	for i, sl := range cli.lanes {
		wantOpen := (i >= 0 && i <= 4) || i == 5
		if (sl.usable() != nil) != wantOpen {
			t.Fatalf("startup slot %d open=%v, want %v", i, sl.usable() != nil, wantOpen)
		}
	}
	if cli.PathState().CommittedGen != 1 || cli.PathState().IssuedGen != 1 {
		t.Fatalf("scaling 4 Bulk lanes bumped generation: %+v", cli.PathState())
	}
	if link.featuresBeforeCAP.Load() {
		t.Fatal("CtrlFeatures was sent BEFORE PathCAPAck!")
	}
	cliSnap := cli.Snapshot()
	srvSnap := link.srv.Snapshot()
	if cliSnap.ActiveLayoutVersion != LayoutVersionV2 || cliSnap.SteadyLaneTarget != 6 || cliSnap.HotPathID != 2 {
		t.Fatalf("unexpected client Phase 2 snapshot: ver=%d target=%d hot=%d",
			cliSnap.ActiveLayoutVersion, cliSnap.SteadyLaneTarget, cliSnap.HotPathID)
	}
	if srvSnap.ActiveLayoutVersion != LayoutVersionV2 || srvSnap.NegotiatedFeatures != Phase2FeatureBits {
		t.Fatalf("unexpected server Phase 2 snapshot: ver=%d feat=0x%x",
			srvSnap.ActiveLayoutVersion, srvSnap.NegotiatedFeatures)
	}

	// 2. Cut Path 1, Path 2, and Path 3 -> Path 4 (Direct-Exit) promotes to Active!
	// Restore Path 3 afterwards so Path 3 becomes the dynamically elected sole Hot Standby (slot 10)!
	link.down[1].Store(true)
	link.down[2].Store(true)
	link.down[3].Store(true)
	for _, id := range []int{0, 1, 2, 3, 4, 5} {
		if lc := cli.lanes[id].active.Load(); lc != nil {
			lc.Close()
		}
	}

	// Wait for Path 4 to commit and expand all 5 slots (15..19).
	phaseWait(t, func() bool {
		a := cli.PathState()
		b := link.srv.peerTable.ActiveByID("peer-alpha").PathState()
		if a.Pending != nil || a.ActivePathID != 4 || b.ActivePathID != 4 || a.CommittedGen != b.CommittedGen {
			return false
		}
		for id := 15; id <= 19; id++ {
			if cli.lanes[id].usable() == nil {
				return false
			}
		}
		return true
	})
	genOnPath4 := cli.PathState().CommittedGen

	// Restore Path 3 & Path 1; mark Path 1 degraded so dynamic SelectBestHotStandby picks Path 3 (slot 10)!
	now := time.Now()
	cli.pathQuality.RecordBlackhole(1, now)
	cli.pathQuality.RecordBlackhole(1, now)
	cli.pathQuality.RecordSample(PathTelemetrySample{
		At: now, PathID: 1, RetransRatioHint: 0.04, QueueP95: 160 * time.Millisecond,
		StalledLanes: 2, TotalBulk: 4, ActiveDemand: true, Verified: true,
	})
	cli.pathQuality.Evaluate(1, now)
	cli.pathQuality.RecordVerified(3, now)
	cli.pathQuality.RecordSample(PathTelemetrySample{
		At: now, PathID: 3, SRTT: 40 * time.Millisecond, DeliveryBps: 25_000_000,
		ActiveDemand: true, Verified: true,
	})
	cli.pathQuality.Evaluate(3, now)

	cli.pathMu.Lock()
	cli.warm.failed[3] = false
	cli.recomputeLanePlanLocked()
	cli.pathMu.Unlock()
	link.down[3].Store(false)
	cli.broadcastWake()

	// Steady state must converge to EXACTLY 6 live sockets: slots 15..19 (Path 4) + slot 10 (Path 3 Hot).
	phaseWait(t, func() bool {
		if cli.ActiveLaneCount() != 6 || link.srv.ActiveLaneCount() != 6 {
			return false
		}
		for id := 15; id <= 19; id++ {
			if cli.lanes[id].usable() == nil {
				return false
			}
		}
		return cli.lanes[10].usable() != nil && cli.Snapshot().HotPathID == 3
	})
	if cli.PathState().CommittedGen != genOnPath4 {
		t.Fatalf("elastic scaling/reclamation bumped generation: %d -> %d", genOnPath4, cli.PathState().CommittedGen)
	}
	for i, sl := range cli.lanes {
		wantOpen := (i >= 15 && i <= 19) || i == 10
		if (sl.usable() != nil) != wantOpen {
			t.Fatalf("post-promotion slot %d open=%v, want %v", i, sl.usable() != nil, wantOpen)
		}
	}

	// Verify strict single-active-path routing: user IP traffic ONLY traverses Path 4!
	for pid := 1; pid <= 4; pid++ {
		link.userTxByPath[pid].Store(0)
	}
	pc := link.srv.peerTable.ActiveByID("peer-alpha")
	remote := [4]byte{203, 0, 113, 99}
	for i := 0; i < 8; i++ {
		up := buildIPv4UDP(pc.AssignedIP, remote, uint16(5000+i), 443, []byte(fmt.Sprintf("path4-up-%d", i)))
		cli.RouteOutboundPacket(up)
		select {
		case got := <-link.srv.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, up) {
				t.Fatal("uplink payload mismatch on Path 4")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("uplink packet stalled on Path 4")
		}
		down := buildIPv4UDP(remote, pc.AssignedIP, 443, uint16(5000+i), []byte(fmt.Sprintf("path4-down-%d", i)))
		pc.RouteOutboundPacket(down)
		select {
		case got := <-cli.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, down) {
				t.Fatal("downlink payload mismatch on Path 4")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("downlink packet stalled on Path 4")
		}
	}
	if link.userTxByPath[4].Load() == 0 {
		t.Fatal("expected user traffic on Path 4")
	}
	if other := link.userTxByPath[1].Load() + link.userTxByPath[2].Load() + link.userTxByPath[3].Load(); other != 0 {
		t.Fatalf("cross-path user IP striping detected! non-active paths carried %d packets", other)
	}

	// Verify open fragment chain defers reclamation on a retiring slot until SubIPFragEnd completes.
	link.down[1].Store(false)
	cli.pathMu.Lock()
	cli.warm.failed[1] = false
	cli.requestColdPathLocked(1)
	cli.pathMu.Unlock()
	phaseWait(t, func() bool { return cli.lanes[0].usable() != nil })
	fragLC := cli.lanes[0].usable()
	cli.lanes[0].onTxBlockWritten(fragLC, []byte{SubIPFragStart, 0, 1, 1})
	// Clear cold request so slot 0 is no longer desired by LanePlan.
	cli.pathMu.Lock()
	cli.warm.requested[1] = false
	cli.recomputeLanePlanLocked()
	cli.pathMu.Unlock()
	cli.warmupTick(time.Now(), 0)
	if cli.lanes[0].usable() != fragLC || fragLC.closed.Load() {
		t.Fatal("reclaimed retiring slot 0 while an AGGFRAG fragment chain was open!")
	}
	cli.lanes[0].onTxBlockWritten(fragLC, []byte{SubIPFragEnd, 0, 1, 2})
	phaseWait(t, func() bool {
		return fragLC.closed.Load() && cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6
	})
}

func TestV13P2DualLayoutV12CompatAndUnknownDigestRejection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c2, s := v13TwentySlotConfigs(t)
	c1, _ := fourConfigs(t)

	kV1, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	kBad, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}

	c1.PeerID = "peer-v1"
	c1.TokenHex = kV1.TokenHex
	c1.RealityShortID = kV1.ShortIDHex
	c1.Transport = TransportLowEntropy
	c1.Health.PongTimeout = 200 * time.Millisecond
	c1.TFC.Profile = TFCProfilePerf
	c1.Lifecycle.LazyDialMin = time.Millisecond
	c1.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c1.StatsInterval = 0

	c2.PeerID = "peer-alpha"
	c2.Transport = TransportLowEntropy
	c2.Health.PongTimeout = 200 * time.Millisecond
	c2.TFC.Profile = TFCProfilePerf
	c2.Lifecycle.LazyDialMin = time.Millisecond
	c2.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c2.StatsInterval = 0

	s.Transport = TransportLowEntropy
	s.Health.PongTimeout = 200 * time.Millisecond
	s.TFC.Profile = TFCProfilePerf
	s.StatsInterval = 0
	s.CompatLayoutV1 = v12NineSlotLayout()
	s.Peers = append(s.Peers,
		PeerConfig{ID: "peer-v1", ShortID: kV1.ShortIDHex, TokenHex: kV1.TokenHex, AssignedIP: "198.51.100.3"},
		PeerConfig{ID: "peer-bad", ShortID: kBad.ShortIDHex, TokenHex: kBad.TokenHex, AssignedIP: "198.51.100.4"},
	)

	link := &p2FourLink{}
	link.srv, err = NewEngine(s, NewPipeTun("exit-dual", 1380, 64), EngineDeps{ServerTransport: link})
	if err != nil {
		t.Fatal(err)
	}
	if err := link.srv.peerTable.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer link.srv.peerTable.CloseAll()

	// Start V2 20-slot client (peer-alpha).
	cliV2, err := NewEngine(c2, NewPipeTun("cli-v2", 1380, 64), EngineDeps{
		ClientTransport: &funcClientTransport{dialFn: func(dCtx context.Context, e EntryConfig) (TransportConn, error) {
			return link.DialForPeer(dCtx, e, "peer-alpha")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	doneV2 := make(chan error, 1)
	go func() { doneV2 <- cliV2.Run(ctx) }()
	defer func() { cancel(); <-doneV2 }()

	// Start V1 9-slot client (peer-v1) connecting to the EXACT SAME V2+CompatV1 server!
	cliV1, err := NewEngine(c1, NewPipeTun("cli-v1", 1380, 64), EngineDeps{
		ClientTransport: &funcClientTransport{dialFn: func(dCtx context.Context, e EntryConfig) (TransportConn, error) {
			return link.DialForPeer(dCtx, e, "peer-v1")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	doneV1 := make(chan error, 1)
	go func() { doneV1 <- cliV1.Run(ctx) }()
	defer func() { cancel(); <-doneV1 }()

	// Both V2 (6 steady sockets) and V1 (4 steady sockets) converge simultaneously!
	phaseWait(t, func() bool {
		return cliV2.ActiveLaneCount() == 6 &&
			cliV1.ActiveLaneCount() == 4 &&
			link.srv.peerTable.ActiveByID("peer-alpha").ActiveLaneCount() == 6 &&
			link.srv.peerTable.ActiveByID("peer-v1").ActiveLaneCount() == 4 &&
			cliV2.PathState().ActivePathID == 1 &&
			cliV1.PathState().ActivePathID == 1
	})

	// Check per-peer layout versions in server Snapshot!
	srvSnap := link.srv.Snapshot()
	var verV2, verV1 uint8
	for _, p := range srvSnap.Peers {
		if p.PeerID == "peer-alpha" {
			verV2 = p.ActiveLayoutVersion
		}
		if p.PeerID == "peer-v1" {
			verV1 = p.ActiveLayoutVersion
		}
	}
	if verV2 != LayoutVersionV2 || verV1 != LayoutVersionV1 {
		t.Fatalf("unexpected server per-peer layout versions: peer-alpha=%d peer-v1=%d", verV2, verV1)
	}

	// Switch V1 client to Path 2 (where V1 slot 3 is Path 2 Express, whereas V2 slot 3 is Path 1 Bulk!)
	// and verify bidirectional IP traffic works on BOTH peer-v1 and peer-alpha with zero cross-contamination.
	if _, ok := cliV1.ForceFailover(ctx); !ok {
		t.Fatal("V1 ForceFailover to Path 2 refused")
	}
	phaseWait(t, func() bool {
		a := cliV1.PathState()
		b := link.srv.peerTable.ActiveByID("peer-v1").PathState()
		return a.Pending == nil && a.ActivePathID == 2 && b.ActivePathID == 2 && cliV1.lanes[4].usable() != nil
	})

	remote := [4]byte{203, 0, 113, 88}
	for _, tc := range []struct {
		name string
		cli  *Engine
		ip   [4]byte
	}{
		{"v2-path1", cliV2, [4]byte{198, 51, 100, 2}},
		{"v1-path2", cliV1, [4]byte{198, 51, 100, 3}},
	} {
		up := buildIPv4UDP(tc.ip, remote, 6001, 443, []byte("up-"+tc.name))
		tc.cli.RouteOutboundPacket(up)
		select {
		case got := <-link.srv.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, up) {
				t.Fatalf("%s uplink mismatch", tc.name)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s uplink stalled", tc.name)
		}
		down := buildIPv4UDP(remote, tc.ip, 443, 6001, []byte("down-"+tc.name))
		pc := link.srv.peerTable.LookupByIP(tc.ip)
		pc.RouteOutboundPacket(down)
		select {
		case got := <-tc.cli.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, down) {
				t.Fatalf("%s downlink mismatch", tc.name)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s downlink stalled", tc.name)
		}
	}

	// Unknown digest client (peer-bad) MUST still be rejected with ErrTopologyMismatch!
	cBad := c1
	cBad.PeerID = "peer-bad"
	cBad.TokenHex = kBad.TokenHex
	cBad.RealityShortID = kBad.ShortIDHex
	cBad.PathLayout = []LaneSpec{
		{ID: 0, PathID: 1, Role: RoleExpress},
		{ID: 1, PathID: 2, Role: RoleExpress},
		{ID: 2, PathID: 3, Role: RoleExpress},
		{ID: 3, PathID: 4, Role: RoleExpress},
	}
	cliBad, err := NewEngine(cBad, NewPipeTun("cli-bad", 1380, 16), EngineDeps{
		ClientTransport: &funcClientTransport{dialFn: func(dCtx context.Context, e EntryConfig) (TransportConn, error) {
			return link.DialForPeer(dCtx, e, "peer-bad")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cliBad.bootstrap(ctx)
	if !errors.Is(err, ErrTopologyMismatch) {
		t.Fatalf("expected ErrTopologyMismatch for unknown digest, got %v", err)
	}
	if link.srv.stats.PathConflicts.Load() == 0 {
		t.Fatal("expected PathConflicts >= 1 on server for unknown digest")
	}
	if link.srv.peerTable.ActiveByID("peer-bad").SessionID() != 0 {
		t.Fatal("unknown digest peer unexpectedly bound a session")
	}
}

func TestV13P2DownlinkTelemetryGreyFailureAndCapacityProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c, s := v13TwentySlotConfigs(t)
	for _, cfg := range []*Config{&c, &s} {
		cfg.Transport = TransportLowEntropy
		cfg.Health.PongTimeout = 200 * time.Millisecond
		cfg.Health.AdaptivePongTimeout = false
		cfg.TFC.Profile = TFCProfilePerf
		cfg.StatsInterval = 0
		cfg.DrainIdle = Duration(60 * time.Millisecond)
		cfg.DrainMax = Duration(2 * time.Second)
		cfg.TCPMetrics.Enabled = true
		cfg.TCPMetrics.ActiveInterval = Duration(30 * time.Millisecond)
		cfg.TCPMetrics.SuspectInterval = Duration(25 * time.Millisecond)
		cfg.TCPMetrics.IdleInterval = Duration(30 * time.Millisecond)
		cfg.TCPMetrics.HotStandbyInterval = Duration(30 * time.Millisecond)
	}
	c.Lifecycle.LazyDialMin = time.Millisecond
	c.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c.EntryFailover.AdaptivePrimary = true
	c.EntryFailover.SoftDegradeWindow = Duration(150 * time.Millisecond)
	c.EntryFailover.QualityWindow = Duration(400 * time.Millisecond)
	c.EntryFailover.SoftSwitchHold = Duration(300 * time.Millisecond)
	c.EntryFailover.RecoveryStableWindow = Duration(500 * time.Millisecond)
	c.EntryFailover.StandbyFreshness = Duration(3 * time.Second)

	link := &p2FourLink{}
	var (
		srvStep atomic.Uint64
		cliStep atomic.Uint64
		degrade atomic.Bool
	)

	// Client uplink is 100% CLEAN & AppLimited on ALL paths (simulating download ACKs only)!
	cliReadSample := func(conn net.Conn) (TCPSample, error) {
		n := cliStep.Add(1)
		return TCPSample{
			At:              time.Now(),
			Valid:           true,
			MSS:             1368,
			SRTTUs:          45_000,
			RTTVarUs:        3_000,
			MinRTTUs:        42_000,
			RTOUs:           220_000,
			BytesAcked:      n * 2_000,
			DataSegsOut:     uint32(n * 10),
			TotalRetrans:    0,
			DeliveryRateBps: 500_000,
			AppLimited:      true,
		}, nil
	}

	// Server downlink (Exit -> Client):
	// - Before degrade: Path 1 is healthy 30 Mbps.
	// - After degrade:
	//     * Path 1 (Relay-A): Downlink Grey Failure (3.6% retrans, 890 Kbps, 96 KiB backlog)
	//     * Path 2 (Hot Standby Relay-B): Ping-alive yet capacity-starved at 27 KB/s (216 Kbps) + 3.5% retrans!
	//     * Path 3 (Cold 1): Offline (down)
	//     * Path 4 (Cold 2 Direct-Exit): Clean 31.5 Mbps, 0% retrans!
	srvReadSample := func(conn net.Conn) (TCPSample, error) {
		link.mu.Lock()
		pid := link.srvConnPath[conn]
		link.mu.Unlock()
		if pid == 0 {
			return TCPSample{}, ErrTCPInfoUnavailable
		}
		n := srvStep.Add(1)
		if !degrade.Load() {
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          45_000,
				RTTVarUs:        4_000,
				MinRTTUs:        42_000,
				RTOUs:           220_000,
				Unacked:         6,
				BytesAcked:      n * 60_000,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    0,
				DeliveryRateBps: 30_000_000,
				AppLimited:      false,
			}, nil
		}
		switch pid {
		case 1:
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          210_000,
				RTTVarUs:        35_000,
				MinRTTUs:        42_000,
				RTOUs:           550_000,
				Unacked:         20,
				NotsentBytes:    96 * 1024,
				BytesAcked:      n * 2_000,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    uint32(n * 5), // 3.57%
				DeliveryRateBps: 890_000,
				AppLimited:      false,
			}, nil
		case 2:
			// Relay-B: Ping-alive, clean RTT, YET 27 KB/s (216 Kbps) + 3.5% retrans!
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          55_000,
				RTTVarUs:        6_000,
				MinRTTUs:        50_000,
				RTOUs:           240_000,
				Unacked:         8,
				BytesAcked:      n * 500,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    uint32(n * 5),
				DeliveryRateBps: 27 * 1024 * 8, // 221 Kbps
				AppLimited:      false,
			}, nil
		default:
			// Path 4 (Direct-Exit): Clean 31.5 Mbps, 0% retrans!
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          45_000,
				RTTVarUs:        3_000,
				MinRTTUs:        42_000,
				RTOUs:           220_000,
				Unacked:         4,
				BytesAcked:      n * 80_000,
				DataSegsOut:     uint32(n * 200),
				TotalRetrans:    0,
				DeliveryRateBps: 31_500_000,
				AppLimited:      false,
			}, nil
		}
	}

	var err error
	link.srv, err = NewEngine(s, NewPipeTun("exit-gf", 1380, 64), EngineDeps{
		ServerTransport: link,
		ReadTCPSample:   srvReadSample,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := link.srv.peerTable.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer link.srv.peerTable.CloseAll()

	cliTun := NewPipeTun("cli-gf", 1380, 64)
	cli, err := NewEngine(c, cliTun, EngineDeps{
		ClientTransport: link,
		ReadTCPSample:   cliReadSample,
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

	// Wait for 6 steady-state sockets and post-publish feature negotiation.
	phaseWait(t, func() bool {
		return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
			cli.PathState().ActivePathID == 1 && cli.Snapshot().NegotiatedFeatures == Phase2FeatureBits
	})

	// Wait for at least one healthy downlink CtrlPathTelemetry frame so client learns dlRefRate!
	phaseWait(t, func() bool {
		return cli.stats.TelemetryFramesRecv.Load() >= 1 && link.srv.stats.TelemetryFramesSent.Load() >= 1
	})

	// Path 3 offline; trigger downlink-only Grey Failure on Path 1 while Path 2 is Ping-alive at 27 KB/s!
	link.down[3].Store(true)
	degrade.Store(true)

	// Client MUST:
	// 1) Detect Path 1 PathSoftDegraded SOLELY via server CtrlPathTelemetry (clean uplink!),
	// 2) Capacity-probe & REJECT Ping-alive Relay-B (Path 2, 27 KB/s) without promoting Path 2,
	// 3) Warm & capacity-probe Path 4 (Direct-Exit, 31.5 Mbps) -> PASS,
	// 4) Promote Path 4 via SET/ACK, scale Path 4 to 5 lanes (15..19), and reclaim back to 6 live sockets!
	promoteDeadline := time.Now().Add(8 * time.Second)
	for {
		a := cli.PathState()
		b := link.srv.peerTable.ActiveByID("peer-alpha").PathState()
		if a.ActivePathID == 2 || b.ActivePathID == 2 {
			t.Fatalf("wrongly promoted capacity-starved Relay-B (Path 2)! cli=%+v srv=%+v", a, b)
		}
		if a.Pending == nil && a.ActivePathID == 4 && b.ActivePathID == 4 && a.CommittedGen == b.CommittedGen &&
			cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 {
			allFive := true
			for id := 15; id <= 19; id++ {
				if cli.lanes[id].usable() == nil {
					allFive = false
					break
				}
			}
			if allFive {
				break
			}
		}
		if time.Now().After(promoteDeadline) {
			q1, _ := cli.pathQuality.Snapshot(1)
			q2, _ := cli.pathQuality.Snapshot(2)
			q4, _ := cli.pathQuality.Snapshot(4)
			t.Fatalf("did not converge on Path 4 with 6 sockets:\ncliPath=%+v srvPath=%+v cliLanes=%d srvLanes=%d\nsnap=%+v\nq1=%+v\nq2=%+v\nq4=%+v",
				a, b, cli.ActiveLaneCount(), link.srv.ActiveLaneCount(), cli.Snapshot(), q1, q2, q4)
		}
		time.Sleep(15 * time.Millisecond)
	}

	snap := cli.Snapshot()
	if snap.TelemetryFramesRecv == 0 || link.srv.Snapshot().TelemetryFramesSent == 0 {
		t.Fatalf("expected bidirectional telemetry frames, cliRecv=%d srvSent=%d",
			snap.TelemetryFramesRecv, link.srv.Snapshot().TelemetryFramesSent)
	}
	if snap.CapacityProbesRun < 2 || snap.CapacityProbesRejected < 1 || snap.CapacityProbesPassed < 1 {
		t.Fatalf("expected >=2 probes (>=1 rejected Relay-B, >=1 passed Direct-Exit), got run=%d pass=%d rej=%d",
			snap.CapacityProbesRun, snap.CapacityProbesPassed, snap.CapacityProbesRejected)
	}
	// Capacity probes must NEVER inject control-plane payload into TUN!
	if cli.stats.RxPackets.Load() != 0 || link.srv.stats.RxPackets.Load() != 0 {
		t.Fatalf("capacity probe leaked into user TUN stats: cliRx=%d srvRx=%d",
			cli.stats.RxPackets.Load(), link.srv.stats.RxPackets.Load())
	}

	// Verify downlink telemetry expiry (>6s) falls back cleanly to local metrics without false path failure.
	t.Run("TelemetryExpiryFallback", func(t *testing.T) {
		pq := NewPathQualityTracker(DefaultPathQualityConfig())
		base := time.Now()
		pq.RecordVerified(1, base)
		pq.RecordSample(PathTelemetrySample{
			At: base, PathID: 1, SRTT: 40 * time.Millisecond, MinRTT: 40 * time.Millisecond,
			ActiveDemand: true, AppLimited: true, Verified: true,
		})
		pq.RecordDownlinkTelemetry(CtrlPathTelemetryMsg{
			PathID: 1, Generation: 1, SampleSeq: 1, WindowMs: 2000,
			Flags: TelemetryFlagSoftDegraded, RetransPermille: 45, DeliveryKbps: 500, QueueP95Ms: 180, StalledLanes: 2,
		}, base)
		qFresh := pq.Evaluate(1, base.Add(2*time.Second))
		if qFresh.Retrans10s < 0.04 || qFresh.QueueP95 < 150*time.Millisecond {
			t.Fatalf("expected fresh downlink telemetry merged, got %+v", qFresh)
		}
		// Advance past 6s TelemetryExpiry with clean local sample -> stale downlink telemetry must expire!
		tExp := base.Add(7 * time.Second)
		pq.RecordSample(PathTelemetrySample{
			At: tExp, PathID: 1, SRTT: 40 * time.Millisecond, MinRTT: 40 * time.Millisecond,
			ActiveDemand: true, AppLimited: true, Verified: true,
		})
		qExpired := pq.Evaluate(1, tExp)
		if qExpired.Retrans10s != 0 || qExpired.StalledLanes != 0 || qExpired.State == PathUnavailable {
			t.Fatalf("expected expired downlink telemetry ignored cleanly, got %+v", qExpired)
		}
	})
}

func TestV13P2LaneAdvisoryAndDualEndMBBRecoveryBoundary(t *testing.T) {
	t.Run("CtrlLaneAdvisoryTriggersClientMBBSoftReplace", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		c, s := v13TwentySlotConfigs(t)
		for _, cfg := range []*Config{&c, &s} {
			cfg.Transport = TransportLowEntropy
			cfg.Health.PongTimeout = 250 * time.Millisecond
			cfg.Health.AdaptivePongTimeout = false
			cfg.Health.SoftReplaceAfter = 200 * time.Millisecond
			cfg.TFC.Profile = TFCProfilePerf
			cfg.StatsInterval = 0
			cfg.TCPMetrics.Enabled = true
			cfg.TCPMetrics.ActiveInterval = Duration(30 * time.Millisecond)
			cfg.TCPMetrics.SuspectInterval = Duration(25 * time.Millisecond)
			cfg.TCPMetrics.IdleInterval = Duration(30 * time.Millisecond)
		}
		c.Lifecycle.LazyDialMin = time.Millisecond
		c.Lifecycle.LazyDialMax = 2 * time.Millisecond
		c.EntryFailover.AdaptivePrimary = false
		c.EntryFailover.HandshakeQuietWindow = Duration(10 * time.Millisecond)

		link := &p2FourLink{}
		var (
			stallSlot1Conn atomic.Value // net.Conn of original server slot 1
			step           atomic.Uint64
		)
		srvReadSample := func(conn net.Conn) (TCPSample, error) {
			n := step.Add(1)
			if v := stallSlot1Conn.Load(); v != nil && v == conn {
				// Simulate severe ACK stall on server outbound Bulk slot 1 (BytesAcked frozen, Unacked > 0).
				return TCPSample{
					At:              time.Now(),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          60_000,
					RTTVarUs:        10_000,
					MinRTTUs:        50_000,
					RTOUs:           300_000,
					Unacked:         24,
					NotsentBytes:    64 * 1024,
					BytesAcked:      1000, // Frozen -> AckStallAge grows past SoftReplaceAfter!
					DataSegsOut:     120,
					TotalRetrans:    8,
					DeliveryRateBps: 500_000,
				}, nil
			}
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          45_000,
				RTTVarUs:        4_000,
				MinRTTUs:        42_000,
				RTOUs:           220_000,
				Unacked:         4,
				BytesAcked:      n * 60_000,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    0,
				DeliveryRateBps: 30_000_000,
			}, nil
		}

		var err error
		link.srv, err = NewEngine(s, NewPipeTun("exit-adv", 1380, 64), EngineDeps{
			ServerTransport: link,
			ReadTCPSample:   srvReadSample,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := link.srv.peerTable.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer link.srv.peerTable.CloseAll()

		cli, err := NewEngine(c, NewPipeTun("cli-adv", 1380, 64), EngineDeps{ClientTransport: link})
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
			return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
				cli.Snapshot().NegotiatedFeatures == Phase2FeatureBits &&
				cli.lanes[1].usable() != nil && link.srv.peerTable.ActiveByID("peer-alpha").lanes[1].usable() != nil
		})

		pc := link.srv.peerTable.ActiveByID("peer-alpha")
		origCliInst := cli.lanes[1].usable().connInstanceID
		origSrvLC := pc.lanes[1].usable()
		origSrvInst := origSrvLC.connInstanceID

		// Pin stall to server's original slot 1 connection!
		stallSlot1Conn.Store(origSrvLC.conn.RawConn())

		// Server must emit CtrlLaneAdvisory -> Client triggers MBB Soft-Replace as sole dialer ->
		// new connInstanceID installed on BOTH sides with ReplaceServerPublished & ReplaceClientConfirmed >= 1!
		phaseWait(t, func() bool {
			cCur := cli.lanes[1].usable()
			sCur := pc.lanes[1].usable()
			return cCur != nil && cCur.connInstanceID != origCliInst &&
				sCur != nil && sCur.connInstanceID != origSrvInst &&
				cli.stats.LaneAdvisoriesRecv.Load() >= 1 &&
				link.srv.stats.LaneAdvisoriesSent.Load() >= 1 &&
				link.srv.stats.ReplaceServerPublished.Load() >= 1 &&
				cli.stats.ReplaceClientConfirmed.Load() >= 1
		})
	})

	t.Run("ServerPublishPong2LostRecoveryAndOldReaderNeverDetachesNew", func(t *testing.T) {
		p := newPhasePair(t, false, false)
		p.boot(1)

		clientSlot, serverSlot := p.e.lanes[0], p.pc.lanes[0]
		oldCli, oldSrv := clientSlot.usable(), serverSlot.usable()
		oldSrvID := oldSrv.connInstanceID

		// 1) Normal MBB roll: old reader exit MUST NEVER detach the newly published lane!
		if err := p.open(0, oldCli); err != nil {
			t.Fatalf("planned roll failed: %v", err)
		}
		newSrv := serverSlot.usable()
		if newSrv == nil || newSrv.connInstanceID == oldSrvID {
			t.Fatal("expected new server connInstanceID after MBB roll")
		}
		if p.pc.engine.stats.ReplaceServerPublished.Load() < 1 || p.e.stats.ReplaceClientConfirmed.Load() < 1 {
			t.Fatalf("expected published>=1 confirmed>=1, got pub=%d conf=%d",
				p.pc.engine.stats.ReplaceServerPublished.Load(), p.e.stats.ReplaceClientConfirmed.Load())
		}
		// Explicitly call DetachLane on the OLD server conn -> MUST NOT detach newSrv!
		p.pc.DetachLane(serverSlot, oldSrv)
		if serverSlot.active.Load() != newSrv || serverSlot.active.Load().connInstanceID != newSrv.connInstanceID {
			t.Fatal("old reader DetachLane detached the newly published connection!")
		}

		// 2) Pong #2 lost AFTER server published: ReplaceRecoveryRequired increments,
		// client detaches stale old, server detaches failed new, and slot recovers cleanly!
		oldCli = clientSlot.usable()
		oldCliID := oldCli.connInstanceID
		p.l.fault.Store(dropSecond)
		resCh := make(chan error, 1)
		go func() { resCh <- p.open(0, oldCli) }()
		select {
		case <-p.l.secondPong:
			if p.pc.engine.stats.ReplaceServerPublished.Load() < 2 {
				t.Fatalf("expected ReplaceServerPublished >= 2, got %d", p.pc.engine.stats.ReplaceServerPublished.Load())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("server never attempted Pong #2")
		}
		if err := <-resCh; err == nil {
			t.Fatal("expected Pong #2 timeout error")
		}
		if p.e.stats.ReplaceRecoveryRequired.Load() != 1 {
			t.Fatalf("expected ReplaceRecoveryRequired == 1, got %d", p.e.stats.ReplaceRecoveryRequired.Load())
		}
		phaseWait(t, func() bool {
			return clientSlot.active.Load() == nil && serverSlot.active.Load() == nil
		})
		if err := p.open(0, nil); err != nil {
			t.Fatalf("slot recovery after Pong #2 loss failed: %v", err)
		}
		if recovered := clientSlot.usable(); recovered == nil || recovered.connInstanceID == oldCliID {
			t.Fatal("expected fresh connInstanceID after slot recovery")
		}
		p.wait(1, 2)
	})

	t.Run("UnnegotiatedV12PeerNeverEmitsPhase2FramesAndStaysHealthy", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		c, s := v13TwentySlotConfigs(t)
		for _, cfg := range []*Config{&c, &s} {
			cfg.Transport = TransportLowEntropy
			cfg.Health.PongTimeout = 200 * time.Millisecond
			cfg.Health.AdaptivePongTimeout = false
			cfg.TFC.Profile = TFCProfilePerf
			cfg.StatsInterval = 0
		}
		c.Lifecycle.LazyDialMin = time.Millisecond
		c.Lifecycle.LazyDialMax = 2 * time.Millisecond

		link := &p2FourLink{}
		link.blockFeatures.Store(true) // Simulate v1.2 peer ignoring CtrlFeatures (never ACKing)!

		var err error
		link.srv, err = NewEngine(s, NewPipeTun("exit-v12sim", 1380, 32), EngineDeps{ServerTransport: link})
		if err != nil {
			t.Fatal(err)
		}
		if err := link.srv.peerTable.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer link.srv.peerTable.CloseAll()

		cli, err := NewEngine(c, NewPipeTun("cli-v12sim", 1380, 32), EngineDeps{ClientTransport: link})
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
			return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 && cli.PathState().ActivePathID == 1
		})
		time.Sleep(250 * time.Millisecond)

		cliSnap := cli.Snapshot()
		srvSnap := link.srv.Snapshot()
		if cliSnap.NegotiatedFeatures != 0 || srvSnap.NegotiatedFeatures != 0 {
			t.Fatalf("expected NegotiatedFeatures == 0 without ACK, got cli=0x%x srv=0x%x",
				cliSnap.NegotiatedFeatures, srvSnap.NegotiatedFeatures)
		}
		if srvSnap.TelemetryFramesSent != 0 || cliSnap.TelemetryFramesRecv != 0 ||
			cliSnap.CapacityProbesRun != 0 || srvSnap.LaneAdvisoriesSent != 0 || cliSnap.LaneAdvisoriesRecv != 0 {
			t.Fatalf("emitted Phase 2 frames without negotiation! cli=%+v srv=%+v", cliSnap, srvSnap)
		}
		if cli.ActiveLaneCount() != 6 || cli.stats.BlackholeDetections.Load() != 0 {
			t.Fatalf("feature timeout harmed healthy lanes: active=%d blackholes=%d",
				cli.ActiveLaneCount(), cli.stats.BlackholeDetections.Load())
		}
	})

	t.Run("RealWireThrottledProbeRejectionAndSingleConcurrentLimit", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		c, s := v13TwentySlotConfigs(t)
		for _, cfg := range []*Config{&c, &s} {
			cfg.Transport = TransportLowEntropy
			cfg.Health.PongTimeout = 300 * time.Millisecond
			cfg.Health.AdaptivePongTimeout = false
			cfg.TFC.Profile = TFCProfilePerf
			cfg.StatsInterval = 0
		}
		c.Lifecycle.LazyDialMin = time.Millisecond
		c.Lifecycle.LazyDialMax = 2 * time.Millisecond
		c.EntryFailover.AdaptivePrimary = false

		// Pace Path 2 server->client ProbeData chunks to ~27 KB/s (37ms per 1024B chunk -> ~592ms for 16KiB)
		// with NO ReadTCPSample injected, proving pure wire-measured capacity probe rejection!
		link := &p2FourLink{}
		var err error
		link.srv, err = NewEngine(s, NewPipeTun("exit-pace", 1380, 32), EngineDeps{
			ServerTransport: &pacedProbeServerTransport{peerID: "peer-alpha", path2DelayPerChunk: 38 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := link.srv.peerTable.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer link.srv.peerTable.CloseAll()

		cli, err := NewEngine(c, NewPipeTun("cli-pace", 1380, 32), EngineDeps{ClientTransport: link})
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
			return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
				cli.lanes[5].usable() != nil &&
				(cli.lanes[5].usable().negotiatedFeatures.Load()&FeatureCapacityProbe) != 0
		})

		// Start downlink capacity probe on paced Path 2 Express (slot 5) AND verify 2nd concurrent probe is refused!
		lc5 := cli.lanes[5].usable()
		cli.pathMu.Lock()
		started1 := cli.startCapacityProbeLocked(lc5, ProbeDirDownlink, DefaultProbeFirstRoundBytes, 0)
		started2 := cli.startCapacityProbeLocked(lc5, ProbeDirDownlink, DefaultProbeFirstRoundBytes, 0)
		cli.pathMu.Unlock()
		if !started1 || started2 {
			t.Fatalf("expected 1-concurrent-probe enforcement: started1=%v started2=%v", started1, started2)
		}

		// Wait for paced 27 KB/s Path 2 probe to finish and be REJECTED purely by wire timing!
		phaseWait(t, func() bool {
			return cli.stats.CapacityProbesRejected.Load() == 1
		})

		// Now run an UPLINK capacity probe on fast Path 1 Express (slot 0) and confirm it PASSES!
		lc0 := cli.lanes[0].usable()
		cli.pathMu.Lock()
		startedUp := cli.startCapacityProbeLocked(lc0, ProbeDirUplink, DefaultProbeFirstRoundBytes, 0)
		cli.pathMu.Unlock()
		if !startedUp {
			t.Fatal("failed to start uplink capacity probe on Path 1")
		}
		phaseWait(t, func() bool {
			return cli.stats.CapacityProbesPassed.Load() == 1
		})
		if cli.stats.RxPackets.Load() != 0 || link.srv.stats.RxPackets.Load() != 0 {
			t.Fatal("capacity probe leaked packets into TUN stats")
		}
	})

	t.Run("ConnectIPModeNeverEmitsPrivatePhase2Frames", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		kg, err := Keygen()
		if err != nil {
			t.Fatal(err)
		}
		var sawNonIP atomic.Bool
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvCfg := DefaultConfig()
		srvCfg.Mode = ModeServer
		srvCfg.Transport = TransportConnectIP
		srvCfg.ListenAddrs = []string{ln.Addr().String()}
		srvCfg.Lanes = 2
		srvCfg.Peers = []PeerConfig{{ID: "peer-cip", ShortID: kg.ShortIDHex, TokenHex: kg.TokenHex, AssignedIP: "198.51.100.2"}}
		srvCfg.StatsInterval = 0

		srv, err := NewEngine(srvCfg, NewPipeTun("srv-cip", 1380, 16), EngineDeps{
			ServerTransport: &connectIPMockServerTransport{peerID: "peer-cip", sawNonIP: &sawNonIP},
		})
		if err != nil {
			t.Fatal(err)
		}
		srvDone := make(chan error, 1)
		go func() { srvDone <- srv.ServeListener(ctx, ln) }()
		defer func() { cancel(); <-srvDone }()

		cliCfg := DefaultConfig()
		cliCfg.Mode = ModeClient
		cliCfg.Transport = TransportConnectIP
		cliCfg.PeerID = "peer-cip"
		cliCfg.TokenHex = kg.TokenHex
		cliCfg.Server = ln.Addr().String()
		cliCfg.Lanes = 2
		cliCfg.Lifecycle.LazyDialMin = time.Millisecond
		cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
		cliCfg.StatsInterval = 0

		cli, err := NewEngine(cliCfg, NewPipeTun("cli-cip", 1380, 16), EngineDeps{
			ClientTransport: &connectIPMockClientTransport{peerID: "peer-cip", sawNonIP: &sawNonIP},
		})
		if err != nil {
			t.Fatal(err)
		}
		cliDone := make(chan error, 1)
		go func() { cliDone <- cli.Run(ctx) }()
		defer func() { cancel(); <-cliDone }()

		phaseWait(t, func() bool {
			return cli.ActiveLaneCount() == 2 && srv.ActiveLaneCount() == 2
		})
		pkt := buildIPv4UDP([4]byte{198, 51, 100, 2}, [4]byte{203, 0, 113, 1}, 4000, 443, []byte("pure-ip"))
		cli.RouteOutboundPacket(pkt)
		select {
		case got := <-srv.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, pkt) {
				t.Fatal("connect-ip payload mismatch")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("connect-ip packet stalled")
		}
		if sawNonIP.Load() || cli.Snapshot().NegotiatedFeatures != 0 || srv.Snapshot().NegotiatedFeatures != 0 {
			t.Fatalf("connect-ip purity violated: sawNonIP=%v cliFeat=0x%x srvFeat=0x%x",
				sawNonIP.Load(), cli.Snapshot().NegotiatedFeatures, srv.Snapshot().NegotiatedFeatures)
		}
	})
}

type pacedProbeServerTransport struct {
	peerID             string
	path2DelayPerChunk time.Duration
}

func (t *pacedProbeServerTransport) Name() string { return TransportLowEntropy }
func (t *pacedProbeServerTransport) Close() error { return nil }
func (t *pacedProbeServerTransport) Handshake(ctx context.Context, rawConn net.Conn) (TransportConn, error) {
	var pathID uint8
	if tc, ok := rawConn.(*p2PeerTaggedConn); ok {
		pathID = tc.pathID
	}
	base := &memServerBlockConn{
		memBlockConn: memBlockConn{Conn: rawConn, peerID: t.peerID, side: "server", laneID: -1},
	}
	return &pacedProbeConn{memServerBlockConn: base, pathID: pathID, delay: t.path2DelayPerChunk}, nil
}

type pacedProbeConn struct {
	*memServerBlockConn
	pathID uint8
	delay  time.Duration
}

func (c *pacedProbeConn) WriteBlock(block []byte) (int, error) {
	if c.pathID == 2 && c.delay > 0 {
		if items, _, err := UnpackRawSubEntries(block); err == nil {
			for _, it := range items {
				if it.SubType == SubControl && len(it.Payload) > 0 && it.Payload[0] == CtrlPathProbeData {
					time.Sleep(c.delay)
					break
				}
			}
		}
	}
	return c.memServerBlockConn.WriteBlock(block)
}

type connectIPMockServerTransport struct {
	peerID   string
	sawNonIP *atomic.Bool
}

func (t *connectIPMockServerTransport) Name() string { return TransportConnectIP }
func (t *connectIPMockServerTransport) Close() error { return nil }
func (t *connectIPMockServerTransport) Handshake(ctx context.Context, rawConn net.Conn) (TransportConn, error) {
	return &connectIPMockConn{memBlockConn: &memBlockConn{Conn: rawConn, peerID: t.peerID, side: "server", laneID: -1}, sawNonIP: t.sawNonIP}, nil
}

type connectIPMockClientTransport struct {
	peerID   string
	sawNonIP *atomic.Bool
}

func (t *connectIPMockClientTransport) Name() string { return TransportConnectIP }
func (t *connectIPMockClientTransport) Close() error { return nil }
func (t *connectIPMockClientTransport) Dial(ctx context.Context, entry EntryConfig) (TransportConn, error) {
	raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", entry.Addr)
	if err != nil {
		return nil, err
	}
	return &connectIPMockConn{memBlockConn: &memBlockConn{Conn: raw, peerID: t.peerID, side: "client", laneID: -1}, sawNonIP: t.sawNonIP}, nil
}

type connectIPMockConn struct {
	*memBlockConn
	sawNonIP *atomic.Bool
}

func (c *connectIPMockConn) TransportName() string { return TransportConnectIP }
func (c *connectIPMockConn) WriteBlock(block []byte) (int, error) {
	if len(block) < 20 || (block[0]>>4) != 4 {
		c.sawNonIP.Store(true)
	}
	return c.memBlockConn.WriteBlock(block)
}
