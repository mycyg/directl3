package directl3

import (
	"context"
	"net"
	"testing"
	"time"
)

func phasePeer(t *testing.T, cfg Config) *PeerContext {
	t.Helper()
	e := &Engine{cfg: cfg, stats: &Stats{}, tun: NewPipeTun("phase1", 1380, 16)}
	pc, err := newPeerContext(context.Background(), e, PeerRecord{ID: "peer", AssignedIP: [4]byte{10, 0, 0, 2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Revoke(); pc.Wait() })
	return pc
}

func phasePipe(t *testing.T) (*memBlockConn, *memBlockConn) {
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return &memBlockConn{Conn: a}, &memBlockConn{Conn: b}
}

func answerPhasePing(t *testing.T, pc *PeerContext, lc *laneConn, remote *memBlockConn, limit time.Duration) {
	t.Helper()
	remote.SetReadDeadline(time.Now().Add(limit))
	b, err := remote.ReadBlock()
	for err == nil && len(b) > 0 && b[0] == SubChaffEnd {
		b, err = remote.ReadBlock()
	}
	if err != nil {
		t.Fatal(err)
	}
	items, _, err := UnpackRawSubEntries(b)
	if err != nil || len(items) != 1 || items[0].SubType != SubControl {
		t.Fatalf("expected ping, got %v %v", items, err)
	}
	seq, mono, err := DecodeCtrlPing(items[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	pc.engine.handleServerControl(pc, lc, lc.slot, EncodeCtrlPong(seq, mono), time.Now())
}

func TestPhase1T1BlockedLane(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 2
	cfg.TFC.Profile = TFCProfilePerf
	cfg.Health.PongTimeout = 600 * time.Millisecond
	cfg.Health.IdleKeepaliveMin = 100 * time.Millisecond
	cfg.Health.IdleKeepaliveMax = 100 * time.Millisecond
	pc := phasePeer(t, cfg)
	a, b := phasePipe(t)
	blocked, slot, err := pc.AttachLane(0, 1, a)
	if err != nil {
		t.Fatal(err)
	}
	answerPhasePing(t, pc, blocked, b, time.Second)
	c, d := phasePipe(t)
	good, _, err := pc.AttachLane(1, 1, c)
	if err != nil {
		t.Fatal(err)
	}
	answerPhasePing(t, pc, good, d, time.Second)
	pkt := buildIPv4ICMP([4]byte{1}, pc.AssignedIP, nil)
	pc.RouteOutboundPacket(pkt)
	// Consume only one prefix byte. The rest of this write must never be replayed.
	var prefix [1]byte
	if _, err := b.Read(prefix[:]); err != nil {
		t.Fatal(err)
	}
	if got := slot.snapshot(time.Now()).PendingPayloadBytes; got != int64(len(pkt)) {
		t.Fatalf("pending %d", got)
	}
	answerPhasePing(t, pc, good, d, 400*time.Millisecond)
	if slot.active.Load() != blocked {
		t.Fatal("lane dropped before write timeout")
	}
	answerPhasePing(t, pc, good, d, 400*time.Millisecond)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && (slot.active.Load() != nil || slot.queue.Load().pending.Load() != 0) {
		time.Sleep(time.Millisecond)
	}
	if slot.active.Load() != nil || slot.queue.Load().pending.Load() != 0 || good.slot.active.Load() != good || good.slot.health.Snapshot().PongsReceived < 3 {
		t.Fatalf("blocked=%+v healthy=%+v", slot.snapshot(time.Now()), good.slot.snapshot(time.Now()))
	}
	if good.slot.shaper.StatsSnapshot().PayloadBytes != 0 {
		t.Fatal("partial write replayed")
	}
}

func TestPhase1T2ShortTxReverseTraffic(t *testing.T) {
	now := time.Unix(12345, 0)
	h, err := NewLaneHealthAt(1, DefaultHealthConfig(), now)
	if err != nil {
		t.Fatal(err)
	}
	h.OnConnected(now)
	h.OnTx(now)
	var probes int
	for step := 1; step <= 80; step++ {
		at := now.Add(time.Duration(step) * 100 * time.Millisecond)
		h.OnRxValid(at)
		act := h.Evaluate(at)
		if act.SendPing {
			probes++
			if step != 30 && step != 55 {
				t.Fatalf("unexpected probe at %v", at.Sub(now))
			}
		}
		if h.unackedTxSince != now {
			t.Fatal("reverse traffic cleared TX")
		}
	}
	if probes != 2 || h.State() != LaneBlackholed {
		t.Fatal(h.Snapshot())
	}
	h.OnConnected(now)
	h.OnTx(now)
	seq, mono, _ := h.TriggerProbe(now.Add(time.Second))
	after := now.Add(2 * time.Second)
	h.OnTx(after)
	h.OnTx(after.Add(time.Millisecond))
	if _, ok := h.OnPong(seq, mono, after.Add(time.Second)); !ok || h.unackedTxSince != after {
		t.Fatal("Pong acknowledged later data")
	}
	h.OnDisconnected()
	if !h.unackedTxSince.IsZero() {
		t.Fatal("TX survived detach")
	}
}

func TestPhase1T3LatePong(t *testing.T) {
	start := time.Unix(1000, 0)
	h, err := NewLaneHealthAt(0, DefaultHealthConfig(), start)
	if err != nil {
		t.Fatal(err)
	}
	h.OnConnected(start)
	seq, mono, _ := h.TriggerProbe(start)
	h.OnPong(seq, mono, start.Add(40*time.Millisecond))
	seq, mono, _ = h.TriggerProbe(start.Add(time.Second))
	now := start.Add(time.Second + DefaultPongTimeout)
	retry := h.Evaluate(now)
	if !retry.SendPing {
		t.Fatal(retry)
	}
	for range 2 {
		if _, ok := h.OnPong(seq, mono, now); ok {
			t.Fatal("accepted late Pong")
		}
	}
	if _, ok := h.OnPong(retry.PingSeq, retry.PingMonoNs+1, now); ok {
		t.Fatal("accepted wrong timestamp")
	}
	snap := h.Snapshot()
	if !snap.ProbeInFlight || snap.MissedPongs != 1 || snap.RTT != 40*time.Millisecond || snap.LatePongs != 1 || snap.State != LaneDegraded {
		t.Fatal(snap)
	}
	if _, ok := h.OnPong(retry.PingSeq, retry.PingMonoNs, now.Add(40*time.Millisecond)); !ok {
		t.Fatal("retry lost")
	}
}

func TestPhase1T4SessionIsolation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 2
	pc := phasePeer(t, cfg)
	a, _ := phasePipe(t)
	old, slot, err := pc.AttachLane(0, 1, a)
	if err != nil {
		t.Fatal(err)
	}
	pc.SetDormant(true, time.Now())
	b, _ := phasePipe(t)
	next, _, err := pc.AttachLane(0, 1, b)
	if err != nil {
		t.Fatal(err)
	}
	pc.DetachLane(slot, old)
	pkt := buildIPv4TCP(pc.AssignedIP, [4]byte{1}, 1000, 443, 1, 2, 0, nil)
	pc.ValidateAndDeliverInbound(old, DecodedItem{SubType: SubIPComplete, Data: pkt})
	assertNoPhasePin(t, pc.flowPin, pkt)
	if !pc.dormant.Load() || slot.health.State() == LaneConnecting || len(pc.engine.tun.(*PipeTun).OutChan()) != 1 {
		t.Fatal("old same-session data affected replacement or failed delivery")
	}
	pc.SetDormant(false, time.Now())
	// Stop a valid control frame inside the update, after setting peer dormancy.
	h := slot.health
	h.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pc.engine.handleServerControl(pc, next, slot, EncodeCtrlDormant(true, DormantModeKeepLane0), time.Now())
	}()
	until := time.Now().Add(time.Second)
	for !pc.dormant.Load() && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if pc.sessionMu.TryLock() {
		pc.sessionMu.Unlock()
		h.mu.Unlock()
		t.Fatal("session rotation could interleave with control update")
	}
	c, _ := phasePipe(t)
	attached := make(chan *laneConn, 1)
	go func() { lc, _, _ := pc.AttachLane(0, 2, c); attached <- lc }()
	h.mu.Unlock()
	<-done
	fresh := <-attached
	if fresh == nil {
		t.Fatal("new session rejected")
	}
	pc.engine.handleServerControl(pc, next, slot, EncodeCtrlDormant(true, DormantModeKeepLane0), time.Now())
	pc.DetachLane(slot, next)
	d, _ := phasePipe(t)
	if _, _, err := pc.AttachLane(0, 1, d); err == nil {
		t.Fatal("retired session returned")
	}
	if slot.active.Load() != fresh || pc.dormant.Load() || slot.health.Snapshot().Dormant || slot.health.State() == LaneConnecting {
		t.Fatal("stale session mutated replacement")
	}
}

func TestPhase1ProbeEOF(t *testing.T) {
	pc := phasePeer(t, DefaultConfig())
	e := pc.engine
	e.peerTable = &PeerTable{byPeerID: map[string]*PeerContext{pc.PeerID: pc}}
	e.serverTransport = &memTestServerTransport{peerID: pc.PeerID}
	for _, wire := range [][]byte{nil, {0}, {0, 1, 0xff}} {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			if len(wire) > 0 {
				b.Write(wire)
			}
		}()
		e.handleServerConn(context.Background(), a)
	}
	e.peerStore = &PeerStore{byID: map[string]PeerRecord{pc.PeerID: {ID: pc.PeerID}}}
	badMAC, err := EncodeCtrlLaneInit(CtrlLaneInitMsg{PeerID: pc.PeerID, TotalLanes: 1, SessionID: 1})
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := pc.lanes[0].ctrlPacker.PackBatch([]TFCItem{{SubType: SubControl, Data: badMAC}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := phasePipe(t)
	go func() { defer b.Close(); _, _ = b.WriteBlock(blocks[0]) }()
	e.handleServerConn(context.Background(), a.Conn)
	if sn := e.Snapshot(); sn.ProbeEOF != 1 || sn.FramingErrors != 3 || sn.StageFailures[StageLaneValidate] != 3 || pc.SessionID() != 0 {
		t.Fatalf("EOF=%d errors=%d", sn.ProbeEOF, sn.FramingErrors)
	}
}

func TestPhase1StandbyPriority(t *testing.T) {
	cfg := DefaultEntryFailoverConfig()
	cfg.ProbeStandbyInterval = Duration(time.Millisecond)
	m, err := NewEntryManager([]EntryConfig{{Name: "primary", Priority: 1}, {Name: "active", Priority: 2}, {Name: "backup", Priority: 3}}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.ForceFailover()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls := 0
	m.StandbyProbeLoop(ctx, nil, func(_ context.Context, e EntryConfig) bool {
		if e.Name != "primary" {
			t.Fatalf("probed %s", e.Name)
		}
		calls++
		return true
	}, nil, func(e EntryConfig) { cancel() })
	if calls != cfg.FailbackHealthyChecks || m.ActiveIndex() != 0 {
		t.Fatalf("calls=%d active=%d", calls, m.ActiveIndex())
	}
}

// Pause the first AttachLane at the table refresh, while the next session installs.
func TestPhase1T4PausedAttach(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 1
	pc := phasePeer(t, cfg)
	table := &PeerTable{byPeerID: map[string]*PeerContext{pc.PeerID: pc}}
	pc.engine.peerTable = table
	a, _ := phasePipe(t)
	b, _ := phasePipe(t)
	slot := pc.lanes[0]
	table.mu.Lock()
	locked := true
	defer func() {
		if locked {
			table.mu.Unlock()
		}
	}()
	start := func(sid uint64, c TransportConn) <-chan *laneConn {
		done := make(chan *laneConn, 1)
		go func() { lc, _, _ := pc.AttachLane(0, sid, c); done <- lc }()
		until := time.Now().Add(time.Second)
		for time.Now().Before(until) {
			if lc := slot.active.Load(); lc != nil && lc.sessionID == sid {
				return done
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("session %d failed to install", sid)
		return nil
	}
	first := start(1, a)
	second := start(2, b)
	table.mu.Unlock()
	locked = false
	old, fresh := <-first, <-second
	if old == nil || fresh == nil || !old.draining.Load() || slot.active.Load() != fresh || pc.SessionID() != 2 {
		t.Fatal("old attach reclaimed slot")
	}
	pc.DetachLane(slot, old)
	if slot.health.State() != LaneHealthy || slot.active.Load() != fresh {
		t.Fatal("old detach affected active slot")
	}
}

func TestPhase1PendingFragmentsAndFailover(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TFC = TFCConfig{Profile: TFCProfileCBR, MaxBlock: 1360, FixedBlockSize: 1360}
	cfg.Lanes = 2
	lanes := phaseSlots(t, cfg)
	src, dst := lanes[0], lanes[1]
	dst.active.Store(&laneConn{})
	when := time.Now().Add(-time.Second)
	p := outboundPacket{subType: SubIPComplete, data: make([]byte, 1380), enqueuedAt: when}
	if !src.enqueue(p) || !failoverPacketAcrossLanes(lanes, src, <-src.sendCh, (*laneSlot).enqueue) {
		t.Fatal("failover rejected")
	}
	if src.queue.Load().pending.Load() != 0 || dst.queue.Load().pending.Load() != 1380 {
		t.Fatal("ownership transfer failed")
	}
	p = <-dst.sendCh
	blocks, err := dst.shaper.pack([]queuedItem{{TFCItem: TFCItem{SubType: p.subType, Data: p.data}, owner: p.owner, enqueuedAt: p.enqueuedAt}})
	if err != nil || len(blocks) != 2 {
		t.Fatalf("expected two blocks, got %d err=%v", len(blocks), err)
	}
	if len(blocks[0].starts) != 1 || blocks[0].starts[0] != when || len(blocks[1].starts) != 0 {
		t.Fatal("fragment sojourn was lost or counted twice")
	}
	blocks[0].release()
	if p.owner.pending.Load() != 1380 {
		t.Fatal("early decrement")
	}
	blocks[1].release()
	if p.owner.pending.Load() != 0 {
		t.Fatal("final fragment did not release payload")
	}
	for range cfg.BulkECNThreshold {
		dst.shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: []byte{1}})
	}
	if !dst.congested(cfg) {
		t.Fatal("ignored shaper backlog")
	}
	for range cfg.BulkECNThreshold {
		<-dst.shaper.inCh
	}
	for range cfg.BulkECNThreshold / 2 {
		if !dst.enqueue(outboundPacket{subType: SubIPComplete, data: make([]byte, 2*cfg.TunMTU)}) {
			t.Fatal("byte threshold packet rejected")
		}
	}
	if !dst.congested(cfg) {
		t.Fatal("ignored pending bytes")
	}
	dst.discardQueued()
	if p.owner.pending.Load() != 0 {
		t.Fatal("byte threshold backlog not released")
	}
}

func TestPhase1T2BlackholeWithInboundPackets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 1
	cfg.TFC.Profile = TFCProfilePerf
	cfg.Health.ActiveTxWindow = 40 * time.Millisecond
	cfg.Health.TxSilenceProbe = 160 * time.Millisecond
	cfg.Health.PongTimeout = 140 * time.Millisecond
	pc := phasePeer(t, cfg)
	a, b := phasePipe(t)
	lc, s, err := pc.AttachLane(0, 1, a)
	if err != nil {
		t.Fatal(err)
	}
	answerPhasePing(t, pc, lc, b, time.Second)
	go pc.engine.serverReadLoop(pc, lc, s, nil)
	pc.RouteOutboundPacket(buildIPv4ICMP([4]byte{1}, pc.AssignedIP, nil))
	if data, err := b.ReadBlock(); err != nil || !blockContainsDataSubEntry(data) {
		t.Fatalf("short packet: %v", err)
	}
	blocks, err := s.ctrlPacker.PackBatch([]TFCItem{{SubType: SubIPComplete, Data: buildIPv4ICMP(pc.AssignedIP, [4]byte{1}, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, err := b.WriteBlock(blocks[0]); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-pc.engine.tun.(*PipeTun).OutChan():
			}
		}
	}()
	for range 2 {
		data, err := b.ReadBlock()
		if err != nil {
			t.Fatal(err)
		}
		entries, _, err := UnpackRawSubEntries(data)
		if err != nil || len(entries) != 1 || entries[0].SubType != SubControl || entries[0].Payload[0] != CtrlPing {
			t.Fatalf("not a directed ping: %v", entries)
		}
	}
	if _, err := b.ReadBlock(); err == nil || s.active.Load() != nil || pc.stats.RxPackets.Load() < 10 || pc.engine.stats.BlackholeDetections.Load() != 1 {
		t.Fatalf("detection failed: %v %+v", err, s.health.Snapshot())
	}
}

func TestPhase1CancelBacklog(t *testing.T) {
	for _, profile := range []string{TFCProfileCBR, TFCProfileStealthBucket} {
		t.Run(profile, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Lanes, cfg.ExpressQueueCap = 1, 4
			cfg.TFC = TFCConfig{Profile: profile, QueueCap: 2, MaxBlock: 1360,
				AggWindow: time.Second, CBRRatesBytesPerSec: []int{13600}}
			pc := phasePeer(t, cfg)
			a, b := phasePipe(t)
			lc, slot, err := pc.AttachLane(0, 1, a)
			if err != nil {
				t.Fatal(err)
			}
			answerPhasePing(t, pc, lc, b, time.Second)
			owner := slot.queue.Load()
			if profile == TFCProfileCBR {
				pc.RouteOutboundPacket(buildIPv4ICMP([4]byte{1}, pc.AssignedIP, make([]byte, 1352)))
				if blk, err := b.ReadBlock(); err != nil || blk[0] != SubIPFragStart {
					t.Fatalf("expected first fragment: %v", err)
				}
			}
			for range 30 {
				slot.enqueue(outboundPacket{subType: SubIPComplete, data: make([]byte, 50), enqueuedAt: time.Now()})
			}
			pc.Revoke()
			pc.Wait()
			if n := owner.pending.Load(); n != 0 || len(slot.sendCh)+len(slot.shaper.inCh) != 0 {
				t.Fatalf("pending=%d send=%d shaper=%d", n, len(slot.sendCh), len(slot.shaper.inCh))
			}
		})
	}
}

func TestPhase1DrainAndReload(t *testing.T) {
	pc := phasePeer(t, DefaultConfig())
	table := &PeerTable{engine: pc.engine, parentCtx: context.Background(),
		byPeerID: map[string]*PeerContext{pc.PeerID: pc}, byTunIP: map[[4]byte]*PeerContext{pc.AssignedIP: pc}}
	pc.engine.peerTable = table
	a, b := phasePipe(t)
	lc, slot, err := pc.AttachLane(0, 1, a)
	if err != nil {
		t.Fatal(err)
	}
	answerPhasePing(t, pc, lc, b, time.Second)
	for _, bad := range [][]byte{{CtrlDrain}, EncodeCtrlDrain(1)} {
		pc.engine.handleServerControl(pc, lc, slot, bad, time.Now())
		if slot.active.Load() != lc {
			t.Fatal("invalid Drain removed active lane")
		}
	}
	table.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pc.engine.handleServerControl(pc, lc, slot, EncodeCtrlDrain(0), time.Now())
	}()
	until := time.Now().Add(time.Second)
	for slot.active.Load() != nil && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	for !pc.sessionMu.TryLock() {
		if time.Now().After(until) {
			table.mu.Unlock()
			t.Fatal("Drain held session lock waiting for peer table")
		}
		time.Sleep(time.Millisecond)
	}
	pc.sessionMu.Unlock()
	table.mu.Unlock()
	<-done
	if slot.active.Load() != nil {
		t.Fatal("Drain held session lock waiting for peer table")
	}
	reloaded := make(chan error, 1)
	go func() {
		reloaded <- table.ensureActivePeer(PeerRecord{ID: pc.PeerID, AssignedIP: [4]byte{10, 0, 0, 3}})
	}()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
		defer table.CloseAll()
		if !pc.IsRevoked() || table.LookupByIP([4]byte{10, 0, 0, 3}) == nil {
			t.Fatal("peer not replaced")
		}
	case <-time.After(time.Second):
		t.Fatal("peer replacement deadlock")
	}
}

func assertNoPhasePin(t *testing.T, flows *FlowCoherencyTable, pkt []byte) {
	t.Helper()
	flows.mu.Lock()
	defer flows.mu.Unlock()
	if pin, _ := flows.findLocked(ParseAndClassify(pkt).SymFlowHash, time.Now()); pin != nil {
		t.Fatalf("old connection changed flow binding: %+v", pin)
	}
}

func phaseSlots(t *testing.T, cfg Config) []*laneSlot {
	t.Helper()
	lanes := make([]*laneSlot, cfg.Lanes)
	for i := range lanes {
		s, err := newLaneSlot(i, cfg, false, func(*laneSlot) func(shapedBlock) error { return func(shapedBlock) error { return nil } })
		if err != nil {
			t.Fatal(err)
		}
		s.health.OnConnected(time.Now())
		lanes[i] = s
	}
	return lanes
}

func TestPhase1ClientLateDataAndPong(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 2
	now := time.Now()
	d, err := NewDormantController(cfg.Lifecycle, now.Add(-2*cfg.Lifecycle.DormantAfter))
	if err != nil {
		t.Fatal(err)
	}
	d.Evaluate(now)
	e := &Engine{cfg: cfg, sessionID: 1, lanes: phaseSlots(t, cfg), dormant: d, stats: &Stats{}, flowPin: NewFlowCoherencyTable(0, 0), tun: NewPipeTun("client", 1380, 4)}
	s := e.lanes[0]
	old := &laneConn{slot: s, sessionID: 1}
	fresh := &laneConn{slot: s, sessionID: 1}
	s.active.Store(fresh)
	pkt := buildIPv4TCP([4]byte{1}, [4]byte{2}, 443, 1000, 1, TCPFlagSYN, 0, nil)
	e.deliverClientInboundIP(context.Background(), old, false, pkt, now)
	assertNoPhasePin(t, e.flowPin, pkt)
	if !d.IsDormant() || len(e.tun.(*PipeTun).OutChan()) != 1 {
		t.Fatal("old packet woke client or was not delivered")
	}
	seq, _, _ := s.health.TriggerProbe(now)
	echo := s.health.startProbe(seq, now)
	pong := EncodeCtrlPong(seq, echo)
	e.handleClientControl(old, s, pong, now.Add(time.Millisecond))
	if !s.health.Snapshot().ProbeInFlight || s.health.HasRTT() {
		t.Fatal("previous connection acknowledged current probe")
	}
	e.handleClientControl(fresh, s, pong, now.Add(10*time.Millisecond))
	if s.health.RTT() != 10*time.Millisecond {
		t.Fatal("current connection lost probe")
	}
}

func TestPhase1BulkFallback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 3
	for _, server := range []bool{false, true} {
		lanes := phaseSlots(t, cfg)
		e := &Engine{cfg: cfg, stats: &Stats{}, lanes: lanes}
		pc := &PeerContext{cfg: cfg, engine: e, lanes: lanes}
		send, enqueue := e.RouteOutboundPacket, e.enqueueClientOnSlot
		if server {
			send, enqueue = pc.RouteOutboundPacket, pc.enqueueOnSlot
		}
		a, b := lanes[1], lanes[2]
		a.active.Store(&laneConn{laneID: 1})
		b.active.Store(&laneConn{laneID: 2})
		send(buildIPv4UDP([4]byte{1}, [4]byte{2}, 1000, 53, nil))
		if len(a.sendCh) != 1 || len(b.sendCh) != 1 {
			t.Fatal("dual copies must use distinct bulk lanes")
		}
		(<-a.sendCh).release()
		(<-b.sendCh).release()
		b.active.Store(nil)
		for range cfg.BulkECNThreshold / 2 {
			a.enqueue(outboundPacket{subType: SubIPComplete, data: []byte{1}})
			a.shaper.Enqueue(TFCItem{SubType: SubIPComplete, Data: []byte{1}})
		}
		for _, retry := range []bool{false, true} {
			pkt := buildIPv4TCP([4]byte{1}, [4]byte{2}, 1, 2, 1, TCPFlagACK, ECNECT0, nil)
			if retry {
				b.enqueue(outboundPacket{subType: SubIPComplete, data: pkt})
				if !failoverPacketAcrossLanes(lanes, b, <-b.sendCh, enqueue) {
					t.Fatal("retry rejected")
				}
			} else {
				send(pkt)
			}
			if pkt[1]&3 != ECNCE || IPv4HeaderChecksum(pkt[:20]) != 0 {
				t.Fatalf("ECN missed server=%v retry=%v", server, retry)
			}
		}
		if e.stats.ECNMarked.Load() != 2 {
			t.Fatal("incorrect ECN count")
		}
		a.discardQueued()
		if a.queue.Load().pending.Load() != 0 || b.queue.Load().pending.Load() != 0 {
			t.Fatal("pending after discard")
		}
	}
}

func TestPhase1ProbeWriteOrder(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 1
	cfg.TFC.Profile = TFCProfilePerf
	s := phaseSlots(t, cfg)[0]
	a, b := phasePipe(t)
	lc := newLaneConn(s, "peer", 1, "", a, false, RollTarget{})
	s.active.Store(lc)
	e := &Engine{sessionID: 1}
	b.SetReadDeadline(time.Now().Add(time.Second))
	write := func(block shapedBlock) {
		t.Helper()
		done := make(chan error, 1)
		go func() { _, err := lc.writeBlock(block); done <- err }()
		if _, err := b.ReadBlock(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	write(shapedBlock{data: []byte{SubChaffEnd}})
	write(shapedBlock{data: []byte{SubControl, 0, 1, CtrlKeepalive}})
	if !s.health.unackedTxSince.IsZero() {
		t.Fatal("chaff/control started TX clock")
	}
	payload := shapedBlock{owner: s.queue.Load(), data: []byte{SubIPComplete, 0, 1, 1}}
	write(payload)
	if s.health.unackedTxSince.IsZero() {
		t.Fatal("client write missed TX")
	}
	lc.writeMu.Lock()
	at := time.Now().Add(cfg.Health.TxSilenceProbe)
	_, act := s.evaluate(at)
	for range 10 {
		s.evaluate(at.Add(2 * cfg.Health.PongTimeout))
	}
	before := s.health.Snapshot()
	unlock := time.Now()
	lc.writeMu.Unlock()
	if !act.SendPing || before.PingsSent != 0 || before.MissedPongs != 0 {
		t.Fatalf("probe advanced while waiting: %+v", before)
	}
	block, err := b.ReadBlock()
	if err != nil {
		t.Fatal(err)
	}
	seq, mono, err := DecodeCtrlPing(block[SubEntryHeaderLen:])
	if err != nil || seq != act.PingSeq || s.health.monoEpoch.Add(time.Duration(mono)).Before(unlock) {
		t.Fatal("RTT included the lock wait")
	}
	write(payload)
	after := s.health.Snapshot().LastTxAt
	e.handleClientControl(lc, s, EncodeCtrlPong(seq, mono), time.Now())
	if s.health.unackedTxSince != after || s.health.Snapshot().PingsSent != 1 {
		t.Fatal("Pong cleared a post-Ping write or duplicate probe")
	}
}

func TestPhase1RetiredWrite(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 1
	cfg.TFC.Profile = TFCProfilePerf
	cfg.Health.PongTimeout = 150 * time.Millisecond
	pc := phasePeer(t, cfg)
	a, b := phasePipe(t)
	old, slot, err := pc.AttachLane(0, 1, a)
	if err != nil {
		t.Fatal(err)
	}
	answerPhasePing(t, pc, old, b, time.Second)
	owner := slot.queue.Load()
	pc.RouteOutboundPacket(buildIPv4ICMP([4]byte{1}, pc.AssignedIP, nil))
	// The first write is already partially on the wire. The second cannot start yet.
	var prefix [1]byte
	if _, err := b.Read(prefix[:]); err != nil {
		t.Fatal(err)
	}
	queued := make(chan error, 1)
	go func() {
		_, err := old.writeBlock(shapedBlock{owner: owner, data: []byte{SubIPComplete, 0, 1, 1}})
		queued <- err
	}()
	c, d := phasePipe(t)
	fresh, _, err := pc.AttachLane(0, 2, c)
	if err != nil {
		t.Fatal(err)
	}
	answerPhasePing(t, pc, fresh, d, time.Second)
	select {
	case err := <-queued:
		if err != nil {
			t.Fatalf("retired block reached closed socket: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("retired writer did not exit")
	}
	until := time.Now().Add(time.Second)
	for owner.pending.Load() != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if owner.pending.Load() != 0 || slot.queue.Load().pending.Load() != 0 || slot.active.Load() != fresh || !slot.health.HasRTT() {
		t.Fatalf("timeout corrupted replacement or leaked payload: %+v", slot.snapshot(time.Now()))
	}
}

func TestPhase1DualProfileCaps(t *testing.T) {
	for _, tc := range []struct {
		cfg      TFCConfig
		capacity int
	}{
		{TFCConfig{Profile: TFCProfilePerf, MaxBlock: 1424}, MaxPayloadSize},
		{TFCConfig{Profile: TFCProfileCBR, MaxBlock: 1424, FixedBlockSize: 1360}, 1360},
		{TFCConfig{Profile: TFCProfileStealthBucket, MaxBlock: 1424, Buckets: []int{256, 1024}}, 1024},
	} {
		c := tc.cfg
		limit := tc.capacity - SubEntryHeaderLen - 2
		if !canDualSend(c.Profile, c.packCap(), limit) || canDualSend(c.Profile, c.packCap(), limit+1) {
			t.Fatalf("%s: bad dual boundary at %d", c.Profile, limit)
		}
	}
	if canDualSend(TransportConnectIP, MaxPayloadSize, 40) {
		t.Fatal("dual send enabled on CONNECT-IP")
	}
}
