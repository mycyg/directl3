package directl3

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

func open2B(t *testing.T, p *phasePair, ids ...int) {
	t.Helper()
	for _, id := range ids {
		if err := p.open(id, nil); err != nil {
			t.Fatal(id, err)
		}
		phaseWait(t, func() bool { return p.pc.lanes[id].usable() != nil })
	}
}
func take2B(t *testing.T, s *laneSlot) outboundPacket {
	t.Helper()
	select {
	case pkt := <-s.sendCh:
		return pkt
	default:
		t.Fatalf("missing packet on lane %d", s.id)
		return outboundPacket{}
	}
}
func switch2B(t *testing.T, p *phasePair, id uint8, gen uint32) {
	t.Helper()
	if _, ok := p.e.ForceFailover(p.ctx); !ok {
		t.Fatal("switch refused")
	}
	p.wait(id, gen)
}

func TestPhase2BT8(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	open2B(t, p, 1, 2, 3)
	switch2B(t, p, 2, 2)
	e := p.e
	src, dst := p.pc.AssignedIP, [4]byte{8, 8, 8, 8}
	udp := func(port uint16, n int) []byte { return buildIPv4UDP(src, dst, port, 443, make([]byte, n-28)) }
	check := func(data []byte, id int) {
		t.Helper()
		e.RouteOutboundPacket(data)
		pkt := take2B(t, e.lanes[id])
		defer pkt.release()
		if pkt.epoch != (PacketEpoch{e.SessionID(), 2, 2}) || pkt.subType != SubIPComplete || !bytes.Equal(data, pkt.data) {
			t.Fatalf("wrong route on %d", id)
		}
		if ParseAndClassify(data).Proto == ProtoUDP && !pkt.immediate {
			t.Error("UDP aggregation delay")
		}
	}
	check(udp(5000, 100), 3)
	open2B(t, p, 4)
	check(udp(5000, 1200), 3)
	for range 10 {
		check(udp(5001, 100), 4)
		check(udp(5001, 1200), 4)
	}
	// First legal inbound learns the actual lane, later packets do not repin.
	reply := buildIPv4UDP(dst, src, 443, 5002, nil)
	for _, id := range []int{3, 4} {
		e.clientData(p.ctx, e.lanes[id].usable(), DecodedItem{SubType: SubIPComplete, Data: reply}, time.Now())
	}
	check(udp(5002, 100), 3)
	before := e.udp
	dns := buildIPv4UDP(src, dst, 1000, 53, make([]byte, 72))
	for _, flags := range []uint16{0x2000, 10} {
		f := bytes.Clone(dns)
		binary.BigEndian.PutUint16(f[4:6], 342)
		binary.BigEndian.PutUint16(f[6:8], flags)
		check(f, 4)
	}
	if e.udp != before {
		t.Fatal("IPv4 fragments created flow entries")
	}
	syn := buildIPv4TCP(src, dst, 3000, 443, 1, TCPFlagSYN, 0, nil)
	for _, data := range [][]byte{dns, syn} {
		e.RouteOutboundPacket(data)
		a, b := take2B(t, e.lanes[3]), take2B(t, e.lanes[4])
		if a.subType != SubDualIP || b.subType != SubDualIP || a.dedupID != b.dedupID {
			t.Fatal("dual")
		}
		a.release()
		b.release()
	}
	for range 30 {
		check(buildIPv4TCP(src, dst, 3000, 443, 2, TCPFlagACK, 0, make([]byte, 1100)), 4)
	}
	e.RouteOutboundPacket(udp(5001, 100))
	s := e.lanes[4]
	if !failoverPacketAcrossLanes(e.lanes, s, take2B(t, s), e.enqueueClientOnSlot) {
		t.Fatal("no JP retry")
	}
	retry := take2B(t, e.lanes[3])
	if !retry.retried || failoverPacketAcrossLanes(e.lanes, e.lanes[3], retry, e.enqueueClientOnSlot) {
		t.Fatal("retry budget")
	}
	p.pc.RouteOutboundPacket(buildIPv4UDP(dst, src, 53, 3333, nil))
	phaseWait(t, func() bool { return p.pc.lanes[3].txBytes.Load() > 0 && p.pc.lanes[4].txBytes.Load() > 0 })
	for i := range 3 {
		if len(e.lanes[i].sendCh) != 0 || p.pc.lanes[i].txBytes.Load() != 0 || !e.lanes[i].usable().Verified() {
			t.Fatalf("HK lane %d leaked or unavailable", i)
		}
	}
}

func TestPhase2BT9CBR(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhasePair(t, false, false)
		p.boot(1)
		open2B(t, p, 3)
		e := p.e
		s := e.lanes[0]
		cfg := TFCConfig{Profile: TFCProfileCBR, FixedBlockSize: 1360, CBRRatesBytesPerSec: []int{13600}}
		sh, err := newShaper(cfg, s.shaper.emit)
		if err != nil {
			t.Fatal(err)
		}
		dns := buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 4000, 53, make([]byte, 800))
		var ids []uint16
		for i := range 4 {
			e.RouteOutboundPacket(bytes.Clone(dns))
			if i == 3 {
				break
			}
			pkt := take2B(t, s)
			ids = append(ids, pkt.dedupID)
			if err := sh.enqueue(p.ctx, pkt.queued()); err != nil {
				t.Fatal(err)
			}
		}
		go sh.Run(p.ctx)
		synctest.Wait()
		time.Sleep(101 * time.Millisecond)
		synctest.Wait()
		if len(sh.inCh) != 1 || len(s.sendCh) != 1 || p.pc.stats.RxPackets.Load() != 1 {
			t.Fatal("expected pending block plus both queues")
		}
		switch2B(t, p, 2, 2)
		go e.clientLaneWriteLoop(p.ctx, s)
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		if len(e.lanes[3].sendCh) != 3 || s.queue.Load().pending.Load() != 0 || p.pc.stats.RxPackets.Load() != 1 {
			t.Fatal("stale block escaped or retry lost")
		}
		seen := map[uint16]bool{}
		for range 3 {
			pkt := take2B(t, e.lanes[3])
			if !pkt.retried || pkt.subType != SubDualIP || pkt.epoch.PathID != 2 || pkt.epoch.Generation != 2 {
				t.Fatal("bad retry")
			}
			seen[pkt.dedupID] = true
			pkt.release()
		}
		if !seen[ids[1]] || !seen[ids[2]] || len(seen) != 3 {
			t.Fatal("dedup ID changed")
		}
		p.pc.ValidateAndDeliverInbound(p.pc.lanes[3].usable(), DecodedItem{SubType: SubDualIP, DedupID: ids[0], Data: dns})
		if p.pc.stats.DedupHits.Load() != 1 || len(p.pc.engine.tun.(*PipeTun).OutChan()) != 1 {
			t.Fatal("dedup window reset")
		}
	})
}

func TestPhase2BT9WriteLock(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	open2B(t, p, 3)
	e := p.e
	s := e.lanes[0]
	lc := s.usable()
	e.RouteOutboundPacket(buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 1, 2, nil))
	pkt := take2B(t, s)
	blocks, err := s.shaper.pack([]queuedItem{pkt.queued()})
	if err != nil {
		t.Fatal(err)
	}
	lc.writeMu.Lock()
	done := make(chan struct{})
	go func() { defer close(done); e.emitClientShapedBlock(s, blocks[0]) }()
	select {
	case <-done:
		t.Fatal("write bypassed lock")
	case <-time.After(10 * time.Millisecond):
	}
	switch2B(t, p, 2, 2)
	lc.writeMu.Unlock()
	<-done
	if s.txBytes.Load() != 0 || s.queue.Load().pending.Load() != 0 {
		t.Fatal("old write")
	}
	take2B(t, e.lanes[3]).release()
}

func TestPhase2BT9Fragment(t *testing.T) {
	for _, broken := range []bool{false, true} {
		p := newPhasePair(t, false, false)
		p.boot(1)
		open2B(t, p, 3)
		e := p.e
		s := e.lanes[0]
		old := s.usable()
		sh, err := newShaper(TFCConfig{Profile: TFCProfileCBR, FixedBlockSize: 1360}, s.shaper.emit)
		if err != nil {
			t.Fatal(err)
		}
		data := buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 1, 2, make([]byte, 1352))
		e.RouteOutboundPacket(data)
		e.RouteOutboundPacket(buildIPv4ICMP(p.pc.AssignedIP, [4]byte{1}, nil))
		blocks, err := sh.pack([]queuedItem{take2B(t, s).queued(), take2B(t, s).queued()})
		if err != nil || len(blocks) != 3 || blocks[0].data[0] != SubIPFragStart {
			t.Fatal(len(blocks), err)
		}
		e.emitClientShapedBlock(s, blocks[0])
		switch2B(t, p, 2, 2)
		if broken {
			if err := p.open(0, old); err != nil {
				t.Fatal(err)
			}
			old.conn.Close()
		}
		for _, b := range blocks[1:] {
			e.emitClientShapedBlock(s, b)
		}
		if broken {
			if !old.closed.Load() || e.stats.FragmentChainDrops.Load() != 1 || p.pc.stats.RxPackets.Load() != 0 || s.active.Load() == old {
				t.Fatal("broken chain escaped")
			}
		} else {
			phaseWait(t, func() bool { return p.pc.stats.RxPackets.Load() == 1 })
			if !bytes.Equal(<-p.pc.engine.tun.(*PipeTun).OutChan(), data) {
				t.Fatal("reassembly")
			}
		}
		if s.queue.Load().pending.Load() != 0 || len(e.lanes[3].sendCh) != 1 {
			t.Fatal("fragment accounting")
		}
		if take := take2B(t, e.lanes[3]); len(take.data) != 28 {
			t.Fatal("wrong retry")
		} else {
			take.release()
		}
	}
}

func TestPhase2BT11(t *testing.T) {
	for _, bulkOnly := range []bool{false, true} {
		p := newPhasePair(t, false, false)
		e := p.e
		cfg := e.cfg.Lifecycle
		cfg.DormantMode = DormantModeKeepLane0
		var err error
		e.dormant, err = NewDormantController(cfg, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		p.boot(1)
		open2B(t, p, 1, 2, 3)
		switch2B(t, p, 2, 2)
		open2B(t, p, 4)
		survivor := 3
		if bulkOnly {
			survivor = 4
			e.detachClientConnOnError(p.ctx, e.lanes[3], e.lanes[3].usable())
		}
		now := time.Now().Add(2 * cfg.DormantAfter)
		e.applyDormantTransition(p.ctx, e.dormant.Evaluate(now), now)
		phaseWait(t, func() bool { return p.pc.dormant.Load() && p.pc.ActiveLaneCount() == 1 })
		if e.ActiveLaneCount() != 1 || e.lanes[survivor].usable() == nil || !e.clientLaneShouldBeOpen(e.lanes[3]) || e.clientLaneShouldBeOpen(e.lanes[0]) {
			t.Fatal("wrong dormant survivor")
		}
		if bulkOnly {
			caps := p.l.caps.Load()
			open2B(t, p, 3)
			if p.l.caps.Load() != caps+1 || e.lanes[3].usable() == nil || !e.lanes[3].health.HasRTT() || e.lanes[4].active.Load() != nil {
				t.Fatal("dormant Express verification")
			}
		}
		pkt := buildIPv4UDP([4]byte{1}, p.pc.AssignedIP, 1, 2, nil)
		p.pc.RouteOutboundPacket(pkt)
		select {
		case got := <-e.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, pkt) || e.dormant.IsDormant() || p.pc.dormant.Load() {
				t.Fatal("server wake failed")
			}
			if e.clientLaneShouldBeOpen(e.lanes[0]) || !e.clientLaneShouldBeOpen(e.lanes[4]) {
				t.Fatal("standby preceded active recovery")
			}
			open2B(t, p, 4)
			if !e.clientLaneShouldBeOpen(e.lanes[0]) {
				t.Fatal("standby was not resumed")
			}
		case <-time.After(time.Second):
			t.Fatal("server wake timeout")
		}
	}
}

func TestPhase2BDormantInitialPing(t *testing.T) {
	pc := phasePeer(t, DefaultConfig())
	for i := range 2 {
		a, b := phasePipe(t)
		lc, s, err := pc.AttachLane(0, 123, a)
		if err != nil {
			t.Fatal(err)
		}
		answerPhasePing(t, pc, lc, b, time.Second)
		if !lc.Verified() || !s.health.HasRTT() {
			t.Fatal("missing initial probe")
		}
		if i == 0 {
			pc.SetDormant(true, time.Now())
			pc.DetachLane(s, lc)
		}
	}
	if !pc.dormant.Load() {
		t.Fatal("verification woke peer")
	}
}

func TestPhase2BRTTVar(t *testing.T) {
	s := makeTestHealthyLane(t, 3, 220*time.Millisecond, true, false, 10)
	h := s.health
	now := time.Unix(1700000010, 0)
	if h.networkScoreMs(0) != 220 || h.rttVar != 0 || h.samples != 1 {
		t.Fatal("first sample")
	}
	for i := 1; i <= 5; i++ {
		seq, stamp, ok := h.TriggerProbe(now)
		if !ok {
			t.Fatal("probe")
		}
		if _, ok := h.OnPong(seq, stamp, now.Add(h.RTT()+40*time.Millisecond)); !ok {
			t.Fatal("pong")
		}
		now = now.Add(time.Second)
		want := float64(220+10*i) + float64(min(i, 4))*.5*[]float64{10, 17.5, 23.125, 27.34375, 30.507812}[i-1]
		if h.networkScoreMs(0) != want || h.samples != uint64(i+1) {
			t.Fatalf("sample %d: %v want %v", i+1, h.networkScoreMs(0), want)
		}
	}
	slow := makeTestHealthyLane(t, 1, 400*time.Millisecond, true, false, 0)
	if selectBestCoherentLane([]*laneSlot{s, slow}, 0) != s {
		t.Fatal("duplicate sendCh penalty")
	}
	for len(s.sendCh) > 0 {
		<-s.sendCh
	}
	s.queue.Store(&payloadQueue{})
	at := time.Now().Add(-time.Second)
	s.enqueue(outboundPacket{subType: SubIPComplete, data: []byte{1}, enqueuedAt: at})
	pkt := take2B(t, s)
	if selectBestCoherentLane([]*laneSlot{s, slow}, 0) != slow {
		t.Fatal("hidden queue ignored")
	}
	pkt.owner.started(pkt.ticket)
	if pkt.owner.oldestWaitMs(time.Now()) != 0 || pkt.owner.pending.Load() != 1 {
		t.Fatal("write start vs completion")
	}
	pkt.release()
}

func TestPhase2BSockopt(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	open2B(t, p, 1, 3)
	check := func(s *laneSlot, low int, chaffOff bool) {
		t.Helper()
		s.mu.Lock()
		defer s.mu.Unlock()
		lc := s.usable()
		if lc == nil || lc.tune.EffectiveNotsentLowat() != low || s.shaper.IsDormant() != chaffOff || s.health.Snapshot().Dormant {
			t.Fatalf("lane %d tune/chaff", s.id)
		}
	}
	for _, lanes := range [][]*laneSlot{p.e.lanes, p.pc.lanes} {
		check(lanes[0], 16384, false)
		check(lanes[3], 96<<10, true)
	}
	switch2B(t, p, 2, 2)
	check(p.e.lanes[0], 96<<10, true)
	check(p.e.lanes[3], 96<<10, false)
	open2B(t, p, 4)
	for _, lanes := range [][]*laneSlot{p.e.lanes, p.pc.lanes} {
		check(lanes[3], 16384, false)
		check(lanes[4], 96<<10, false)
	}
	p.e.lanes[4].usable().Close()
	phaseWait(t, func() bool { return p.e.lanes[4].usable() == nil && p.pc.lanes[4].usable() == nil })
	check(p.e.lanes[3], 96<<10, false)
	check(p.pc.lanes[3], 96<<10, false)
	if (SocketTuneConfig{Role: RoleExpress, LaneID: 3, CongestionCtrl: "brutal"}).EffectiveCC() != "bbr" || (SocketTuneConfig{Role: RoleBulk, LaneID: 0, CongestionCtrl: "brutal"}).EffectiveCC() != "brutal" {
		t.Fatal("CC ignores role")
	}
}

func TestPhase2BUDPAssociativity(t *testing.T) {
	var table udpFlowTable
	a, b := makeTestHealthyLane(t, 0, time.Millisecond, true, false, 0), makeTestHealthyLane(t, 1, time.Millisecond, true, false, 0)
	v := legacyView([]*laneSlot{a, b})
	now := time.Now()
	flow := func(port uint16) PacketMeta {
		m := ParseAndClassify(buildIPv4UDP([4]byte{1}, [4]byte{2}, port, 444, nil))
		m.SymFlowHash = 7 // force a full hash collision
		return m
	}
	for i := range 4 {
		table.bind(flow(uint16(i+1)), now.Add(time.Duration(i)*time.Second), v, a)
	}
	table.bind(flow(1), now.Add(4*time.Second), v, nil)
	table.bind(flow(5), now.Add(5*time.Second), v, a)
	if table.bind(flow(1), now.Add(6*time.Second), v, nil) != a || table.bind(flow(2), now.Add(6*time.Second), v, nil) != b {
		t.Fatal("full tuple match or LRU failed")
	}
	if table.bind(flow(1), now.Add(66*time.Second), v, nil) != b {
		t.Fatal("idle TTL did not expire")
	}
}

func TestPhase2BT9EpochBatch(t *testing.T) {
	sh, err := newShaper(DefaultTFCConfig(), func(shapedBlock) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var batch []queuedItem
	for _, epoch := range []PacketEpoch{{1, 1, 1}, {1, 2, 1}, {1, 2, 2}, {2, 2, 2}} {
		batch = append(batch, queuedItem{TFCItem: TFCItem{Epoch: epoch, SubType: SubIPComplete, Data: []byte{1}}})
	}
	blocks, err := sh.pack(batch)
	if err != nil || len(blocks) != len(batch) {
		t.Fatal("mixed epochs", err)
	}
	for i, block := range blocks {
		if block.epoch != batch[i].Epoch {
			t.Fatal("lost epoch")
		}
	}
}

func TestPhase2BT9PendingRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhasePair(t, false, false)
		p.boot(1)
		open2B(t, p, 3, 4)
		e := p.e
		e.RouteOutboundPacket(buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 1, 53, nil))
		pkt := take2B(t, e.lanes[0])
		// phaseWire drops the first JP ACK for generation 7.
		e.pathMu.Lock()
		e.path.IssuedGen = 6
		e.pathMu.Unlock()
		p.l.fault.Store(dropACK)
		if _, ok := e.ForceFailover(p.ctx); !ok {
			t.Fatal("switch")
		}
		synctest.Wait()
		if e.PathState().Pending == nil || !failoverPacketAcrossLanes(e.lanes, e.lanes[0], pkt, e.enqueueClientOnSlot) || pkt.owner.pending.Load() != int64(len(pkt.data)) {
			t.Fatal("retry not held while awaiting ACK")
		}
		p.wait(2, 7)
		got := take2B(t, e.lanes[3])
		if got.dedupID != pkt.dedupID || !got.retried || pkt.owner.pending.Load() != 0 {
			t.Fatal("bad retry after ACK")
		}
		got.release()
	})
}

func TestPhase2BT9HeldFragment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhasePair(t, false, false)
		p.boot(1)
		open2B(t, p, 3)
		e, s := p.e, p.e.lanes[0]
		sh, err := newShaper(TFCConfig{Profile: TFCProfileCBR, FixedBlockSize: 1360}, s.shaper.emit)
		if err != nil {
			t.Fatal(err)
		}
		data := buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 1, 2, make([]byte, 1352))
		e.RouteOutboundPacket(data)
		blocks, err := sh.pack([]queuedItem{take2B(t, s).queued()})
		if err != nil || len(blocks) != 2 {
			t.Fatal(len(blocks), err)
		}
		e.pathMu.Lock()
		e.path.IssuedGen = 6
		e.pathMu.Unlock()
		p.l.fault.Store(dropACK)
		if _, ok := e.ForceFailover(p.ctx); !ok {
			t.Fatal("switch")
		}
		synctest.Wait()
		for _, b := range blocks {
			e.emitClientShapedBlock(s, b)
		}
		if q := s.queue.Load(); q.pending.Load() != 1380 || q.oldestWaitMs(time.Now().Add(time.Second)) < 1000 {
			t.Errorf("discarded tail released held packet: pending=%d", q.pending.Load())
		}
		p.wait(2, 7)
		got := take2B(t, e.lanes[3])
		if !got.retried || !bytes.Equal(got.data, data) || got.owner.pending.Load() != 1380 || s.queue.Load().pending.Load() != 0 {
			t.Fatal("whole packet ownership not transferred")
		}
		got.release()
	})
}

func TestPhase2BT8DualRetry(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	open2B(t, p, 1, 3, 4)
	e := p.e
	dns := buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 1, 53, nil)
	e.RouteOutboundPacket(dns)
	a, b := e.lanes[0], e.lanes[1]
	e.detachClientConnOnError(p.ctx, b, b.usable())
	failoverPacketAcrossLanes(e.lanes, b, take2B(t, b), e.enqueueClientOnSlot)
	if len(a.sendCh) != 1 {
		t.Errorf("duplicate sent to primary lane: %d", len(a.sendCh))
	}
	a.discardQueued()
	open2B(t, p, 1)
	hello := buildIPv4TCP(p.pc.AssignedIP, [4]byte{1}, 3000, 443, 1, TCPFlagACK, 0, []byte{0x16, 3, 1, 0, 1, 1})
	e.RouteOutboundPacket(hello)
	switch2B(t, p, 2, 2)
	for _, s := range []*laneSlot{a, b} {
		if !failoverPacketAcrossLanes(e.lanes, s, take2B(t, s), e.enqueueClientOnSlot) {
			t.Fatal("missing retry")
		}
	}
	x, y := take2B(t, e.lanes[3]), take2B(t, e.lanes[4])
	defer x.release()
	defer y.release()
	if x.dedupID != y.dedupID {
		t.Fatal("dedup ID mismatch")
	}
	e.flowPin.mu.Lock()
	defer e.flowPin.mu.Unlock()
	entry, _ := e.flowPin.findLocked(ParseAndClassify(hello).SymFlowHash, time.Now())
	if entry == nil || entry.txBytes != len(hello) {
		t.Errorf("dual retry charged TCP twice: %+v", entry)
	}
}

func TestPhase2BT8FragmentDuringBulkArrival(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	open2B(t, p, 3)
	switch2B(t, p, 2, 2)
	e := p.e
	frag := buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 1, 53, make([]byte, 72))
	binary.BigEndian.PutUint16(frag[4:6], 342)
	binary.BigEndian.PutUint16(frag[6:8], 0x2000)
	e.RouteOutboundPacket(bytes.Clone(frag))
	take2B(t, e.lanes[3]).release()
	open2B(t, p, 4)
	binary.BigEndian.PutUint16(frag[6:8], 10)
	e.RouteOutboundPacket(frag)
	take2B(t, e.lanes[3]).release()
	if len(e.lanes[4].sendCh) > 0 || e.udp != (udpFlowTable{}) {
		t.Fatal("split route or five-tuple pollution")
	}
}

func TestPhase2BLegacyRoute(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lanes = 4
	lanes := phaseSlots(t, cfg)
	for i, s := range lanes {
		s.active.Store(&laneConn{laneID: i, slot: s})
	}
	e := &Engine{cfg: cfg, lanes: lanes, stats: &Stats{}}
	pc := &PeerContext{cfg: cfg, lanes: lanes, engine: e}
	for _, send := range []func([]byte){e.RouteOutboundPacket, pc.RouteOutboundPacket} {
		data := buildIPv4UDP([4]byte{1}, [4]byte{2}, 8000, 443, nil)
		send(data)
		if len(lanes[0].sendCh) != 1 {
			t.Error("v1.1 short UDP missed Lane 0")
		}
		for _, s := range lanes {
			s.discardQueued()
		}
	}
}

func TestPhase2BT11WakeDuringDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhasePair(t, false, false)
		e := p.e
		cfg := e.cfg.Lifecycle
		cfg.DormantMode = DormantModeKeepLane0
		var err error
		e.dormant, err = NewDormantController(cfg, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		p.boot(1)
		open2B(t, p, 1)
		bulk := e.lanes[1].usable()
		bulk.writeMu.Lock()
		now := time.Now().Add(2 * cfg.DormantAfter)
		tr := e.dormant.Evaluate(now)
		done := make(chan struct{})
		go func() { defer close(done); e.applyDormantTransition(p.ctx, tr, now) }()
		for e.lanes[1].active.Load() != nil {
			select {
			case <-done:
				bulk.writeMu.Unlock()
				t.Fatal("Bulk was not drained")
			default:
				runtime.Gosched()
			}
		}
		e.RouteOutboundPacket(buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 1, 2, nil))
		bulk.writeMu.Unlock()
		<-done
		synctest.Wait()
		if p.pc.dormant.Load() || e.dormant.IsDormant() || p.pc.lanes[0].shaper.IsDormant() {
			t.Fatal("late sleep notification overrode wake")
		}
		take2B(t, e.lanes[0]).release()
	})
}

type pauseDeadline2B struct {
	*memBlockConn
	started, resume chan struct{}
}

func (c *pauseDeadline2B) SetWriteDeadline(at time.Time) error {
	if !at.IsZero() {
		close(c.started)
		<-c.resume
	}
	return c.memBlockConn.SetWriteDeadline(at)
}

func TestPhase2BLegacyConnectIPReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Lanes, cfg.Transport = 1, TransportConnectIP
		pc := phasePeer(t, cfg)
		a, _ := phasePipe(t)
		old := &pauseDeadline2B{a, make(chan struct{}), make(chan struct{})}
		_, s, err := pc.AttachLane(0, 1, old)
		if err != nil {
			t.Fatal(err)
		}
		pkt := buildIPv4ICMP([4]byte{1}, pc.AssignedIP, nil)
		pc.RouteOutboundPacket(pkt)
		<-old.started
		b, remote := phasePipe(t)
		if _, _, err = pc.AttachLane(0, 1, b); err != nil {
			t.Fatal(err)
		}
		close(old.resume)
		remote.SetReadDeadline(time.Now().Add(time.Second))
		got, err := remote.ReadBlock()
		if err != nil || !bytes.Equal(got, pkt) {
			t.Fatalf("unwritten IP lost on replacement: %v", err)
		}
		synctest.Wait()
		if s.queue.Load().pending.Load() != 0 {
			t.Fatal("raw packet still pending")
		}
	})
}

func TestPhase2BT8BulkLoss(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	open2B(t, p, 1, 2, 3)
	e := p.e
	data := buildIPv4UDP(p.pc.AssignedIP, [4]byte{1}, 5000, 443, nil)
	e.RouteOutboundPacket(bytes.Clone(data))
	failed, next := e.lanes[1], e.lanes[2]
	if len(next.sendCh) > 0 {
		failed, next = next, failed
	}
	pkt := take2B(t, failed)
	e.detachClientConnOnError(p.ctx, failed, failed.usable())
	if !failoverPacketAcrossLanes(e.lanes, failed, pkt, e.enqueueClientOnSlot) {
		t.Fatal("retry failed")
	}
	e.RouteOutboundPacket(data)
	if len(next.sendCh) != 2 || len(e.lanes[0].sendCh) != 0 || len(e.lanes[3].sendCh) != 0 {
		t.Fatalf("UDP retry separated from flow: Express=%d Bulk=%d", len(e.lanes[0].sendCh), len(next.sendCh))
	}
	next.discardQueued()
}

func TestPhase2BT9SamePathRecovery(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	e, s := p.e, p.e.lanes[0]
	data := buildIPv4TCP(p.pc.AssignedIP, [4]byte{1}, 3000, 443, 2, TCPFlagACK, 0, make([]byte, 1000))
	e.RouteOutboundPacket(data)
	old := take2B(t, s)
	e.pathMu.Lock()
	e.issueLocked(s.usable())
	e.pathMu.Unlock()
	p.wait(1, 2)
	if !failoverPacketAcrossLanes(e.lanes, s, old, e.enqueueClientOnSlot) {
		t.Fatal("same path recovery failed")
	}
	take2B(t, s).release()
	e.flowPin.mu.Lock()
	defer e.flowPin.mu.Unlock()
	entry, _ := e.flowPin.findLocked(ParseAndClassify(data).SymFlowHash, time.Now())
	if entry == nil || entry.txBytes != len(data) {
		t.Fatalf("same-path recovery charged TCP twice: %+v", entry)
	}
}

func TestPhase2BT9EpochBoundary(t *testing.T) {
	for _, profile := range []string{TFCProfileStealthBucket, TFCProfileCBR} {
		t.Run(profile, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				blocks := make(chan shapedBlock, 3)
				sh, err := newShaper(TFCConfig{Profile: profile, FixedBlockSize: 1360, CBRRatesBytesPerSec: []int{13600}, DisableGapChaff: true, AggWindow: time.Second}, func(b shapedBlock) error { blocks <- b; return nil })
				if err != nil {
					t.Fatal(err)
				}
				for i, n := range []int{800, 800, 100} {
					if !sh.Enqueue(TFCItem{Epoch: PacketEpoch{1, uint32(min(i+1, 2)), 1}, SubType: SubIPComplete, Data: make([]byte, n)}) {
						t.Fatal("enqueue")
					}
				}
				go sh.Run(t.Context())
				synctest.Wait()
				if profile == TFCProfileCBR {
					time.Sleep(201 * time.Millisecond)
				}
				synctest.Wait()
				if profile == TFCProfileStealthBucket {
					if len(blocks) != 1 {
						t.Fatalf("new epoch shared old flush: %d blocks", len(blocks))
					}
					time.Sleep(time.Second)
					synctest.Wait()
				}
				if len(blocks) != 2 {
					t.Fatalf("got %d blocks, want 2", len(blocks))
				}
				first, second := <-blocks, <-blocks
				if first.epoch.Generation != 1 || second.epoch.Generation != 2 || len(second.items) != 2 {
					t.Fatal("second batch borrowed first epoch's budget")
				}
			})
		})
	}
}
