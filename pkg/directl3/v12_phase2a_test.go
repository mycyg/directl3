package directl3

import (
	"bytes"
	"context"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func phaseLayout() []LaneSpec {
	return []LaneSpec{{0, 1, RoleExpress}, {1, 1, RoleBulk}, {2, 1, RoleBulk}, {3, 2, RoleExpress}, {4, 2, RoleBulk}}
}

func TestPhase2AFrameLayout(t *testing.T) {
	for _, m := range []CtrlPathStateMsg{{PathCAP, 0, 0}, {PathCAPAck, 4, 0x12345678}, {PathSet, 2, 17}, {PathAck, 2, 17}} {
		b, err := EncodeCtrlPathState(m)
		if err != nil || len(b) != 7 || b[0] != 7 || b[1] != m.Flags || b[2] != m.PathID {
			t.Fatal(b, err)
		}
		if m.Flags == PathSet && !bytes.Equal(b, []byte{7, 1, 2, 0, 0, 0, 17}) {
			t.Fatal(b)
		}
		client := m.Flags == PathCAP || m.Flags == PathSet
		if got, err := DecodeCtrlPathState(b, client); got != m || err != nil {
			t.Fatal(got, err)
		}
		if _, err := DecodeCtrlPathState(b, !client); err == nil {
			t.Fatal("direction")
		}
	}
	for _, b := range [][]byte{nil, {7, 1, 1, 0, 0, 1}, {7, 1, 1, 0, 0, 0, 1, 1}, {7, 0, 1, 0, 0, 0, 1}, {7, 3, 1, 0, 0, 0, 1}, {7, 4, 1, 0, 0, 0, 0}, {7, 6, 5, 0, 0, 0, 1}, {7, 1, 0, 0, 0, 0, 1}, {7, 2, 5, 0, 0, 0, 1}, {7, 1, 2, 0, 0, 0, 0}, {7, 2, 1, 0, 0, 0, 0}} {
		for _, direction := range []bool{true, false} {
			if _, err := DecodeCtrlPathState(b, direction); err == nil {
				t.Fatal(b)
			}
		}
	}
	spec := phaseLayout()
	spec[3], spec[0] = spec[0], spec[3]
	layout, err := NewPathLayout(spec)
	want := crc32.Checksum([]byte{1, 5, 0, 1, 1, 1, 1, 2, 2, 1, 2, 3, 2, 1, 4, 2, 2}, crc32.MakeTable(crc32.Castagnoli))
	if err != nil || layout.Digest != want || !bytes.Equal(layout.ByPath[2], []byte{3, 4}) {
		t.Fatal(layout, err)
	}
	if _, err = NewPathLayout(append(spec, LaneSpec{5, 3, 1}, LaneSpec{6, 3, 2}, LaneSpec{7, 4, 1}, LaneSpec{8, 4, 2})); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []LaneSpec{{0, 1, 2}, {5, 1, 2}, {1, 0, 1}, {1, 5, 1}, {1, 1, 1}, {1, 1, 3}, {1, 3, 2}} {
		l := phaseLayout()
		l[1] = bad
		if _, err = NewPathLayout(l); err == nil {
			t.Fatal(bad)
		}
	}
	for _, entries := range [][]EntryConfig{{{PathID: 1}, {PathID: 1}}, {{PathID: 1}, {PathID: 2, Transport: TransportConnectIP}}, {{PathID: 1}}} {
		cfg := Config{Mode: ModeClient, Entries: entries, PathLayout: phaseLayout()}
		if cfg.normalizeLayout() == nil {
			t.Fatal(entries)
		}
	}
	if pathRTO(0) != time.Second || pathRTO(time.Millisecond) != 500*time.Millisecond || pathRTO(time.Second) != 2*time.Second || pathRTO(250*time.Millisecond) != 750*time.Millisecond {
		t.Fatal("RTO")
	}
}

// Intercept complete wire blocks below TransportConn. Neither endpoint
// bypasses LaneInit, CAP classification, the real reader, or bounded writes.
type phaseWire struct {
	net.Conn
	port   int
	server bool
	link   *phaseLink
}

func (w *phaseWire) LocalAddr() net.Addr { return &net.TCPAddr{Port: w.port} }
func (w *phaseWire) Write(b []byte) (int, error) {
	l := w.link
	items, _, err := UnpackRawSubEntries(b[2:])
	if err == nil && len(items) == 1 && items[0].SubType == SubControl {
		p := items[0].Payload
		if m, err := DecodeCtrlLaneInit(p); err == nil {
			l.inits.Add(1)
			if m.LaneID == 0 && w.port == 8002 {
				l.probeSID.Store(m.SessionID)
			}
		}
		if m, err := DecodeCtrlPathState(p, !w.server); err == nil {
			if m.Flags == PathCAP {
				l.caps.Add(1)
			}
			if m.Flags == PathCAPAck {
				l.reported.Store(uint32(m.PathID))
			}
			if m.Flags == PathSet && m.PathID == 2 && m.Value == 7 {
				l.jpSets.Add(1)
			}
			if m.Flags == PathAck && m.PathID == 2 && m.Value == 7 {
				if l.fault.CompareAndSwap(dropACK, 0) {
					return len(b), nil
				}
				if l.fault.CompareAndSwap(cutACK, 0) {
					w.Close()
					return 0, net.ErrClosed
				}
			}
		}
		if seq, _, err := DecodeCtrlPong(p); err == nil {
			if w.server && seq == 1 && l.fault.CompareAndSwap(badPong, 0) {
				b[2+SubEntryHeaderLen+len(p)-1] ^= 1
			}
			if !w.server && l.fault.CompareAndSwap(cutFinal, 0) {
				w.Close()
				return 0, net.ErrClosed
			}
			if w.server && seq == 2 && l.fault.CompareAndSwap(holdSecond, 0) {
				close(l.secondPong)
				<-l.releasePong
			}
			if w.server && seq == 2 && l.fault.CompareAndSwap(dropSecond, 0) {
				close(l.secondPong)
				return len(b), nil
			}
		}
	}
	return w.Conn.Write(b)
}

const (
	dropACK int32 = iota + 1
	cutACK
	badPong
	cutFinal
	dropSecond
	holdSecond
)

type phaseLink struct {
	secondPong, releasePong chan struct{}
	memTestClientTransport
	exit                          atomic.Pointer[Engine]
	fault                         atomic.Int32
	hkDown                        atomic.Bool
	inits, caps, jpSets, reported atomic.Uint32
	probeSID                      atomic.Uint64
}

func (l *phaseLink) Dial(ctx context.Context, entry EntryConfig) (TransportConn, error) {
	if l.hkDown.Load() && entry.PathID == 1 {
		return nil, net.ErrClosed
	}
	a, b := net.Pipe()
	port := 8000 + int(entry.PathID)
	go l.exit.Load().handleServerConn(ctx, &phaseWire{b, port, true, l})
	return &memBlockConn{Conn: &phaseWire{a, port, false, l}, peerID: "peer"}, nil
}

type phasePair struct {
	t   *testing.T
	ctx context.Context
	e   *Engine
	pc  *PeerContext
	l   *phaseLink
	cfg Config
}

func newPhasePair(t *testing.T, legacyServer, reverse bool) *phasePair {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Mode = ModeServer
	cfg.Transport = TransportLowEntropy
	cfg.Peers = []PeerConfig{{ID: "peer", TokenHex: kg.TokenHex, ShortID: kg.ShortIDHex, AssignedIP: "10.0.0.2"}}
	cfg.ListenAddrs = []string{":8001", ":8002"}
	cfg.TFC.Profile = TFCProfilePerf
	cfg.Health.PongTimeout = 300 * time.Millisecond
	cfg.Lifecycle.DormantMode = DormantModeDisabled
	cfg.DrainIdle = Duration(40 * time.Millisecond)
	if !legacyServer {
		cfg.ListenPaths = map[uint16]uint8{8001: 1, 8002: 2}
		cfg.PathLayout = phaseLayout()
	}
	pair := &phasePair{t: t, ctx: ctx, l: &phaseLink{secondPong: make(chan struct{}), releasePong: make(chan struct{})}, cfg: cfg}
	pair.startExit()
	cfg.Mode = ModeClient
	cfg.ListenPaths = nil
	cfg.PathLayout = phaseLayout()
	if reverse {
		cfg.PathLayout[3].Role, cfg.PathLayout[4].Role = RoleBulk, RoleExpress
	}
	cfg.PeerID = "peer"
	cfg.TokenHex = kg.TokenHex
	cfg.RealityShortID = kg.ShortIDHex
	cfg.Entries = []EntryConfig{{PathID: 2, Name: "JP", Addr: "jp:443", Priority: 2}, {PathID: 1, Name: "HK", Addr: "hk:443", Priority: 1}}
	cfg.Lifecycle.LazyDialMin = time.Millisecond
	cfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
	pair.e, err = NewEngine(cfg, NewPipeTun("client", 1380, 16), EngineDeps{ClientTransport: pair.l})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); pair.e.closeAllClientConns() })
	return pair
}
func (p *phasePair) startExit() {
	srv, err := NewEngine(p.cfg, NewPipeTun("exit", 1380, 16), EngineDeps{ServerTransport: &memTestServerTransport{peerID: "peer"}})
	if err != nil {
		p.t.Fatal(err)
	}
	if err = srv.peerTable.Start(p.ctx); err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(srv.peerTable.CloseAll)
	p.pc = srv.peerTable.ActiveByID("peer")
	p.l.exit.Store(srv)
}
func phaseWait(t *testing.T, ok func() bool) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(until) {
			t.Fatal("state did not converge")
		}
		time.Sleep(time.Millisecond)
	}
}
func (p *phasePair) wait(id uint8, g uint32) {
	p.t.Helper()
	phaseWait(p.t, func() bool {
		a, b := p.e.PathState(), p.pc.PathState()
		return a.Pending == nil && a.ActivePathID == id && b.ActivePathID == id && a.CommittedGen == g && b.CommittedGen == g && a.IssuedGen == g
	})
}
func (p *phasePair) open(id int, old *laneConn) error {
	e := p.e
	return e.negotiate(p.ctx, e.lanes[id], e.entryFor(e.cfg.layout.Lanes[id].PathID), old, false)
}
func (p *phasePair) boot(id uint8) {
	p.t.Helper()
	if err := p.e.bootstrap(p.ctx); err != nil {
		p.t.Fatal(err)
	}
	go p.e.pathLoop(p.ctx)
	p.wait(id, 1)
}
func (p *phasePair) prepareSwitch(fault int32) {
	p.boot(1)
	if err := p.open(3, nil); err != nil {
		p.t.Fatal(err)
	}
	phaseWait(p.t, func() bool { return p.pc.lanes[3].usable() != nil })
	if p.pc.lanes[3].isHealthyForSend() || p.e.lanes[3].isHealthyForSend() {
		p.t.Fatal("standby carries traffic")
	}
	p.e.pathMu.Lock()
	p.e.path.IssuedGen = 5
	p.e.issueLocked(p.e.lanes[0].usable())
	p.e.pathMu.Unlock()
	p.wait(1, 6)
	p.l.fault.Store(fault)
	if _, ok := p.e.ForceFailover(p.ctx); !ok {
		p.t.Fatal("switch")
	}
}
func TestPhase2AT5(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.prepareSwitch(dropACK)
	jp := p.e.lanes[3].usable()
	phaseWait(t, func() bool { return p.l.fault.Load() == 0 })
	if p.pc.PathState().CommittedGen != 7 || p.e.PathState().Pending == nil || p.e.lanes[0].isHealthyForSend() {
		t.Fatal("ACK loss")
	}
	p.e.handleClientControl(p.e.lanes[0].usable(), p.e.lanes[0], []byte{7, 2, 2, 0, 0, 0, 7}, time.Now())
	if p.e.PathState().Pending == nil {
		t.Fatal("wrong connection ACK")
	}
	p.wait(2, 7)
	if jp != p.e.lanes[3].usable() || p.l.jpSets.Load() != 2 {
		t.Fatal("same connection retry")
	}
	hk := p.pc.lanes[0].usable()
	if _, ok := p.pc.acceptSet(hk, CtrlPathStateMsg{PathSet, 1, 7}); ok || p.pc.engine.stats.PathConflicts.Load() != 1 {
		t.Fatal("conflict")
	}
	if ack, ok := p.pc.acceptSet(hk, CtrlPathStateMsg{PathSet, 1, 5}); !ok || ack != (CtrlPathStateMsg{PathAck, 2, 7}) {
		t.Fatal("rollback")
	}
}
func TestPhase2AT6(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.prepareSwitch(cutACK)
	p.wait(1, 8)
	if p.l.jpSets.Load() != 1 || p.l.fault.Load() != 0 {
		t.Fatal("missing disconnect")
	}
}
func TestPhase2AT7(t *testing.T) {
	p := newPhasePair(t, false, true)
	if err := p.e.bootstrap(p.ctx); !errors.Is(err, ErrTopologyMismatch) || p.e.legacy.Load() || p.pc.SessionID() != 0 || p.l.inits.Load() != 1 {
		t.Fatal(err)
	}
}
func TestPhase2AT12(t *testing.T) {
	t.Run("alternate ingress and restarts", func(t *testing.T) {
		p := newPhasePair(t, false, false)
		p.l.hkDown.Store(true)
		p.boot(2)
		sid := p.e.SessionID()
		if p.l.probeSID.Load() != sid || p.pc.SessionID() != sid || p.pc.lanes[0].active.Load() != nil || p.l.inits.Load() != 2 {
			t.Fatal("misplaced probe")
		}
		p.e.lanes[3].usable().Close()
		phaseWait(t, func() bool { return p.e.lanes[3].active.Load() == nil && p.pc.lanes[3].active.Load() == nil })
		if err := p.open(3, nil); err != nil {
			t.Fatal(err)
		}
		p.wait(2, 2)
		if p.l.reported.Load() != 2 {
			t.Fatal("live Exit lost state")
		}
		p.pc.engine.peerTable.CloseAll()
		phaseWait(t, func() bool { return p.e.lanes[3].active.Load() == nil })
		p.startExit()
		if err := p.open(3, nil); err != nil {
			t.Fatal(err)
		}
		p.wait(2, 3)
		if p.l.reported.Load() != 0 || p.pc.SessionID() != sid {
			t.Fatal("restart")
		}
	})
	t.Run("old Exit", func(t *testing.T) {
		p := newPhasePair(t, true, false)
		if err := p.e.bootstrap(p.ctx); err != nil || !p.e.legacy.Load() || p.l.inits.Load() != 1 || p.e.clientLaneShouldBeOpen(p.e.lanes[3]) {
			t.Fatal(err)
		}
	})
	t.Run("old client", func(t *testing.T) {
		p := newPhasePair(t, false, false)
		lc, err := p.e.dialClientLane(p.ctx, p.e.lanes[0], p.e.entryFor(2))
		if err != nil {
			t.Fatal(err)
		}
		if p.pc.SessionID() != 0 || p.pc.lanes[0].active.Load() != nil {
			t.Fatal("early publication")
		}
		if err = lc.sendControlNow(EncodeCtrlPing(42, 123)); err != nil {
			t.Fatal(err)
		}
		phaseWait(t, func() bool { return p.pc.lanes[0].isHealthyForSend() })
		if p.pc.SessionID() != lc.sessionID || p.pc.PathState().CommittedGen != 0 {
			t.Fatal("legacy")
		}
	})
}
func TestPhase2AT13(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	client, server := p.e.lanes[0], p.pc.lanes[0]
	old, remote := client.usable(), server.usable()
	ch, sh := client.health.Snapshot(), server.health.Snapshot()
	for _, fault := range []int32{badPong, cutFinal} {
		p.l.fault.Store(fault)
		if err := p.open(0, old); err == nil || p.l.fault.Load() != 0 {
			t.Fatal("fault not exercised", fault, err)
		}
		phaseWait(t, func() bool { server.mu.Lock(); defer server.mu.Unlock(); return server.candidate == nil })
		if client.usable() != old || server.usable() != remote || client.health.Snapshot() != ch || server.health.Snapshot() != sh {
			t.Fatal("precommit changed active", fault)
		}
	}
	if err := p.open(0, old); err != nil {
		t.Fatal(err)
	}
	if client.usable() == old || server.usable() == remote || !old.draining.Load() || !remote.draining.Load() {
		t.Fatal("MBB publication")
	}
	old, remote = client.usable(), server.usable()
	p.l.fault.Store(dropSecond)
	result := make(chan error, 1)
	go func() { result <- p.open(0, old) }()
	select {
	case <-p.l.secondPong:
		if server.usable() == nil || server.usable() == remote || client.usable() != old || !remote.draining.Load() {
			t.Fatal("wrong publication order before Pong #2")
		}
	case <-time.After(time.Second):
		t.Fatal("Exit never attempted Pong #2")
	}
	if err := <-result; err == nil || p.l.fault.Load() != 0 {
		t.Fatal("missing second pong", err)
	}
	phaseWait(t, func() bool { return client.active.Load() == nil && server.active.Load() == nil })
	if err := p.open(0, nil); err != nil {
		t.Fatal(err)
	}
	p.wait(1, 2)
	if p.l.caps.Load() != 6 || p.l.inits.Load() != 6 {
		t.Fatal("CAP missing", p.l.caps.Load())
	}
}

func TestPhase2ARun(t *testing.T) {
	p := newPhasePair(t, false, false)
	ctx, cancel := context.WithCancel(p.ctx)
	done := make(chan error, 1)
	go func() { done <- p.e.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("Run did not stop")
		}
	}()
	p.wait(1, 1)
	phaseWait(t, func() bool { return p.e.ActiveLaneCount() == 4 && p.pc.ActiveLaneCount() == 4 })
	if p.l.caps.Load() != 4 || p.e.lanes[4].active.Load() != nil {
		t.Fatal("expected primary and hot Express only")
	}
	if !p.e.TriggerPlannedRoll(ctx, 0) {
		t.Fatal("roll rejected")
	}
	phaseWait(t, func() bool { return p.e.stats.LaneRolls.Load() == 1 })
	p.wait(1, 1)
	p.l.hkDown.Store(true)
	for _, s := range p.e.lanes[:3] {
		s.active.Load().Close()
	}
	p.wait(2, 2)
	phaseWait(t, func() bool { return p.e.lanes[4].usable() != nil })
	pkt := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 5555, 5556, []byte("via JP"))
	if err := p.e.tun.(*PipeTun).Inject(pkt); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-p.pc.engine.tun.(*PipeTun).OutChan():
		if !bytes.Equal(got, pkt) {
			t.Fatal("packet mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("no uplink")
	}
	reply := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 5556, 5555, []byte("reply via JP"))
	p.pc.RouteOutboundPacket(reply)
	select {
	case got := <-p.e.tun.(*PipeTun).OutChan():
		if !bytes.Equal(got, reply) {
			t.Fatal("reply mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("no downlink")
	}
}

func TestPhase2AConcurrentRecovery(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	p.pc.engine.peerTable.CloseAll()
	phaseWait(t, func() bool { return p.e.lanes[0].active.Load() == nil })
	p.startExit()
	results := make(chan error, 4)
	for id := range 4 {
		go func() { results <- p.open(id, nil) }()
	}
	for range 4 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	phaseWait(t, func() bool { return p.e.PathState().Pending == nil })
	if g := p.e.PathState().IssuedGen; g != 2 {
		t.Fatalf("recovery issued %d", g)
	}
	p.wait(p.e.PathState().ActivePathID, 2)
}

func TestPhase2ASessionRenewal(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	if err := p.open(3, nil); err != nil {
		t.Fatal(err)
	}
	old := p.e.SessionID()
	p.e.pathMu.Lock()
	p.e.path.IssuedGen = ^uint32(0) - 1
	p.e.pathMu.Unlock()
	p.e.ForceFailover(p.ctx)
	if old == p.e.SessionID() || p.e.PathState().IssuedGen != 0 {
		t.Fatal("did not renew session")
	}
	if err := p.open(0, nil); err != nil {
		t.Fatal(err)
	}
	p.wait(1, 1)
	if p.pc.SessionID() != p.e.SessionID() || !p.pc.dedup.IsRetiredSession(old) {
		t.Fatal("server retained old session")
	}
}

func TestPhase2AInvalidControl(t *testing.T) {
	p := newPhasePair(t, false, false)
	if err := p.e.bootstrap(p.ctx); err != nil {
		t.Fatal(err)
	}
	phaseWait(t, func() bool { return p.pc.lanes[0].usable() != nil })
	if p.pc.lanes[0].isHealthyForSend() || p.pc.PathState().CommittedGen != 0 {
		t.Fatal("premature return path")
	}
	lc := p.e.lanes[0].usable()
	for _, b := range [][]byte{{7, 1}, {7, 2, 1, 0, 0, 0, 1}, {7, 1, 1, 0, 0, 0, 0}, {7, 1, 2, 0, 0, 0, 1}} {
		if err := lc.sendControlNow(b); err != nil {
			t.Fatal(err)
		}
	}
	phaseWait(t, func() bool { return p.pc.engine.stats.InvalidPathFrames.Load() == 3 })
	if p.pc.PathState().CommittedGen != 0 {
		t.Fatal("invalid SET changed path")
	}
	go p.e.pathLoop(p.ctx)
	p.wait(1, 1)
}

func TestPhase2AInitialSetDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhasePair(t, false, false)
		if err := p.e.bootstrap(p.ctx); err != nil {
			t.Fatal(err)
		}
		// The first SET is pending. No other lane is allowed to dial yet.
		go p.e.clientLaneMaintainLoop(p.ctx, p.e.lanes[0], 0)
		synctest.Wait()
		p.e.lanes[0].usable().Close()
		go p.e.pathLoop(p.ctx)
		p.wait(1, 2)
	})
}

func TestPhase2AT13OldDrainsBeforeProof(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	old := p.e.lanes[0].usable()
	p.l.fault.Store(holdSecond)
	result := make(chan error, 1)
	go func() { result <- p.open(0, old) }()
	select {
	case <-p.l.secondPong:
	case <-time.After(time.Second):
		close(p.l.releasePong)
		t.Fatal("no confirmation")
	}
	// Exit has published. The old TCP connection can reach EOF before
	// the new connection delivers Pong #2.
	old.Close()
	phaseWait(t, func() bool { return p.e.lanes[0].active.Load() == nil })
	close(p.l.releasePong)
	if err := <-result; err != nil {
		t.Fatal("lost verified replacement", err)
	}
	if p.e.lanes[0].usable() == nil || p.pc.lanes[0].usable() == nil {
		t.Fatal("no active connection")
	}
}

func TestPhase2ARejectUnavailableSet(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	s := p.pc.lanes[0]
	lc := s.usable()
	s.health.mu.Lock()
	s.health.state = LaneBlackholed
	s.health.mu.Unlock()
	for _, g := range []uint32{1, 2} {
		if _, ok := p.pc.acceptSet(lc, CtrlPathStateMsg{PathSet, 1, g}); ok {
			t.Errorf("accepted generation %d without a usable lane", g)
		}
	}
}

func TestPhase2AInboundHandshakeDefersRoll(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	pkt := buildIPv4TCP([4]byte{1}, p.pc.AssignedIP, 1234, 443, 1, TCPFlagSYN, 0, nil)
	p.e.clientData(p.ctx, p.e.lanes[0].usable(), DecodedItem{SubType: SubIPComplete, Data: pkt}, time.Now())
	if p.e.TriggerPlannedRoll(p.ctx, 0) {
		t.Fatal("rolled during inbound SYN")
	}
}

func TestPhase2APathMapping(t *testing.T) {
	p := newPhasePair(t, false, false)
	cfg := p.e.cfg
	cfg.EntryFailover.Mode = DefaultFailoverMode
	cfg.PathLayout = nil
	if cfg.NormalizeAndValidate() == nil {
		t.Error("silently ignored path_id without a layout")
	}
	cfg = p.cfg
	cfg.ListenPaths[8001] = 2
	if p.pc.engine.cfg.ListenPaths[8001] != 1 {
		t.Error("caller changed live ingress mapping")
	}
}

func TestPhase2ADrainExpiry(t *testing.T) {
	for _, fromClient := range []bool{false, true} {
		name := "client"
		if fromClient {
			name = "server"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPhasePair(t, false, false)
				p.boot(1)
				if err := p.open(3, nil); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				sender := p.pc.lanes[0].usable()
				if fromClient {
					sender = p.e.lanes[0].usable()
				}
				if err := sender.sendControlNow(EncodeCtrlDrain(0)); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if !fromClient {
					p.wait(2, 2)
				}
				time.Sleep(p.cfg.DrainMax.Duration() + time.Second)
				synctest.Wait()
				if p.e.lanes[0].active.Load() != nil || p.pc.lanes[0].active.Load() != nil {
					t.Fatal("peer kept drained connection open beyond DrainMax")
				}
			})
		})
	}
}

func TestPhase2ACloseAllDuringCommit(t *testing.T) {
	p := newPhasePair(t, false, false)
	cfg := p.e.cfg.Lifecycle
	cfg.DormantMode = DormantModeCloseAll
	var err error
	p.e.dormant, err = NewDormantController(cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p.boot(1)
	old := p.e.lanes[0].usable()
	p.l.fault.Store(holdSecond)
	result := make(chan error, 1)
	go func() { result <- p.open(0, old) }()
	select {
	case <-p.l.secondPong:
	case <-time.After(time.Second):
		close(p.l.releasePong)
		t.Fatal("no confirmation")
	}
	now := time.Now().Add(2 * cfg.DormantAfter)
	p.e.applyDormantTransition(p.ctx, p.e.dormant.Evaluate(now), now)
	close(p.l.releasePong)
	if err := <-result; err == nil || p.e.lanes[0].active.Load() != nil {
		t.Fatal("MBB reopened a dormant slot")
	}
}

func TestPhase2AStagedLegacySource(t *testing.T) {
	p := newPhasePair(t, false, false)
	lc, err := p.e.dialClientLane(p.ctx, p.e.lanes[0], p.e.entryFor(1))
	if err != nil {
		t.Fatal(err)
	}
	// A rejected IP packet must not be enough to rotate the peer session.
	bad := buildIPv4ICMP([4]byte{10, 0, 0, 99}, [4]byte{1}, nil)
	blocks, err := lc.ctrlPacker.PackBatch([]TFCItem{{SubType: SubIPComplete, Data: bad}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = lc.conn.WriteBlock(blocks[0]); err != nil {
		t.Fatal(err)
	}
	phaseWait(t, func() bool { return p.pc.stats.SpoofDrops.Load() == 1 })
	if p.pc.SessionID() != 0 || p.pc.lanes[0].active.Load() != nil {
		t.Fatal("invalid first packet installed the connection")
	}
	if err = lc.sendControlNow(EncodeCtrlPing(1, 1)); err != nil {
		t.Fatal(err)
	}
	phaseWait(t, func() bool { return p.pc.SessionID() == lc.sessionID })
}

func TestPhase2AIndependentLaneInit(t *testing.T) {

	p := newPhasePair(t, false, false)
	// Hiding CAP behind LaneInit in the same block must never turn a
	// misplaced probe into a legacy installation when the Ping arrives.
	conn, err := p.l.Dial(p.ctx, p.e.entryFor(2))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sid := p.e.SessionID()
	init, err := EncodeCtrlLaneInit(CtrlLaneInitMsg{PeerID: "peer", SessionID: sid, TotalLanes: 5, TokenHMAC: ComputeLaneInitMAC(p.e.clientToken, "peer", 0, 5, sid)})
	if err != nil {
		t.Fatal(err)
	}
	capFrame, err := EncodeCtrlPathState(CtrlPathStateMsg{PathCAP, 0, p.e.cfg.layout.Digest})
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := p.e.lanes[0].ctrlPacker.PackBatch([]TFCItem{{SubType: SubControl, Data: init}, {SubType: SubControl, Data: capFrame}, {SubType: SubControl, Data: EncodeCtrlPing(1, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.WriteBlock(append(blocks[0], blocks[1]...)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.WriteBlock(blocks[2]); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err = conn.ReadBlock(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected connection close after coalesced LaneInit, got %v", err)
	}
	if p.pc.SessionID() != 0 || p.pc.lanes[0].active.Load() != nil {
		t.Fatal("coalesced CAP silently fell through to legacy")
	}
}

func TestPhase2AAlternateRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhasePair(t, false, false)
		p.prepareSwitch(dropACK)
		synctest.Wait()
		if err := p.open(4, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		p.l.fault.Store(dropACK)
		time.Sleep(pathRTO(p.e.lanes[3].health.RTT()))
		synctest.Wait()
		q := p.e.PathState().Pending
		if q == nil || q.Gen != 7 || q.Timeouts != 1 || p.l.jpSets.Load() != 2 {
			t.Fatalf("first retry: %+v", q)
		}
		// ACK on the original Express is stale after switching to the other connection.
		if err := p.pc.lanes[3].usable().sendPath(PathAck, 2, 7); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if p.e.PathState().Pending == nil {
			t.Fatal("late ACK accepted on previous socket")
		}
		p.wait(2, 7)
		if p.l.jpSets.Load() != 3 {
			t.Fatal("missing second retry")
		}
	})
}
