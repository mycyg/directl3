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
	"testing/synctest"
	"time"
)

func fourConfigs(t *testing.T) (Config, Config) {
	t.Helper()
	return exampleConfigs(t, ".v12-4path")
}
func exampleConfigs(t *testing.T, suffix string) (Config, Config) {
	t.Helper()
	c, err := LoadConfigFile("../../configs/client" + suffix + ".example.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadConfigFile("../../configs/server" + suffix + ".example.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.NormalizeAndValidate() == nil || s.NormalizeAndValidate() == nil {
		t.Fatal("expected placeholders")
	}
	k, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	c.RealityShortID, c.TokenHex, c.RealityPublicKey = k.ShortIDHex, k.TokenHex, k.PublicKeyHex
	s.Peers[0].ShortID, s.Peers[0].TokenHex, s.RealityPrivateKey = k.ShortIDHex, k.TokenHex, k.PrivateKeyHex
	for _, cfg := range []*Config{&c, &s} {
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatal(err)
		}
	}
	return c, s
}
func TestPhase3Examples(t *testing.T) {
	legacyC, legacyS := exampleConfigs(t, "")
	if legacyC.layout != nil || legacyS.layout != nil || legacyC.Lanes != 5 || legacyS.Lanes != 5 {
		t.Fatal("legacy configuration changed")
	}
	c, s := fourConfigs(t)
	t.Logf("CRC32C=%08x", c.layout.Digest)
	if c.layout.Digest != s.layout.Digest || c.Lanes != 9 || s.Lanes != 9 {
		t.Fatal("CRC32C mismatch")
	}
	for i := range c.Entries {
		c.Entries[i].StandbyMode = ""
	}
	c.Entries[0], c.Entries[3] = c.Entries[3], c.Entries[0]
	c.EntryFailover = EntryFailoverConfig{}
	if err := c.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Entries {
		if e.StandbyMode != []string{"", "primary", "hot", "cold", "cold"}[e.PathID] {
			t.Fatal(e)
		}
	}
	f := c.EntryFailover
	if f.CommonFailureWindow.Duration() != 10*time.Second || f.RecoveryStableWindow.Duration() != 30*time.Second || f.StandbyFreshness.Duration() != c.Health.RTTProbeInterval || f.WarmupQueueThreshold.Duration() != 150*time.Millisecond || f.WarmupQueueWindow.Duration() != time.Second || f.FailbackHealthyChecks != 3 || f.FailbackIdleKBps != 200 {
		t.Fatal(f)
	}
}

// The Exit can fail a real guard dial. The simulated client sees only EOF
// during handshake. Existing pipes are never affected by the dial fault.
type fourLink struct {
	hold     atomic.Bool
	holdCold atomic.Bool
	release  chan struct{}
	memTestClientTransport
	srv                   *Engine
	guard                 *FallbackGuard
	down                  [5]atomic.Bool
	destDown, reject      atomic.Bool
	dropPong              [5]atomic.Bool
	attempts, pongs, sets [5]atomic.Int32
}
type exitWire struct {
	net.Conn
	id   uint8
	port int
	link *fourLink
}

func (w *exitWire) LocalAddr() net.Addr { return &net.TCPAddr{Port: w.port} }
func (w *exitWire) Write(b []byte) (int, error) {
	if len(b) > 2 {
		items, _, err := UnpackRawSubEntries(b[2:])
		if err == nil && len(items) == 1 && items[0].SubType == SubControl {
			if _, _, err := DecodeCtrlPong(items[0].Payload); err == nil {
				w.link.pongs[w.id].Add(1)
				if (w.id == 2 && w.link.hold.Swap(false)) || (w.id == 3 && w.link.holdCold.Swap(false)) {
					select {
					case <-w.link.release:
					case <-time.After(time.Second):
						return 0, net.ErrClosed
					}
				}
				if w.link.dropPong[w.id].Load() {
					return len(b), nil
				}
			}
		}
	}
	return w.Conn.Write(b)
}
func (l *fourLink) Handshake(ctx context.Context, raw net.Conn) (TransportConn, error) {
	if l.reject.Load() {
		raw.Close()
		return nil, &StageError{StagePreAuth, net.ErrClosed}
	}
	if l.destDown.Load() {
		_, err := l.guard.DialContext(ctx, "tcp", "example.invalid:443")
		raw.Close()
		return nil, &StageError{StageDestDial, err}
	}
	return (&memTestServerTransport{peerID: "peer-alpha"}).Handshake(ctx, raw)
}
func (l *fourLink) FallbackMetricsSnapshot() FallbackMetricsSnapshot {
	return l.guard.Metrics.Snapshot()
}
func (l *fourLink) Dial(ctx context.Context, e EntryConfig) (TransportConn, error) {
	id := e.PathID
	l.attempts[id].Add(1)
	if l.down[id].Load() {
		return nil, net.ErrClosed
	}
	a, b := net.Pipe()
	w := &exitWire{b, id, int(listenPort(e.Addr)), l}
	if l.destDown.Load() || l.reject.Load() {
		l.srv.handleServerConn(ctx, w)
		_, err := a.Read(make([]byte, 1))
		a.Close()
		return nil, &StageError{StageTLSHandshake, err}
	}
	go l.srv.handleServerConn(ctx, w)
	return &memBlockConn{Conn: a, peerID: "peer-alpha", laneID: -1, onTx: func(_ string, _ int, block []byte) {
		items, _, _ := UnpackRawSubEntries(block)
		for _, it := range items {
			if it.SubType == SubControl {
				if m, err := DecodeCtrlPathState(it.Payload, true); err == nil && m.Flags == PathSet {
					l.sets[id].Add(1)
				}
			}
		}
	}}, nil
}
func startFour(t *testing.T, adjust func(*Config)) (*Engine, *fourLink) {
	t.Helper()
	e, l := runFour(t, adjust)
	phaseWait(t, func() bool {
		return e.ActiveLaneCount() == 4 && l.srv.ActiveLaneCount() == 4 && e.PathState().ActivePathID == 1
	})
	return e, l
}

func runFour(t *testing.T, adjust func(*Config)) (*Engine, *fourLink) {
	t.Helper()
	c, s := fourConfigs(t)
	for _, cfg := range []*Config{&c, &s} {
		cfg.Health.PongTimeout = 120 * time.Millisecond
		cfg.TFC.Profile = TFCProfilePerf
		cfg.StatsInterval = 0
	}
	c.Lifecycle.LazyDialMin = time.Millisecond
	c.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c.EntryFailover.FailbackCheckInterval = Duration(50 * time.Millisecond)
	c.EntryFailover.RecoveryStableWindow = Duration(140 * time.Millisecond)
	c.EntryFailover.WarmupQueueWindow = Duration(70 * time.Millisecond)
	if adjust != nil {
		adjust(&c)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := &fourLink{release: make(chan struct{}), guard: NewFallbackGuard(FallbackGuardConfig{Dialer: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("Dest offline") }})}
	var err error
	l.srv, err = NewEngine(s, NewPipeTun("exit", 1380, 16), EngineDeps{ServerTransport: l})
	if err != nil {
		t.Fatal(err)
	}
	if err = l.srv.peerTable.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.srv.peerTable.CloseAll)
	e, err := NewEngine(c, NewPipeTun("client", 1380, 16), EngineDeps{ClientTransport: l})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("shutdown blocked")
		}
	})

	return e, l
}
func (l *fourLink) cut(e *Engine, id uint8) {
	l.down[id].Store(true)
	for _, i := range e.cfg.layout.ByPath[id] {
		if lc := e.lanes[i].active.Load(); lc != nil {
			lc.Close()
		}
	}
}
func (l *fourLink) expect(t *testing.T, e *Engine, id uint8, bulk int) {
	t.Helper()
	phaseWait(t, func() bool {
		a, b := e.PathState(), l.srv.peerTable.ActiveByID("peer-alpha").PathState()
		return a.Pending == nil && a.ActivePathID == id && b.ActivePathID == id && a.CommittedGen == b.CommittedGen && e.lanes[bulk].usable() != nil
	})
}
func exchangeFour(t *testing.T, e *Engine, l *fourLink) {
	t.Helper()
	pc := l.srv.peerTable.ActiveByID("peer-alpha")
	remote := [4]byte{203, 0, 113, 99}
	up := buildIPv4UDP(pc.AssignedIP, remote, 4567, 4568, []byte("uplink"))
	down := buildIPv4UDP(remote, pc.AssignedIP, 4568, 4567, []byte("downlink"))
	if err := e.tun.(*PipeTun).Inject(up); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		dst *Engine
		pkt []byte
	}{{l.srv, up}, {e, down}} {
		if v.dst == e {
			pc.RouteOutboundPacket(down)
		}
		select {
		case got := <-v.dst.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, v.pkt) {
				t.Fatal("payload changed")
			}
		case <-time.After(time.Second):
			t.Fatal("traffic stalled", v.dst.cfg.Mode)
		}
	}
}

func TestPhase3T10(t *testing.T) {
	e, l := startFour(t, nil)
	old := e.lanes[0].usable()
	l.destDown.Store(true)
	for _, i := range []int{0, 0, 3} {
		phaseWait(t, func() bool { return !e.lanes[i].rolling.Load() })
		if !e.TriggerPlannedRoll(nil, i) {
			t.Fatal("roll rejected", i)
		}
		phaseWait(t, func() bool { return !e.lanes[i].rolling.Load() })
		if e.Snapshot().CommonFailure != (i == 3) {
			t.Fatal("distinct path detection", i)
		}
	}
	if e.TriggerPlannedRoll(nil, 1) || e.lanes[0].usable() != old || e.Snapshot().StageFailures[StageTLSHandshake] != 3 || l.srv.Snapshot().FallbackMetrics.TargetDialFailures != 3 {
		t.Fatal("protection or attribution")
	}
	before := l.pongs[2].Load()
	e.warmupTick(time.Now(), 1)
	exchangeFour(t, e, l)
	if l.pongs[2].Load() != before || l.attempts[3].Load() != 0 {
		t.Fatal("shadow during protection")
	}
	l.destDown.Store(false)
	lost := e.lanes[1].usable()
	lost.Close()
	phaseWait(t, func() bool {
		return e.lanes[1].usable() != nil && e.lanes[1].usable() != lost && !e.Snapshot().CommonFailure
	})
	if e.lanes[0].usable() != old {
		t.Fatal("old socket lost")
	}
	exchangeFour(t, e, l)
}

func TestPhase3FourPaths(t *testing.T) {
	e, l := startFour(t, func(c *Config) {
		c.Lifecycle.LazyDialMin = 550 * time.Millisecond
		c.Lifecycle.LazyDialMax = 560 * time.Millisecond
	})
	for i, s := range e.lanes {
		if (s.usable() != nil) != (i < 4) {
			t.Fatal(i)
		}
	}
	if l.attempts[1].Load() != 3 || l.attempts[2].Load() != 1 || l.attempts[3].Load()+l.attempts[4].Load() != 0 {
		t.Fatal("startup dial count")
	}
	l.cut(e, 1)
	l.expect(t, e, 2, 4)
	exchangeFour(t, e, l)
	l.cut(e, 2)
	l.expect(t, e, 3, 6)
	exchangeFour(t, e, l)
	l.cut(e, 3)
	l.expect(t, e, 4, 8)
	exchangeFour(t, e, l)
	l.down[1].Store(false)
	l.down[2].Store(false)
	l.expect(t, e, 1, 2)
	phaseWait(t, func() bool {
		return e.ActiveLaneCount() == 4 && e.lanes[3].usable() != nil && l.srv.ActiveLaneCount() == 4
	})
	for i, s := range e.lanes {
		if (s.usable() != nil) != (i < 4) {
			t.Fatal("reclaim", i)
		}
	}
}

func TestPhase3Shadow(t *testing.T) {
	for _, cause := range []string{"miss", "queue"} {
		t.Run(cause, func(t *testing.T) {
			e, l := startFour(t, nil)
			before := l.pongs[2].Load()
			l.dropPong[2].Store(true)
			if cause == "miss" {
				l.dropPong[1].Store(true)
				e.pathMu.Lock()
				e.lanes[0].usable().recheckLocked(time.Now())
				e.pathMu.Unlock()
			} else {
				// Sample across multiple real health evaluations.
				for i := 0; i < 12; i++ {
					e.lanes[1].health.RecordSojourn(160 * time.Millisecond)
					time.Sleep(10 * time.Millisecond)
				}
				if l.pongs[2].Load() != before {
					t.Fatal("single queue triggered")
				}
				for until := time.Now().Add(time.Second); l.pongs[2].Load() == before && time.Now().Before(until); {
					for _, s := range e.lanes[1:3] {
						s.health.RecordSojourn(160 * time.Millisecond)
					}
					time.Sleep(8 * time.Millisecond)
				}
			}
			phaseWait(t, func() bool { return l.pongs[2].Load() > before })
			l.dropPong[1].Store(false)
			start := time.Now()
			phaseWait(t, func() bool { return e.lanes[5].usable() != nil })
			if time.Since(start) >= 400*time.Millisecond || e.PathState().IssuedGen != 1 || e.lanes[6].usable() != nil || l.attempts[3].Load() != 1 || l.attempts[4].Load() != 0 {
				t.Fatal("shadow policy")
			}
			l.dropPong[2].Store(false)
			l.cut(e, 1)
			l.cut(e, 2)
			l.expect(t, e, 3, 6)
		})
	}
}

func TestPhase3ExpressFallback(t *testing.T) {
	e, l := startFour(t, nil)
	l.down[1].Store(true)
	old := e.lanes[0].usable()
	old.Close()
	phaseWait(t, func() bool { return e.lanes[0].active.Load() == nil && l.attempts[1].Load() > 3 })
	if e.entryMgr.ShouldFailover(true, 1, 3) {
		t.Fatal("single Express failure")
	}
	pc := l.srv.peerTable.ActiveByID("peer-alpha")
	pkt := buildIPv4TCP(pc.AssignedIP, [4]byte{203, 0, 113, 99}, 4000, 443, 1, 2, 0, nil)
	e.RouteOutboundPacket(pkt)
	select {
	case got := <-l.srv.tun.(*PipeTun).OutChan():
		if !bytes.Equal(got, pkt) {
			t.Fatal("unexpected SYN")
		}
	case <-time.After(time.Second):
		t.Fatal("no Bulk fallback")
	}
	if e.PathState().IssuedGen != 1 || l.sets[2].Load() != 0 || pc.lanes[1].rxBytes.Load()+pc.lanes[2].rxBytes.Load() == 0 {
		t.Fatal("unexpected path")
	}
	l.down[1].Store(false)
	phaseWait(t, func() bool { return e.lanes[0].usable() != nil })
	l.expect(t, e, 1, 1)
}

func TestPhase3FreshnessAndFailback(t *testing.T) {
	e, l := startFour(t, func(c *Config) { c.EntryFailover.StandbyFreshness = Duration(80 * time.Millisecond) })
	time.Sleep(100 * time.Millisecond)
	before := l.pongs[2].Load()
	l.hold.Store(true)
	l.cut(e, 1)
	phaseWait(t, func() bool { return l.pongs[2].Load() > before })
	if e.PathState().IssuedGen != 1 || l.sets[2].Load() != 0 {
		t.Fatal("SET before fresh Pong")
	}
	close(l.release)
	l.expect(t, e, 2, 4)
	e.stats.TxBytes.Add(512 * 1024)
	l.down[1].Store(false)
	phaseWait(t, func() bool {
		e.pathMu.Lock()
		defer e.pathMu.Unlock()
		return e.warm.checks >= 3
	})
	if e.PathState().IssuedGen != 2 {
		t.Fatal("failback while busy")
	}
	pc := l.srv.peerTable.ActiveByID("peer-alpha")
	e.RouteOutboundPacket(buildIPv4TCP(pc.AssignedIP, [4]byte{203, 0, 113, 99}, 4000, 443, 1, 2, 0, nil))
	sent := e.lastHandshake.Load()
	phaseWait(t, func() bool { e.throughputMu.Lock(); defer e.throughputMu.Unlock(); return e.lastKBps <= 200 })
	if e.PathState().IssuedGen != 2 || sent == 0 {
		t.Fatal("handshake quiet window ignored")
	}
	l.expect(t, e, 1, 2)
	if time.Since(time.Unix(0, sent)) < time.Second {
		t.Fatal("early failback")
	}
}

func TestPhase3ListenerStats(t *testing.T) {
	e, l := startFour(t, nil)
	for _, id := range []uint8{1, 2} {
		l.destDown.Store(true)
		_, err := l.Dial(context.Background(), e.entryFor(id))
		if err == nil {
			t.Fatal("expected Dest failure")
		}
		l.destDown.Store(false)
		l.reject.Store(true)
		_, err = l.Dial(context.Background(), e.entryFor(id))
		if err == nil {
			t.Fatal("expected rejection")
		}
		l.reject.Store(false)
	}
	snap := l.srv.Snapshot()
	for addr, count := range map[string]uint64{":443": 3, ":8443": 1} {
		v := snap.Listeners[addr]
		if v.HandshakeSuccess != count || v.HandshakeFailure != 2 || v.PreAuthRejected != 1 || v.StageFailures[StageDestDial] != 1 || v.StageFailures[StagePreAuth] != 1 {
			t.Fatalf("%s: %+v", addr, v)
		}
	}
	if len(snap.Listeners) != 2 || snap.FallbackMetrics.TargetDialFailures != 2 {
		t.Fatal(snap.Listeners)
	}
}

func TestPhase3ProtectedEmergency(t *testing.T) {
	e, l := startFour(t, nil)
	l.destDown.Store(true)
	for _, i := range []int{0, 3} {
		phaseWait(t, func() bool { return !e.lanes[i].rolling.Load() })
		if !e.TriggerPlannedRoll(nil, i) {
			t.Fatal("roll", i)
		}
		phaseWait(t, func() bool { return !e.lanes[i].rolling.Load() })
	}
	if !e.Snapshot().CommonFailure {
		t.Fatal("protection not active")
	}
	l.destDown.Store(false)
	l.down[3].Store(true)
	l.cut(e, 2)
	l.cut(e, 1)
	l.expect(t, e, 4, 8)
	if l.attempts[3].Load() == 0 {
		t.Fatal("skipped SG_Alt")
	}
	exchangeFour(t, e, l)
	// Further HK and JP failures can legitimately re-arm protection after
	// Direct verifies. Restore both endpoints to check sustained recovery.
	l.down[1].Store(false)
	l.down[2].Store(false)
	phaseWait(t, func() bool {
		return e.lanes[0].usable() != nil && e.lanes[3].usable() != nil && !e.Snapshot().CommonFailure
	})
}

func TestPhase3FailureWindow(t *testing.T) {
	e, _ := startFour(t, func(c *Config) { c.EntryFailover.CommonFailureWindow = Duration(50 * time.Millisecond) })
	e.dialFailure(1, StageTLSHandshake)
	time.Sleep(70 * time.Millisecond)
	e.dialFailure(2, StagePeerAuth)
	e.dialFailure(1, StageDirectedPong)
	if e.Snapshot().CommonFailure {
		t.Fatal("unrelated failures")
	}
	e.dialFailure(1, StageTLSHandshake)
	if !e.Snapshot().CommonFailure {
		t.Fatal("nearby stages")
	}
}

func TestPhase3ColdBeforeStagger(t *testing.T) {
	e, l := runFour(t, func(c *Config) {
		c.Lifecycle.LazyDialMin = 2 * time.Second
		c.Lifecycle.LazyDialMax = 3 * time.Second
	})
	phaseWait(t, func() bool { return e.PathState().ActivePathID == 1 })
	start := time.Now()
	l.cut(e, 1)
	l.expect(t, e, 3, 6)
	if time.Since(start) >= 400*time.Millisecond || l.attempts[3].Load() != 2 || l.attempts[4].Load() != 0 {
		t.Fatal("cold Express/Bulk used startup stagger or duplicate dials")
	}
}

func TestPhase3ProtectionExpiresWithoutRepair(t *testing.T) {
	e, _ := startFour(t, func(c *Config) { c.EntryFailover.CommonFailureWindow = Duration(100 * time.Millisecond) })
	e.dialFailure(1, StageTCPDial)
	e.dialFailure(2, StagePeerAuth)
	if e.Snapshot().CommonFailure {
		t.Error("TCP dial and authenticated peer stage are unrelated")
	}
	e.dialFailure(1, StageTLSHandshake)
	if !e.Snapshot().CommonFailure {
		t.Fatal("missing correlated failure")
	}
	phaseWait(t, func() bool { return !e.Snapshot().CommonFailure })
	if !e.TriggerPlannedRoll(nil, 0) {
		t.Fatal("rolls never resumed")
	}
}

func TestPhase3QueueSpikeAndRecovery(t *testing.T) {
	e, l := startFour(t, nil)
	before := l.pongs[2].Load()
	for _, s := range e.lanes[1:3] {
		s.health.RecordSojourn(180 * time.Millisecond)
	}
	time.Sleep(180 * time.Millisecond)
	if l.pongs[2].Load() != before {
		t.Error("reused an idle queue sample as sustained congestion")
	}
	for _, s := range e.lanes[1:3] {
		if s.health.State() != LaneHealthy {
			t.Error("idle lane stuck degraded")
		}
	}
}

func TestPhase3ReclaimDuringFragment(t *testing.T) {
	e, l := startFour(t, nil)
	e.pathMu.Lock()
	e.requestColdLocked(false)
	e.pathMu.Unlock()
	s := e.lanes[5]
	phaseWait(t, func() bool { return s.usable() != nil })
	lc := s.usable()
	// A first fragment written just before failback still owns the socket.
	s.onTxBlockWritten(lc, []byte{SubIPFragStart, 0, 1, 1})
	time.Sleep(240 * time.Millisecond)
	if s.usable() != lc || lc.closed.Load() {
		t.Fatal("reclaimed a fragment owner")
	}
	s.onTxBlockWritten(lc, []byte{SubIPFragEnd, 0, 1, 2})
	phaseWait(t, func() bool { return lc.closed.Load() && e.ActiveLaneCount() == 4 })
	exchangeFour(t, e, l)
}

func TestPhase3ParallelOwnership(t *testing.T) {
	e, l := startFour(t, nil)
	s := e.lanes[3]
	old := s.usable()
	l.hold.Store(true)
	if !e.TriggerPlannedRoll(nil, 3) {
		t.Fatal("first roll")
	}
	phaseWait(t, func() bool { return !l.hold.Load() })
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if e.TriggerPlannedRoll(nil, 3) {
				t.Error("duplicate owner")
			}
			e.warmupTick(time.Now(), 1)
			e.pathMu.Lock()
			e.requestColdLocked(false)
			e.pathMu.Unlock()
		})
	}
	wg.Wait()
	phaseWait(t, func() bool { return e.lanes[5].usable() != nil })
	if l.attempts[3].Load() != 1 || l.attempts[2].Load() != 2 {
		t.Fatal("duplicate dial")
	}
	old.Close()
	close(l.release)
	phaseWait(t, func() bool { return s.usable() != nil && s.usable() != old && !s.rolling.Load() })
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	if s.candidate != nil || l.attempts[2].Load() > 3 {
		t.Fatal("owner did not converge")
	}
}

func TestPhase3DefaultWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, l := startFour(t, func(c *Config) {
			c.Health.PongTimeout = DefaultPongTimeout
			c.EntryFailover.WarmupQueueWindow = Duration(time.Second)
			c.EntryFailover.RecoveryStableWindow = Duration(30 * time.Second)
		})
		before := l.pongs[2].Load()
		// Inject aged packets on both Bulk lanes. The first high P95 must be
		// observed for a full second, not merely for the duration of one write.
		for cycle := 0; cycle < 7; cycle++ {
			for _, s := range e.lanes[1:3] {
				data := buildIPv4UDP([4]byte{198, 51, 100, 2}, [4]byte{203, 0, 113, 1}, 5555, 5556, nil)
				e.pathMu.Lock()
				ok := e.enqueueClientOnSlot(s, outboundPacket{data: data, subType: SubIPComplete, epoch: e.viewLocked().epoch(), enqueuedAt: time.Now().Add(-200 * time.Millisecond)})
				e.pathMu.Unlock()
				if !ok {
					t.Fatal("queue rejected")
				}
			}
			synctest.Wait()
			time.Sleep(200 * time.Millisecond)
			if cycle < 6 && l.pongs[2].Load() != before {
				t.Fatal("premature warmup")
			}
			synctest.Wait()
		}
		if l.pongs[2].Load() != before+1 {
			t.Fatal("missing directed warmup")
		}
		l.cut(e, 2)
		e.warmupTick(time.Now(), 1)
		phaseWait(t, func() bool { return e.lanes[5].usable() != nil })
		l.down[2].Store(false)
		time.Sleep(29 * time.Second)
		if e.lanes[5].usable() == nil {
			t.Fatal("early reclaim")
		}
		time.Sleep(2 * time.Second)
		if e.ActiveLaneCount() != 4 || e.lanes[3].usable() == nil || e.lanes[5].usable() != nil || l.attempts[4].Load() != 0 {
			t.Fatal("wrong standby set")
		}
	})
}

func TestPhase3ListenerConcurrency(t *testing.T) {
	stats := NewStats()
	var wg sync.WaitGroup
	for i := range 128 {
		wg.Go(func() {
			addr := fmt.Sprintf("192.0.2.%d:8443", i+1)
			stats.recordStage(addr, "", true)
			stats.recordStage(addr, StagePreAuth, true)
			_ = stats.BaseSnapshot("server", "", 9)
		})
	}
	wg.Wait()
	sn := stats.BaseSnapshot("server", "", 9)
	if len(sn.Listeners) != 1 {
		t.Fatalf("one wildcard port created %d counters", len(sn.Listeners))
	}
	for _, v := range sn.Listeners {
		if v.HandshakeSuccess != 128 || v.HandshakeFailure != 128 || v.PreAuthRejected != 128 || v.StageFailures[StagePreAuth] != 128 {
			t.Fatal(v)
		}
	}
}

func TestPhase3ProtectionDuringWarmup(t *testing.T) {
	e, l := startFour(t, nil)
	l.holdCold.Store(true)
	e.pathMu.Lock()
	e.requestColdLocked(false)
	e.pathMu.Unlock()
	phaseWait(t, func() bool { return !l.holdCold.Load() })
	e.dialFailure(1, StageTLSHandshake)
	e.dialFailure(2, StageTLSHandshake)
	close(l.release)
	phaseWait(t, func() bool { return !e.lanes[5].rolling.Load() })
	if !e.Snapshot().CommonFailure || e.lanes[5].usable() != nil || l.attempts[4].Load() != 0 {
		t.Fatal("unneeded warmup committed during protection")
	}
	exchangeFour(t, e, l)
}

func TestPhase3VerifiedBulkBeforeCold(t *testing.T) {
	p := newPhasePair(t, false, false)
	p.boot(1)
	open2B(t, p, 3, 4)
	s := p.e.lanes[3]
	// The first JP lane misses its probe, while its Bulk is still fresh.
	h := s.health
	h.mu.Lock()
	h.missedPongs = 1
	h.state = LaneDegraded
	h.mu.Unlock()
	p.e.lanes[0].usable().Close()
	p.wait(2, 2)
}

func TestPhase3FailbackCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, l := startFour(t, func(c *Config) {
			c.EntryFailover.FailbackCheckInterval = Duration(60 * time.Second)
			c.Health.PongTimeout = DefaultPongTimeout
			c.Health.IdleKeepaliveMin = 20 * time.Second
			c.Health.IdleKeepaliveMax = 20 * time.Second
		})
		if _, ok := e.ForceFailover(nil); !ok {
			t.Fatal("JP switch refused")
		}
		l.expect(t, e, 2, 4)
		// A 15s freshness limit is shorter than the interval between checks.
		// Other lanes' idle heartbeats must not restart or accelerate the series.
		time.Sleep(119 * time.Second)
		if e.PathState().ActivePathID != 2 {
			t.Fatal("premature failback")
		}
		time.Sleep(4 * time.Second)
		if e.PathState().ActivePathID != 1 || l.sets[1].Load() != 2 {
			t.Fatal("failed to collect three spaced confirmations")
		}
	})
}
