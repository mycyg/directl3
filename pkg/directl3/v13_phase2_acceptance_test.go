package directl3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// v13P2AccLink is an independent full-duplex loopback TCP test link for Phase 2
// acceptance gates supporting per-peer routing, per-path outages, wire-level
// control-frame auditing (strictly verifying zero unsolicited 0x08..0x0F frames
// and zero CtrlFeatures before PathCAPAck), and per-path probe throttling.
type v13P2AccLink struct {
	srv *Engine

	down [5]atomic.Bool

	mu                 sync.Mutex
	srvConnPath        map[net.Conn]uint8
	cliConnPath        map[net.Conn]uint8
	peerBlockFeatures  map[string]bool
	peerUnsolicitedP2  map[string]uint64
	peerFeaturesPreCAP map[string]bool
	pathProbeDelay     [5]time.Duration
	userTxByPath       [5]atomic.Uint64
	setsByPath         [5]atomic.Uint32
}

func newV13P2AccLink() *v13P2AccLink {
	return &v13P2AccLink{
		srvConnPath:        make(map[net.Conn]uint8),
		cliConnPath:        make(map[net.Conn]uint8),
		peerBlockFeatures:  make(map[string]bool),
		peerUnsolicitedP2:  make(map[string]uint64),
		peerFeaturesPreCAP: make(map[string]bool),
	}
}

func (l *v13P2AccLink) Name() string { return TransportLowEntropy }
func (l *v13P2AccLink) Close() error { return nil }

func (l *v13P2AccLink) setPeerBlockFeatures(peerID string, block bool) {
	l.mu.Lock()
	l.peerBlockFeatures[peerID] = block
	l.mu.Unlock()
}

func (l *v13P2AccLink) setPathProbeDelay(pathID uint8, d time.Duration) {
	l.mu.Lock()
	if int(pathID) < len(l.pathProbeDelay) {
		l.pathProbeDelay[pathID] = d
	}
	l.mu.Unlock()
}

func (l *v13P2AccLink) unsolicitedP2Count(peerID string) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.peerUnsolicitedP2[peerID]
}

func (l *v13P2AccLink) featuresPreCAP(peerID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.peerFeaturesPreCAP[peerID]
}

type v13P2AccConn struct {
	net.Conn
	link         *v13P2AccLink
	peerID       string
	pathID       uint8
	port         int
	server       bool
	sharedCAPAck *atomic.Bool
}

func (c *v13P2AccConn) LocalAddr() net.Addr { return &net.TCPAddr{Port: c.port} }

func isPhase2ControlOp(op uint8) bool {
	switch op {
	case CtrlFeatures, CtrlPathTelemetry, CtrlPathProbeReq, CtrlPathProbeData, CtrlPathProbeRes, CtrlLaneAdvisory:
		return true
	default:
		return false
	}
}

func (c *v13P2AccConn) Write(b []byte) (int, error) {
	if len(b) > 2 {
		if items, _, err := UnpackRawSubEntries(b[2:]); err == nil {
			for _, it := range items {
				switch it.SubType {
				case SubControl:
					if len(it.Payload) == 0 {
						continue
					}
					op := it.Payload[0]
					if op == CtrlPathState {
						if m, err := DecodeCtrlPathState(it.Payload, !c.server); err == nil {
							if m.Flags == PathCAPAck && c.sharedCAPAck != nil {
								c.sharedCAPAck.Store(true)
							}
							if m.Flags == PathSet && !c.server {
								c.link.setsByPath[m.PathID].Add(1)
							}
						}
					}
					if !c.server && op == CtrlFeatures {
						if c.sharedCAPAck != nil && !c.sharedCAPAck.Load() {
							c.link.mu.Lock()
							c.link.peerFeaturesPreCAP[c.peerID] = true
							c.link.mu.Unlock()
						}
						c.link.mu.Lock()
						blocked := c.link.peerBlockFeatures[c.peerID]
						c.link.mu.Unlock()
						if blocked {
							// Simulate a pure v1.2 client that never sends CtrlFeatures.
							return len(b), nil
						}
					}
					if c.server && isPhase2ControlOp(op) {
						c.link.mu.Lock()
						blocked := c.link.peerBlockFeatures[c.peerID]
						if blocked {
							c.link.peerUnsolicitedP2[c.peerID]++
						}
						var delay time.Duration
						if op == CtrlPathProbeData && int(c.pathID) < len(c.link.pathProbeDelay) {
							delay = c.link.pathProbeDelay[c.pathID]
						}
						c.link.mu.Unlock()
						if delay > 0 {
							time.Sleep(delay)
						}
					}
				case SubIPComplete, SubDualIP, SubIPFragStart:
					c.link.userTxByPath[c.pathID].Add(1)
				}
			}
		}
	}
	return c.Conn.Write(b)
}

func (l *v13P2AccLink) Handshake(ctx context.Context, raw net.Conn) (TransportConn, error) {
	peerID := "peer-alpha"
	if ac, ok := raw.(*v13P2AccConn); ok && ac.peerID != "" {
		peerID = ac.peerID
	}
	return (&memTestServerTransport{peerID: peerID}).Handshake(ctx, raw)
}

func (l *v13P2AccLink) DialForPeer(ctx context.Context, entry EntryConfig, peerID string) (TransportConn, error) {
	id := entry.PathID
	if l.down[id].Load() {
		return nil, net.ErrClosed
	}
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
	sw := &v13P2AccConn{Conn: srvRaw, link: l, peerID: peerID, pathID: id, port: port, server: true, sharedCAPAck: &seenCAPAck}
	cw := &v13P2AccConn{Conn: cliRaw, link: l, peerID: peerID, pathID: id, port: port, server: false, sharedCAPAck: &seenCAPAck}

	l.mu.Lock()
	l.srvConnPath[sw] = id
	l.srvConnPath[srvRaw] = id
	l.cliConnPath[cw] = id
	l.cliConnPath[cliRaw] = id
	l.mu.Unlock()

	go l.srv.handleServerConn(ctx, sw)

	return &memBlockConn{Conn: cw, peerID: peerID, laneID: -1}, nil
}

func (l *v13P2AccLink) Dial(ctx context.Context, entry EntryConfig) (TransportConn, error) {
	return l.DialForPeer(ctx, entry, "peer-alpha")
}

// Phase 2 Acceptance Gate 1:
// 4-path 20-slot LayoutVersionV2 steady-state strictly 6 live sockets (5 active + 1 hot + 0 cold),
// zero cross-path user IP striping, takeover to Path 4 scales to 5 lanes (1+4) without bumping
// CommittedGen post-ACK, dynamic Hot Standby re-election + surplus reclaim back to 6 live sockets,
// and open AGGFRAG fragment chains finish draining before slot reclamation.
func TestV13P2Acc_20SlotElasticScalingSteady6AndTakeover(t *testing.T) {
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
	c.EntryFailover.AdaptivePrimary = false
	c.EntryFailover.RecoveryStableWindow = Duration(200 * time.Millisecond)

	link := newV13P2AccLink()
	var err error
	link.srv, err = NewEngine(s, NewPipeTun("exit-p2g1", 1380, 64), EngineDeps{ServerTransport: link})
	if err != nil {
		t.Fatal(err)
	}
	if err := link.srv.peerTable.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer link.srv.peerTable.CloseAll()

	cli, err := NewEngine(c, NewPipeTun("cli-p2g1", 1380, 64), EngineDeps{ClientTransport: link})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	// 1. Steady-state strictly 6 live sockets: Path 1 (0..4) + Path 2 Hot Express (5); 6..19 closed.
	phaseWait(t, func() bool {
		return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
			cli.PathState().ActivePathID == 1 && cli.Snapshot().NegotiatedFeatures == Phase2FeatureBits
	})
	if link.featuresPreCAP("peer-alpha") {
		t.Fatal("CtrlFeatures (0x08) emitted before PathCAPAck (inside candidate handshake)")
	}
	if cli.PathState().CommittedGen != 1 || cli.PathState().IssuedGen != 1 {
		t.Fatalf("expected CommittedGen==1 without generation bump during 5-lane expansion, got %+v", cli.PathState())
	}
	for i, sl := range cli.lanes {
		wantOpen := (i >= 0 && i <= 4) || i == 5
		if (sl.usable() != nil) != wantOpen {
			t.Fatalf("steady-state slot %d open=%v, want %v", i, sl.usable() != nil, wantOpen)
		}
	}
	snap1 := cli.Snapshot()
	if snap1.ActiveLayoutVersion != LayoutVersionV2 || snap1.SteadyLaneTarget != 6 || snap1.HotPathID != 2 {
		t.Fatalf("unexpected steady-state snapshot: ver=%d target=%d hot=%d",
			snap1.ActiveLayoutVersion, snap1.SteadyLaneTarget, snap1.HotPathID)
	}

	// Verify zero cross-path user IP striping on Path 1.
	for pid := 1; pid <= 4; pid++ {
		link.userTxByPath[pid].Store(0)
	}
	pc := link.srv.peerTable.ActiveByID("peer-alpha")
	remote := [4]byte{203, 0, 113, 99}
	for i := 0; i < 6; i++ {
		up := buildIPv4UDP(pc.AssignedIP, remote, uint16(41000+i), 443, []byte(fmt.Sprintf("p1-up-%d", i)))
		cli.RouteOutboundPacket(up)
		select {
		case got := <-link.srv.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, up) {
				t.Fatal("Path 1 uplink payload mismatch")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Path 1 uplink stalled")
		}
	}
	if link.userTxByPath[1].Load() == 0 || link.userTxByPath[2].Load()+link.userTxByPath[3].Load()+link.userTxByPath[4].Load() != 0 {
		t.Fatalf("Path 1 cross-path striping detected: counts=%d,%d,%d,%d",
			link.userTxByPath[1].Load(), link.userTxByPath[2].Load(), link.userTxByPath[3].Load(), link.userTxByPath[4].Load())
	}

	// 2. Cut Paths 1, 2, 3 -> Path 4 takes over via CtrlPathState (0x07) SET/ACK and scales to 5 lanes (15..19).
	link.down[1].Store(true)
	link.down[2].Store(true)
	link.down[3].Store(true)
	for _, id := range []int{0, 1, 2, 3, 4, 5} {
		if lc := cli.lanes[id].active.Load(); lc != nil {
			lc.Close()
		}
	}

	var genAtCommit uint32
	phaseWait(t, func() bool {
		a := cli.PathState()
		b := pc.PathState()
		if a.Pending == nil && a.ActivePathID == 4 && b.ActivePathID == 4 && a.CommittedGen == b.CommittedGen {
			genAtCommit = a.CommittedGen
			return true
		}
		return false
	})

	// Wait for all 5 slots (15..19) on Path 4 to establish and confirm CommittedGen did NOT bump post-ACK.
	phaseWait(t, func() bool {
		for id := 15; id <= 19; id++ {
			if cli.lanes[id].usable() == nil {
				return false
			}
		}
		return true
	})
	if gotGen := cli.PathState().CommittedGen; gotGen != genAtCommit {
		t.Fatalf("scaling Path 4 to 5 lanes bumped CommittedGen: %d -> %d", genAtCommit, gotGen)
	}

	// 3. Restore Path 3 (healthy) & Path 1 (degraded) -> dynamic Hot Standby elects Path 3 (slot 10)
	// and reclaims surplus slots so steady state returns strictly to 6 live sockets (15..19 + 10).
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
		At: now, PathID: 3, SRTT: 42 * time.Millisecond, DeliveryBps: 28_000_000,
		ActiveDemand: true, Verified: true,
	})
	cli.pathQuality.Evaluate(3, now)

	cli.pathMu.Lock()
	cli.warm.failed[3] = false
	cli.recomputeLanePlanLocked()
	cli.pathMu.Unlock()
	link.down[3].Store(false)
	cli.broadcastWake()

	phaseWait(t, func() bool {
		return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
			cli.lanes[10].usable() != nil && cli.Snapshot().HotPathID == 3
	})
	if cli.PathState().CommittedGen != genAtCommit {
		t.Fatalf("hot standby re-election/reclaim bumped CommittedGen: %d -> %d", genAtCommit, cli.PathState().CommittedGen)
	}
	for i, sl := range cli.lanes {
		wantOpen := (i >= 15 && i <= 19) || i == 10
		if (sl.usable() != nil) != wantOpen {
			t.Fatalf("post-takeover slot %d open=%v, want %v", i, sl.usable() != nil, wantOpen)
		}
	}

	// Verify strict single-active-path user traffic on Path 4 only.
	for pid := 1; pid <= 4; pid++ {
		link.userTxByPath[pid].Store(0)
	}
	for i := 0; i < 8; i++ {
		up := buildIPv4UDP(pc.AssignedIP, remote, uint16(42000+i), 443, []byte(fmt.Sprintf("p4-up-%d", i)))
		cli.RouteOutboundPacket(up)
		select {
		case got := <-link.srv.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, up) {
				t.Fatal("Path 4 uplink payload mismatch")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Path 4 uplink stalled")
		}
		down := buildIPv4UDP(remote, pc.AssignedIP, 443, uint16(42000+i), []byte(fmt.Sprintf("p4-dn-%d", i)))
		pc.RouteOutboundPacket(down)
		select {
		case got := <-cli.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, down) {
				t.Fatal("Path 4 downlink payload mismatch")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Path 4 downlink stalled")
		}
	}
	if link.userTxByPath[4].Load() == 0 || link.userTxByPath[1].Load()+link.userTxByPath[2].Load()+link.userTxByPath[3].Load() != 0 {
		t.Fatalf("Path 4 cross-path striping detected: counts=%d,%d,%d,%d",
			link.userTxByPath[1].Load(), link.userTxByPath[2].Load(), link.userTxByPath[3].Load(), link.userTxByPath[4].Load())
	}

	// 4. Open AGGFRAG fragment chain defers reclamation until SubIPFragEnd finishes draining.
	link.down[1].Store(false)
	cli.pathMu.Lock()
	cli.warm.failed[1] = false
	cli.requestColdPathLocked(1)
	cli.pathMu.Unlock()
	phaseWait(t, func() bool { return cli.lanes[0].usable() != nil })

	fragLC := cli.lanes[0].usable()
	cli.lanes[0].onTxBlockWritten(fragLC, []byte{SubIPFragStart, 0, 1, 0xAA})
	cli.pathMu.Lock()
	cli.warm.requested[1] = false
	cli.recomputeLanePlanLocked()
	cli.pathMu.Unlock()
	cli.warmupTick(time.Now(), 0)
	if cli.lanes[0].usable() != fragLC || fragLC.closed.Load() {
		t.Fatal("reclaimed retiring slot 0 while an AGGFRAG fragment chain was open")
	}
	cli.lanes[0].onTxBlockWritten(fragLC, []byte{SubIPFragEnd, 0, 1, 0xBB})
	phaseWait(t, func() bool {
		return fragLC.closed.Load() && cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6
	})
}

// Phase 2 Acceptance Gate 2:
// Downlink-only Grey Failure on Path 1 (clean client uplink ACKs, server downlink 3.6% retrans / 890 Kbps)
// -> server emits CtrlPathTelemetry (0x09) -> client enters PathSoftDegraded ->
// probes Hot Standby Path 2 (Pong-alive, wire-throttled/starved to ~27 KB/s) -> REJECTS Path 2 ->
// probes Cold Standby Path 4 (Direct-Exit, clean high capacity) -> PASSES & PROMOTES Path 4 via
// CtrlPathState (0x07) SET/ACK (EntrySwitches >= 1, both sides converge on ActivePathID=4 & same
// CommittedGen, zero TUN/user stats pollution from probe traffic, anti-flapping hold blocks ping-pong).
func TestV13P2Acc_DownlinkGreyFailureCapacityProbeSkipsStarvedHot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c, s := v13TwentySlotConfigs(t)
	for _, cfg := range []*Config{&c, &s} {
		cfg.Transport = TransportLowEntropy
		cfg.Health.PongTimeout = 250 * time.Millisecond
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
	c.EntryFailover.SoftSwitchHold = Duration(1200 * time.Millisecond)       // Real hold to verify anti-flapping
	c.EntryFailover.RecoveryStableWindow = Duration(2500 * time.Millisecond) // Real stability guard
	c.EntryFailover.StandbyFreshness = Duration(3 * time.Second)
	c.EntryFailover.FailbackCheckInterval = Duration(40 * time.Millisecond)
	c.EntryFailover.FailbackHealthyChecks = 2
	c.EntryFailover.HandshakeQuietWindow = Duration(10 * time.Millisecond)

	link := newV13P2AccLink()
	// Physically wire-throttle Path 2 (Relay-B) ProbeData chunks to ~27 KB/s (38ms / 1024B)
	// while keeping Pongs instantaneous so Relay-B looks Ping-alive yet fails Level 3 capacity probing!
	link.setPathProbeDelay(2, 38*time.Millisecond)

	var (
		cliStep atomic.Uint64
		srvStep atomic.Uint64
		phase   atomic.Int32 // 0=healthy bootstrap, 1=downlink grey failure, 2=Path1 healed (anti-flapping test)
	)

	// Client uplink ACKs are 100% clean & AppLimited throughout (download-only blind spot).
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

	srvReadSample := func(conn net.Conn) (TCPSample, error) {
		link.mu.Lock()
		pid := link.srvConnPath[conn]
		link.mu.Unlock()
		if pid == 0 {
			return TCPSample{}, ErrTCPInfoUnavailable
		}
		n := srvStep.Add(1)
		ph := phase.Load()
		if ph == 0 {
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
			if ph == 2 {
				// Path 1 suddenly heals completely -> anti-flapping hold MUST prevent ping-pong!
				return TCPSample{
					At:              time.Now(),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          40_000,
					RTTVarUs:        3_000,
					MinRTTUs:        40_000,
					RTOUs:           200_000,
					Unacked:         4,
					BytesAcked:      n * 80_000,
					DataSegsOut:     uint32(n * 160),
					TotalRetrans:    0,
					DeliveryRateBps: 35_000_000,
					AppLimited:      false,
				}, nil
			}
			// Path 1 (Relay-A): Downlink-only Grey Failure (3.6% retrans, 890 Kbps, 96 KiB backlog).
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
			// Path 2 (Hot Standby Relay-B): Pong alive, clean RTT, YET starved at ~27 KB/s (216 Kbps)!
			return TCPSample{
				At:              time.Now(),
				Valid:           true,
				MSS:             1368,
				SRTTUs:          52_000,
				RTTVarUs:        5_000,
				MinRTTUs:        48_000,
				RTOUs:           240_000,
				Unacked:         8,
				BytesAcked:      n * 500,
				DataSegsOut:     uint32(n * 140),
				TotalRetrans:    uint32(n * 5),
				DeliveryRateBps: 27 * 1024 * 8, // ~221 Kbps
				AppLimited:      false,
			}, nil
		default:
			// Path 4 (Cold Direct-Exit): Clean 31.5 Mbps, 0.005% retrans, 73ms RTT!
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
				AppLimited:      false,
			}, nil
		}
	}

	var err error
	link.srv, err = NewEngine(s, NewPipeTun("exit-p2g2", 1380, 64), EngineDeps{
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

	cli, err := NewEngine(c, NewPipeTun("cli-p2g2", 1380, 64), EngineDeps{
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

	phaseWait(t, func() bool {
		return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
			cli.PathState().ActivePathID == 1 && cli.Snapshot().NegotiatedFeatures == Phase2FeatureBits &&
			cli.stats.TelemetryFramesRecv.Load() >= 1 && link.srv.stats.TelemetryFramesSent.Load() >= 1
	})

	// Path 3 offline; trigger downlink-only Grey Failure on Path 1.
	link.down[3].Store(true)
	phase.Store(1)

	promoteDeadline := time.Now().Add(8 * time.Second)
	for {
		a := cli.PathState()
		b := link.srv.peerTable.ActiveByID("peer-alpha").PathState()
		if a.ActivePathID == 2 || b.ActivePathID == 2 {
			t.Fatalf("wrongly promoted capacity-starved Hot Standby Path 2! cli=%+v srv=%+v", a, b)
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
			t.Fatalf("did not promote Path 4 cleanly:\ncli=%+v srv=%+v lanes=%d/%d\nsnap=%+v\nq1=%+v\nq2=%+v\nq4=%+v",
				a, b, cli.ActiveLaneCount(), link.srv.ActiveLaneCount(), cli.Snapshot(), q1, q2, q4)
		}
		time.Sleep(15 * time.Millisecond)
	}

	snap := cli.Snapshot()
	srvSnap := link.srv.Snapshot()
	if snap.EntrySwitches < 1 || link.setsByPath[4].Load() < 1 {
		t.Fatalf("expected EntrySwitches>=1 and SET on Path 4, got switches=%d sets[4]=%d",
			snap.EntrySwitches, link.setsByPath[4].Load())
	}
	if snap.TelemetryFramesRecv == 0 || srvSnap.TelemetryFramesSent == 0 {
		t.Fatalf("expected CtrlPathTelemetry frames, cliRecv=%d srvSent=%d", snap.TelemetryFramesRecv, srvSnap.TelemetryFramesSent)
	}
	if snap.CapacityProbesRejected < 1 || snap.CapacityProbesPassed < 1 || snap.CapacityProbesRun < 2 {
		t.Fatalf("expected >=1 rejected (Path 2) and >=1 passed (Path 4) capacity probes, got run=%d pass=%d rej=%d",
			snap.CapacityProbesRun, snap.CapacityProbesPassed, snap.CapacityProbesRejected)
	}
	// Strictly zero TUN / user packet stats pollution from control-plane probes or telemetry!
	if cli.stats.RxPackets.Load() != 0 || cli.stats.TxPackets.Load() != 0 ||
		link.srv.stats.RxPackets.Load() != 0 || link.srv.stats.TxPackets.Load() != 0 {
		t.Fatalf("control-plane probe polluted user stats: cliTx=%d cliRx=%d srvTx=%d srvRx=%d",
			cli.stats.TxPackets.Load(), cli.stats.RxPackets.Load(), link.srv.stats.TxPackets.Load(), link.srv.stats.RxPackets.Load())
	}

	// Anti-flapping check: immediately heal Path 1 to pristine 35 Mbps while idle;
	// SoftSwitchHold (1.2s) + RecoveryStableWindow (2.5s) MUST prevent ping-pong!
	switchesBeforeHold := snap.EntrySwitches
	phase.Store(2)
	time.Sleep(600 * time.Millisecond)
	aHold := cli.PathState()
	bHold := link.srv.peerTable.ActiveByID("peer-alpha").PathState()
	if aHold.ActivePathID != 4 || bHold.ActivePathID != 4 || cli.Snapshot().EntrySwitches != switchesBeforeHold {
		t.Fatalf("anti-flapping hold violated! cli=%+v srv=%+v switches=%d->%d",
			aHold, bHold, switchesBeforeHold, cli.Snapshot().EntrySwitches)
	}
	if cli.pathQuality.CanFailback(4, 1, time.Now()) {
		t.Fatal("CanFailback(4, 1) returned true inside SoftSwitchHold / RecoveryStableWindow")
	}
}

// Phase 2 Acceptance Gate 3:
// Single v1.3 20-slot server with CompatLayoutV1 (9-slot) serves BOTH an unnegotiated
// v1.2-style 9-slot client (zero unsolicited Phase 2 control frames) AND a v1.3 20-slot client
// concurrently; unknown layout digest is strictly rejected; cross-version session mixing is
// strictly rejected; server DetachLane after 30s+ MSS raise does NOT self-deadlock sessionMu.
func TestV13P2Acc_DualLayoutV12InteropAndRejectUnknownDigest(t *testing.T) {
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

	c1.PeerID = "peer-v12"
	c1.TokenHex = kV1.TokenHex
	c1.RealityShortID = kV1.ShortIDHex
	c1.Transport = TransportLowEntropy
	c1.Health.PongTimeout = 200 * time.Millisecond
	c1.Health.AdaptivePongTimeout = false
	c1.TFC.Profile = TFCProfilePerf
	c1.Lifecycle.LazyDialMin = time.Millisecond
	c1.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c1.StatsInterval = 0

	c2.PeerID = "peer-alpha"
	c2.Transport = TransportLowEntropy
	c2.Health.PongTimeout = 200 * time.Millisecond
	c2.Health.AdaptivePongTimeout = false
	c2.TFC.Profile = TFCProfilePerf
	c2.Lifecycle.LazyDialMin = time.Millisecond
	c2.Lifecycle.LazyDialMax = 2 * time.Millisecond
	c2.StatsInterval = 0

	s.Transport = TransportLowEntropy
	s.Health.PongTimeout = 200 * time.Millisecond
	s.Health.AdaptivePongTimeout = false
	s.TFC.Profile = TFCProfilePerf
	s.StatsInterval = 0
	s.CompatLayoutV1 = v12NineSlotLayout()
	s.Peers = append(s.Peers,
		PeerConfig{ID: "peer-v12", ShortID: kV1.ShortIDHex, TokenHex: kV1.TokenHex, AssignedIP: "198.51.100.3"},
		PeerConfig{ID: "peer-bad", ShortID: kBad.ShortIDHex, TokenHex: kBad.TokenHex, AssignedIP: "198.51.100.4"},
	)

	link := newV13P2AccLink()
	// Make peer-v12 behave as a pure unnegotiated v1.2 client (never sends CtrlFeatures 0x08).
	link.setPeerBlockFeatures("peer-v12", true)

	link.srv, err = NewEngine(s, NewPipeTun("exit-p2g3", 1380, 64), EngineDeps{ServerTransport: link})
	if err != nil {
		t.Fatal(err)
	}
	if err := link.srv.peerTable.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer link.srv.peerTable.CloseAll()

	cliV2, err := NewEngine(c2, NewPipeTun("cli-v2-g3", 1380, 64), EngineDeps{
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

	cliV1, err := NewEngine(c1, NewPipeTun("cli-v1-g3", 1380, 64), EngineDeps{
		ClientTransport: &funcClientTransport{dialFn: func(dCtx context.Context, e EntryConfig) (TransportConn, error) {
			return link.DialForPeer(dCtx, e, "peer-v12")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	doneV1 := make(chan error, 1)
	go func() { doneV1 <- cliV1.Run(ctx) }()
	defer func() { cancel(); <-doneV1 }()

	// Both V2 (6 steady sockets, negotiated) and unnegotiated V1 (4 sockets, 0 features) converge simultaneously!
	phaseWait(t, func() bool {
		return cliV2.ActiveLaneCount() == 6 &&
			cliV1.ActiveLaneCount() == 4 &&
			link.srv.peerTable.ActiveByID("peer-alpha").ActiveLaneCount() == 6 &&
			link.srv.peerTable.ActiveByID("peer-v12").ActiveLaneCount() == 4 &&
			cliV2.Snapshot().NegotiatedFeatures == Phase2FeatureBits &&
			cliV2.PathState().ActivePathID == 1 &&
			cliV1.PathState().ActivePathID == 1
	})

	// Bidirectional data exchange on both peers concurrently (including after V1 fails over to Path 2,
	// exercising overlapping slot index 3: Path 2 Express in V1 vs Path 1 Bulk in V2!).
	if _, ok := cliV1.ForceFailover(ctx); !ok {
		t.Fatal("V1 ForceFailover failed")
	}
	phaseWait(t, func() bool {
		a := cliV1.PathState()
		b := link.srv.peerTable.ActiveByID("peer-v12").PathState()
		return a.Pending == nil && a.ActivePathID == 2 && b.ActivePathID == 2 && cliV1.lanes[4].usable() != nil
	})

	remote := [4]byte{203, 0, 113, 88}
	for _, tc := range []struct {
		name string
		cli  *Engine
		ip   [4]byte
	}{
		{"v2-20slot", cliV2, [4]byte{198, 51, 100, 2}},
		{"v12-9slot", cliV1, [4]byte{198, 51, 100, 3}},
	} {
		up := buildIPv4UDP(tc.ip, remote, 6100, 443, []byte("up-"+tc.name))
		tc.cli.RouteOutboundPacket(up)
		select {
		case got := <-link.srv.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, up) {
				t.Fatalf("%s uplink mismatch", tc.name)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s uplink stalled", tc.name)
		}
		down := buildIPv4UDP(remote, tc.ip, 443, 6100, []byte("dn-"+tc.name))
		link.srv.peerTable.LookupByIP(tc.ip).RouteOutboundPacket(down)
		select {
		case got := <-tc.cli.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, down) {
				t.Fatalf("%s downlink mismatch", tc.name)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s downlink stalled", tc.name)
		}
	}

	// Verify server emitted ZERO unsolicited Phase 2 control frames (0x08..0x0F) to unnegotiated peer-v12.
	time.Sleep(150 * time.Millisecond)
	if got := link.unsolicitedP2Count("peer-v12"); got != 0 {
		t.Fatalf("server emitted %d unsolicited Phase 2 control frames to unnegotiated v1.2 peer!", got)
	}
	if link.srv.peerTable.ActiveByID("peer-v12").negotiatedFeatures.Load() != 0 {
		t.Fatal("unnegotiated v1.2 peer unexpectedly has non-zero negotiatedFeatures")
	}

	// Unknown layout digest is strictly rejected.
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
	cliBad, err := NewEngine(cBad, NewPipeTun("cli-bad-g3", 1380, 16), EngineDeps{
		ClientTransport: &funcClientTransport{dialFn: func(dCtx context.Context, e EntryConfig) (TransportConn, error) {
			return link.DialForPeer(dCtx, e, "peer-bad")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeConflicts := link.srv.stats.PathConflicts.Load()
	if err := cliBad.bootstrap(ctx); !errors.Is(err, ErrTopologyMismatch) {
		t.Fatalf("expected ErrTopologyMismatch for unknown digest, got %v", err)
	}
	if link.srv.stats.PathConflicts.Load() <= beforeConflicts {
		t.Fatal("server did not record PathConflicts for unknown digest")
	}

	// Cross-version session mixing is strictly rejected: attempt to attach a V1 9-slot lane
	// carrying the EXACT active sessionID of V2 peer-alpha!
	cMix := c1
	cMix.PeerID = "peer-alpha"
	cMix.TokenHex = c2.TokenHex
	cMix.RealityShortID = c2.RealityShortID
	cliMix, err := NewEngine(cMix, NewPipeTun("cli-mix-g3", 1380, 16), EngineDeps{
		ClientTransport: &funcClientTransport{dialFn: func(dCtx context.Context, e EntryConfig) (TransportConn, error) {
			return link.DialForPeer(dCtx, e, "peer-alpha")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cliMix.sessionID = cliV2.SessionID() // Same active sessionID as V2 peer-alpha!
	beforeMixConflicts := link.srv.stats.PathConflicts.Load()
	if err := cliMix.negotiate(ctx, cliMix.lanes[0], cMix.Entries[0], nil, false); !errors.Is(err, ErrTopologyMismatch) {
		t.Fatalf("expected ErrTopologyMismatch for cross-version V1+V2 session mixing, got %v", err)
	}
	if link.srv.stats.PathConflicts.Load() <= beforeMixConflicts {
		t.Fatal("server did not record PathConflicts for cross-version session mixing")
	}

	// Regression check for re-entrant sessionMu deadlock in PeerContext.removeLaneFromBlockBudget:
	// Set up a pending MSS raise >= 30s on server peer-alpha Path 1, then trigger DetachLane on a
	// lower-MSS slot so pbb.RemoveLane returns changed==true inside disconnectLocked (holding sessionMu).
	pcV2 := link.srv.peerTable.ActiveByID("peer-alpha")
	pbb := pcV2.getOrCreateBlockBudget(1)
	t0 := time.Now().Add(-40 * time.Second)
	pbb.ObserveLaneMSS(1, 1368, t0)
	pbb.ObserveLaneMSS(1, 1368, t0.Add(time.Second)) // Shrink confirmed to 1368 (AlignedCap=1344)
	pbb.ObserveLaneMSS(2, 1460, t0.Add(2*time.Second))
	pbb.ObserveLaneMSS(1, 1460, t0.Add(3*time.Second)) // Starts 30s raise window at t0+3s

	detachDone := make(chan struct{})
	go func() {
		if lc1 := pcV2.lanes[1].active.Load(); lc1 != nil {
			pcV2.DetachLane(pcV2.lanes[1], lc1)
		}
		close(detachDone)
	}()
	select {
	case <-detachDone:
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: PeerContext.DetachLane self-deadlocked on pc.sessionMu via removeLaneFromBlockBudget!")
	}
}

// Phase 2 Acceptance Gate 4:
// (a) Server detects degraded server-outbound lane -> emits rate-limited CtrlLaneAdvisory (0x0F) ->
// client executes Soft-Replace MBB (LaneAdvisoriesSent/Recv >= 1, SoftReplacements >= 1, sole dialer).
// (b) Server publishes replacement (ReplaceServerPublished >= 1) and final Pong #2 is lost ->
// old reader exit MUST NOT detach newly published lane, and client recovers cleanly on the same slot
// (ReplaceRecoveryRequired >= 1).
func TestV13P2Acc_LaneAdvisoryAndMBBPong2LostRecovery(t *testing.T) {
	t.Run("CtrlLaneAdvisoryTriggersRateLimitedClientMBBSoftReplace", func(t *testing.T) {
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

		link := newV13P2AccLink()
		var (
			stalledConn atomic.Value // net.Conn of original server Bulk slot 1
			step        atomic.Uint64
		)
		srvReadSample := func(conn net.Conn) (TCPSample, error) {
			n := step.Add(1)
			if v := stalledConn.Load(); v != nil && v == conn {
				return TCPSample{
					At:              time.Now(),
					Valid:           true,
					MSS:             1368,
					SRTTUs:          65_000,
					RTTVarUs:        12_000,
					MinRTTUs:        50_000,
					RTOUs:           320_000,
					Unacked:         24,
					NotsentBytes:    64 * 1024,
					BytesAcked:      1024, // Frozen -> triggers server-side SoftReplaceAfter!
					DataSegsOut:     160,
					TotalRetrans:    10,
					DeliveryRateBps: 450_000,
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
		link.srv, err = NewEngine(s, NewPipeTun("exit-p2g4a", 1380, 64), EngineDeps{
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

		cli, err := NewEngine(c, NewPipeTun("cli-p2g4a", 1380, 64), EngineDeps{ClientTransport: link})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cli.Run(ctx) }()
		defer func() { cancel(); <-done }()

		phaseWait(t, func() bool {
			return cli.ActiveLaneCount() == 6 && link.srv.ActiveLaneCount() == 6 &&
				cli.Snapshot().NegotiatedFeatures == Phase2FeatureBits &&
				cli.lanes[1].usable() != nil && link.srv.peerTable.ActiveByID("peer-alpha").lanes[1].usable() != nil
		})

		pc := link.srv.peerTable.ActiveByID("peer-alpha")
		origCliID := cli.lanes[1].usable().connInstanceID
		origSrvLC := pc.lanes[1].usable()
		origSrvID := origSrvLC.connInstanceID
		stalledConn.Store(origSrvLC.conn.RawConn())

		phaseWait(t, func() bool {
			cCur := cli.lanes[1].usable()
			sCur := pc.lanes[1].usable()
			return cCur != nil && cCur.connInstanceID != origCliID &&
				sCur != nil && sCur.connInstanceID != origSrvID &&
				link.srv.stats.LaneAdvisoriesSent.Load() >= 1 &&
				cli.stats.LaneAdvisoriesRecv.Load() >= 1 &&
				cli.stats.SoftReplacements.Load() >= 1 &&
				link.srv.stats.ReplaceServerPublished.Load() >= 1 &&
				cli.stats.ReplaceClientConfirmed.Load() >= 1
		})

		// Rate-limiting check: server advisory cooldown must suppress storms.
		if sent := link.srv.stats.LaneAdvisoriesSent.Load(); sent > 2 {
			t.Fatalf("CtrlLaneAdvisory was not rate-limited: sent=%d", sent)
		}
	})

	t.Run("ServerPublishPong2LostRecoveryAndOldReaderIsolation", func(t *testing.T) {
		p := newPhasePair(t, false, false)
		p.boot(1)

		cliSlot, srvSlot := p.e.lanes[0], p.pc.lanes[0]
		oldCli, oldSrv := cliSlot.usable(), srvSlot.usable()
		oldSrvID := oldSrv.connInstanceID

		// 1. Clean MBB replacement: old reader DetachLane MUST NEVER detach newly published conn.
		if err := p.open(0, oldCli); err != nil {
			t.Fatalf("planned MBB roll failed: %v", err)
		}
		newSrv := srvSlot.usable()
		if newSrv == nil || newSrv.connInstanceID == oldSrvID {
			t.Fatal("server did not publish fresh connInstanceID on MBB roll")
		}
		if p.pc.engine.stats.ReplaceServerPublished.Load() < 1 || p.e.stats.ReplaceClientConfirmed.Load() < 1 {
			t.Fatalf("missing MBB publish/confirm stats: pub=%d conf=%d",
				p.pc.engine.stats.ReplaceServerPublished.Load(), p.e.stats.ReplaceClientConfirmed.Load())
		}
		p.pc.DetachLane(srvSlot, oldSrv)
		if cur := srvSlot.active.Load(); cur == nil || cur.connInstanceID != newSrv.connInstanceID {
			t.Fatal("old reader exit detached newly published server connection!")
		}

		// 2. Final Pong #2 lost AFTER server published: ReplaceRecoveryRequired >= 1 and clean slot recovery!
		oldCli = cliSlot.usable()
		oldCliID := oldCli.connInstanceID
		p.l.fault.Store(dropSecond)
		errCh := make(chan error, 1)
		go func() { errCh <- p.open(0, oldCli) }()
		select {
		case <-p.l.secondPong:
			if p.pc.engine.stats.ReplaceServerPublished.Load() < 2 {
				t.Fatalf("expected ReplaceServerPublished >= 2, got %d", p.pc.engine.stats.ReplaceServerPublished.Load())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("server never sent Pong #2")
		}
		if err := <-errCh; err == nil {
			t.Fatal("expected Pong #2 loss timeout error")
		}
		if p.e.stats.ReplaceRecoveryRequired.Load() < 1 {
			t.Fatalf("expected ReplaceRecoveryRequired >= 1, got %d", p.e.stats.ReplaceRecoveryRequired.Load())
		}
		phaseWait(t, func() bool {
			return cliSlot.active.Load() == nil && srvSlot.active.Load() == nil
		})
		if err := p.open(0, nil); err != nil {
			t.Fatalf("slot recovery failed after Pong #2 loss: %v", err)
		}
		if recovered := cliSlot.usable(); recovered == nil || recovered.connInstanceID == oldCliID {
			t.Fatal("expected fresh connInstanceID on recovered slot")
		}
		p.wait(1, 2)
	})
}

// Phase 2 Acceptance Gate 5:
// Pure RFC 9484 connect-ip emits zero private 0x08..0x0F control frames; both 20-slot
// example configs load cleanly via LoadConfig (with injected test credentials) and pass
// strict hygiene (ASCII-only, RFC 5737 IPs, www.example.com, zero real secrets).
func TestV13P2Acc_ConnectIPAndExampleConfigs(t *testing.T) {
	t.Run("ConnectIPPureRFC9484ZeroPrivateControlFrames", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		kg, err := Keygen()
		if err != nil {
			t.Fatal(err)
		}
		var sawPrivateFrame atomic.Bool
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
		srvCfg.Peers = []PeerConfig{{ID: "peer-cip-acc", ShortID: kg.ShortIDHex, TokenHex: kg.TokenHex, AssignedIP: "198.51.100.2"}}
		srvCfg.StatsInterval = 0

		srv, err := NewEngine(srvCfg, NewPipeTun("srv-cip-acc", 1380, 16), EngineDeps{
			ServerTransport: &connectIPMockServerTransport{peerID: "peer-cip-acc", sawNonIP: &sawPrivateFrame},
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
		cliCfg.PeerID = "peer-cip-acc"
		cliCfg.TokenHex = kg.TokenHex
		cliCfg.Server = ln.Addr().String()
		cliCfg.Lanes = 2
		cliCfg.Lifecycle.LazyDialMin = time.Millisecond
		cliCfg.Lifecycle.LazyDialMax = 2 * time.Millisecond
		cliCfg.StatsInterval = 0

		cli, err := NewEngine(cliCfg, NewPipeTun("cli-cip-acc", 1380, 16), EngineDeps{
			ClientTransport: &connectIPMockClientTransport{peerID: "peer-cip-acc", sawNonIP: &sawPrivateFrame},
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

		up := buildIPv4UDP([4]byte{198, 51, 100, 2}, [4]byte{203, 0, 113, 1}, 41234, 443, []byte("rfc9484-up"))
		cli.RouteOutboundPacket(up)
		select {
		case got := <-srv.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, up) {
				t.Fatal("connect-ip uplink mismatch")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("connect-ip uplink stalled")
		}

		pc := srv.peerTable.ActiveByID("peer-cip-acc")
		down := buildIPv4UDP([4]byte{203, 0, 113, 1}, [4]byte{198, 51, 100, 2}, 443, 41234, []byte("rfc9484-dn"))
		pc.RouteOutboundPacket(down)
		select {
		case got := <-cli.tun.(*PipeTun).OutChan():
			if !bytes.Equal(got, down) {
				t.Fatal("connect-ip downlink mismatch")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("connect-ip downlink stalled")
		}

		time.Sleep(100 * time.Millisecond)
		if sawPrivateFrame.Load() {
			t.Fatal("connect-ip emitted a non-IP / private control frame!")
		}
		cs, ss := cli.Snapshot(), srv.Snapshot()
		if cs.NegotiatedFeatures != 0 || ss.NegotiatedFeatures != 0 ||
			cs.TelemetryFramesRecv != 0 || ss.TelemetryFramesSent != 0 ||
			cs.CapacityProbesRun != 0 || ss.LaneAdvisoriesSent != 0 {
			t.Fatalf("connect-ip leaked Phase 2 control state: cli=%+v srv=%+v", cs, ss)
		}
	})

	t.Run("Example20SlotConfigsLoadConfigAndHygiene", func(t *testing.T) {
		root := filepath.Join("..", "..", "configs")
		cliPath := filepath.Join(root, "client.v13-4path-20slot.example.json")
		srvPath := filepath.Join(root, "server.v13-4path-20slot.example.json")

		ipRe := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
		hexSecretRe := regexp.MustCompile(`"[0-9a-fA-F]{64}"`)

		checkHygiene := func(name string, raw []byte) {
			t.Helper()
			for i, b := range raw {
				if b >= 0x80 {
					t.Fatalf("%s contains non-ASCII byte 0x%02x at offset %d", name, b, i)
				}
			}
			text := string(raw)
			if !strings.Contains(text, "www.example.com") {
				t.Fatalf("%s missing www.example.com placeholder SNI/dest", name)
			}
			if hexSecretRe.MatchString(text) {
				t.Fatalf("%s appears to contain a real 64-hex-char key/token secret!", name)
			}
			for _, ip := range ipRe.FindAllString(text, -1) {
				if !strings.HasPrefix(ip, "192.0.2.") && !strings.HasPrefix(ip, "198.51.100.") && !strings.HasPrefix(ip, "203.0.113.") {
					t.Fatalf("%s contains non-RFC-5737 IP literal %q", name, ip)
				}
			}
		}

		cliRaw, err := os.ReadFile(cliPath)
		if err != nil {
			t.Fatalf("read %s: %v", cliPath, err)
		}
		srvRaw, err := os.ReadFile(srvPath)
		if err != nil {
			t.Fatalf("read %s: %v", srvPath, err)
		}
		checkHygiene("client.v13-4path-20slot.example.json", cliRaw)
		checkHygiene("server.v13-4path-20slot.example.json", srvRaw)

		kg, err := Keygen()
		if err != nil {
			t.Fatal(err)
		}
		tmpDir := t.TempDir()

		cliInjected := strings.NewReplacer(
			"<peer token_hex from directl3 keygen>", kg.TokenHex,
			"<server public_key_hex from directl3 keygen>", kg.PublicKeyHex,
			"<peer short_id_hex from directl3 keygen>", kg.ShortIDHex,
		).Replace(string(cliRaw))
		srvInjected := strings.NewReplacer(
			"<output.private_key_hex from directl3 keygen>", kg.PrivateKeyHex,
			"<output.short_id_hex from directl3 keygen>", kg.ShortIDHex,
			"<output.token_hex from directl3 keygen>", kg.TokenHex,
		).Replace(string(srvRaw))

		tmpCli := filepath.Join(tmpDir, "client.json")
		tmpSrv := filepath.Join(tmpDir, "server.json")
		if err := os.WriteFile(tmpCli, []byte(cliInjected), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tmpSrv, []byte(srvInjected), 0600); err != nil {
			t.Fatal(err)
		}

		cliCfg, err := LoadConfigFile(tmpCli)
		if err != nil {
			t.Fatalf("LoadConfigFile(client example): %v", err)
		}
		if err := cliCfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("NormalizeAndValidate(client example): %v", err)
		}
		srvCfg, err := LoadConfigFile(tmpSrv)
		if err != nil {
			t.Fatalf("LoadConfigFile(server example): %v", err)
		}
		if err := srvCfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("NormalizeAndValidate(server example): %v", err)
		}

		if cliCfg.LayoutVersion != LayoutVersionV2 || srvCfg.LayoutVersion != LayoutVersionV2 {
			t.Fatalf("expected LayoutVersionV2, got cli=%d srv=%d", cliCfg.LayoutVersion, srvCfg.LayoutVersion)
		}
		if cliCfg.Lanes != 20 || srvCfg.Lanes != 20 {
			t.Fatalf("expected 20 lanes, got cli=%d srv=%d", cliCfg.Lanes, srvCfg.Lanes)
		}
		if cliCfg.layout == nil || srvCfg.layout == nil || cliCfg.layout.Digest != srvCfg.layout.Digest {
			t.Fatalf("client/server V2 layout digest mismatch: cli=%+v srv=%+v", cliCfg.layout, srvCfg.layout)
		}
		if !cliCfg.EntryFailover.AdaptivePrimary || !cliCfg.LaneScaling.Enabled {
			t.Fatalf("expected adaptive_primary=true and lane_scaling.enabled=true on client example")
		}
		if cliCfg.TFC.MSSAlignment != MSSAlignmentPreserveIP || !cliCfg.TFC.AdaptiveGapChaff {
			t.Fatalf("unexpected client TFC v1.3 settings: %+v", cliCfg.TFC)
		}
		if cliCfg.Health.DataWriteTimeout != 8*time.Second || cliCfg.Health.ControlWriteTimeout != 5*time.Second {
			t.Fatalf("unexpected client Health separated write timeouts: data=%v ctrl=%v",
				cliCfg.Health.DataWriteTimeout, cliCfg.Health.ControlWriteTimeout)
		}
	})
}
