package directl3

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// PeerStats holds lock-free per-peer data-plane counters isolated from other peers.
type PeerStats struct {
	ActiveLanes        atomic.Int64
	TxPackets          atomic.Uint64
	TxBytes            atomic.Uint64
	RxPackets          atomic.Uint64
	RxBytes            atomic.Uint64
	DualCandidates     atomic.Uint64
	DualCopiesSent     atomic.Uint64
	DedupHits          atomic.Uint64
	StaleSessionDrops  atomic.Uint64
	SpoofDrops         atomic.Uint64
	Lane0Drops         atomic.Uint64
	BulkDrops          atomic.Uint64
	NoHealthyConnDrops atomic.Uint64
	ECTPacketsSeen     atomic.Uint64
	ECNMarked          atomic.Uint64

	// DirectL3 v1.3 Phase 1 additive per-peer counters.
	SpoofNonIPv4         atomic.Uint64
	SpoofInvalidIHL      atomic.Uint64
	SpoofSrcMismatch     atomic.Uint64
	SpoofICMPSrcMismatch atomic.Uint64
	UniqueIPDrops        atomic.Uint64
	DupCopyDrops         atomic.Uint64
	FlowMigrations       atomic.Uint64
	EmergencyMigrations  atomic.Uint64
	ACKPriorityPackets   atomic.Uint64
}

// PeerContext isolates all server-side state for a single authenticated peer:
// dedicated lane pool (0..N-1), session-scoped dedup ring, per-lane TFC shaper
// and health state machine, assigned TUN IPv4 binding, revocation state, and metrics.
type PeerContext struct {
	PeerID     string
	AssignedIP [4]byte

	engine    *Engine
	cfg       Config
	connectIP bool
	revoked   atomic.Bool
	dormant   atomic.Bool

	sessionMu    sync.Mutex
	layered      bool
	activeLayout *PathLayout
	path         PathState
	previousPath drainingPath
	sendPath     atomic.Uint32
	dedup        *SessionDedup
	dedupSeq     atomic.Uint32

	// DirectL3 v1.3 Phase 2 negotiated control-plane state (telemetry, probes, advisories).
	negotiatedFeatures   atomic.Uint32
	telemetrySeq         atomic.Uint32
	lastTelemetryAt      atomic.Int64
	lastTelemetrySoft    atomic.Bool
	lastTelemetryTxBytes atomic.Uint64
	probeActive          atomic.Bool
	uplinkProbeMu        sync.Mutex
	uplinkProbe          *serverUplinkProbe

	lanes []*laneSlot
	datagramRoutes
	flowPin         *FlowCoherencyTable
	flowSched       *FlowMigrationEvaluator
	dupTracker      *DupACKTracker
	budgetMu        sync.Mutex
	blockBudgets    map[uint8]*PathBlockBudget
	softReplaceLast [5]atomic.Int64
	stats           PeerStats

	connsMu      sync.Mutex
	trackedConns map[*laneConn]struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newPeerContext(parentCtx context.Context, engine *Engine, rec PeerRecord) (*PeerContext, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	cfg := engine.cfg
	isConnectIP := cfg.Transport == TransportConnectIP

	pc := &PeerContext{
		PeerID:       rec.ID,
		AssignedIP:   rec.AssignedIP,
		engine:       engine,
		cfg:          cfg,
		connectIP:    isConnectIP,
		activeLayout: cfg.layout,
		dedup:        NewSessionDedup(rec.ID, 0),
		lanes:        make([]*laneSlot, cfg.Lanes),
		flowPin:      NewFlowCoherencyTable(cfg.HandshakeCoherentBytes, cfg.HandshakeCoherentTTL.Duration()),
		flowSched:    NewFlowMigrationEvaluator(cfg.FlowSchedule.ToFlowScheduleConfig()),
		dupTracker:   NewDupACKTracker(DefaultDupACKTrackerCapacity),
		blockBudgets: make(map[uint8]*PathBlockBudget),
		trackedConns: make(map[*laneConn]struct{}),
		ctx:          ctx,
		cancel:       cancel,
	}
	pc.dedupSeq.Store(uint32(NewInitialDedupSeq(cfg.DeterministicDedupZero)))

	for i := 0; i < cfg.Lanes; i++ {
		slot, err := newLaneSlot(i, cfg, isConnectIP, func(s *laneSlot) func(shapedBlock) error {
			return func(block shapedBlock) error {
				return pc.emitShapedBlock(s, block)
			}
		})
		if err != nil {
			cancel()
			return nil, fmt.Errorf("init peer %q lane %d: %w", rec.ID, i, err)
		}
		slot.peer = pc
		slot.mu = &pc.sessionMu
		slot.sendPath = &pc.sendPath
		pc.lanes[i] = slot
	}

	pc.startLoops()
	return pc, nil
}

func (pc *PeerContext) startLoops() {
	for _, slot := range pc.lanes {
		if slot.shaper != nil {
			// Start dormant until a connection actually attaches to this lane.
			slot.shaper.SetDormant(true)
			pc.wg.Add(1)
			go func(s *laneSlot) {
				defer pc.wg.Done()
				_ = s.shaper.Run(pc.ctx)
			}(slot)
		}
		pc.wg.Add(1)
		go func(s *laneSlot) {
			defer pc.wg.Done()
			pc.laneWriteLoop(s)
		}(slot)
	}

	pc.wg.Add(1)
	go func() { defer pc.wg.Done(); pc.healthLoop() }()
	if pc.cfg.TCPMetrics.Enabled {
		pc.wg.Add(1)
		go func() { defer pc.wg.Done(); pc.metricsLoop() }()
	}
}

// IsRevoked reports whether this peer has been revoked online.
func (pc *PeerContext) IsRevoked() bool {
	return pc.revoked.Load()
}

// SessionID returns the currently active client session ID for this peer.
func (pc *PeerContext) SessionID() uint64 {
	pc.sessionMu.Lock()
	defer pc.sessionMu.Unlock()
	return pc.dedup.SessionID()
}

// ActiveLaneCount returns how many lane slots currently hold an active connection.
func (pc *PeerContext) ActiveLaneCount() int64 {
	return pc.stats.ActiveLanes.Load()
}

func (pc *PeerContext) layoutLocked() *PathLayout {
	if pc.activeLayout != nil {
		return pc.activeLayout
	}
	return pc.cfg.layout
}

func (pc *PeerContext) activeLayoutVersion() uint8 {
	pc.sessionMu.Lock()
	l := pc.layoutLocked()
	pc.sessionMu.Unlock()
	if l == nil {
		return 0
	}
	return l.Version
}

func (pc *PeerContext) refreshActiveLaneCount() {
	pc.sessionMu.Lock()
	var n int64
	for _, slot := range pc.lanes {
		if slot.active.Load() != nil {
			n++
		}
	}
	pc.stats.ActiveLanes.Store(n)
	pc.sessionMu.Unlock()
	pc.engine.refreshServerTotalActiveLanes()
}

// Revoke immediately marks the peer revoked, cancels its background workers,
// detaches all lane slots, and force-closes EVERY active and draining connection.
func (pc *PeerContext) Revoke() {
	pc.sessionMu.Lock()
	pc.revoked.Store(true)
	pc.cancel()

	for _, slot := range pc.lanes {
		if old := slot.active.Swap(nil); old != nil {
			old.draining.Store(true)
		}
		if slot.shaper != nil {
			slot.shaper.SetDormant(true)
		}
		slot.health.OnDisconnected()
	}

	pc.sessionMu.Unlock()
	pc.connsMu.Lock()
	conns := make([]*laneConn, 0, len(pc.trackedConns))
	for lc := range pc.trackedConns {
		conns = append(conns, lc)
	}
	pc.trackedConns = make(map[*laneConn]struct{})
	pc.connsMu.Unlock()

	for _, lc := range conns {
		lc.Close()
	}
	pc.refreshActiveLaneCount()
}

// Wait stops and waits for all background goroutines owned by this PeerContext.
func (pc *PeerContext) Wait() {
	pc.wg.Wait()
	for _, slot := range pc.lanes {
		slot.discardQueued()
	}
}

func (pc *PeerContext) trackConn(lc *laneConn) bool {
	pc.connsMu.Lock()
	defer pc.connsMu.Unlock()
	if pc.revoked.Load() || pc.ctx.Err() != nil {
		return false
	}
	pc.trackedConns[lc] = struct{}{}
	return true
}

func (pc *PeerContext) untrackConn(lc *laneConn) {
	pc.connsMu.Lock()
	delete(pc.trackedConns, lc)
	pc.connsMu.Unlock()
}

// AttachLane binds an authenticated server-side TransportConn to laneID and
// sessionID, rejecting retired/stale sessions and performing atomic MBB swap.
func (pc *PeerContext) AttachLane(laneID int, sessionID uint64, conn TransportConn) (*laneConn, *laneSlot, error) {
	if laneID < 0 || laneID >= len(pc.lanes) {
		return nil, nil, fmt.Errorf("lane_id %d out of range [0..%d]", laneID, len(pc.lanes)-1)
	}
	if sessionID == 0 {
		return nil, nil, errors.New("zero session_id rejected")
	}

	slot := pc.lanes[laneID]
	lc := newLaneConn(slot, pc.PeerID, sessionID, "", conn, pc.connectIP, RollTarget{})
	if !pc.trackConn(lc) {
		return nil, nil, ErrPeerRevoked
	}
	if err := pc.publish(lc); err != nil {
		pc.untrackConn(lc)
		return nil, nil, err
	}
	return lc, slot, nil
}

func (pc *PeerContext) publish(lc *laneConn) error {
	slot, sessionID := lc.slot, lc.sessionID
	var staleConns []*laneConn
	layered := lc.pathID != 0
	pc.sessionMu.Lock()
	if pc.IsRevoked() || pc.ctx.Err() != nil {
		pc.sessionMu.Unlock()
		return ErrPeerRevoked
	}
	prevSession := pc.dedup.SessionID()
	if (layered && (slot.candidate != lc || !lc.Verified())) ||
		(prevSession == sessionID && (pc.layered != layered || (layered && lc.layout != nil && pc.activeLayout != nil && pc.activeLayout != lc.layout))) {
		pc.sessionMu.Unlock()
		return errors.New("conflicting lane or protocol")
	}
	if layered {
		slot.candidate = nil
	}
	if prevSession != sessionID {
		if !pc.dedup.RotateSession(sessionID) {
			pc.sessionMu.Unlock()
			pc.stats.StaleSessionDrops.Add(1)
			pc.engine.stats.StaleSessionDrops.Add(1)
			return fmt.Errorf("stale/retired session %x rejected for peer %q", sessionID, pc.PeerID)
		}
		// Brand-new session (e.g. restarted client): detach all slots belonging to the previous session.
		pc.dormant.Store(false)
		pc.layered = layered
		if layered && lc.layout != nil {
			pc.activeLayout = lc.layout
			for i, s := range pc.lanes {
				if i < len(lc.layout.Lanes) {
					s.dynamicRole.Store(uint32(lc.layout.Lanes[i].Role))
				} else {
					s.dynamicRole.Store(0)
				}
			}
		} else {
			pc.activeLayout = pc.cfg.layout
			for _, s := range pc.lanes {
				s.dynamicRole.Store(0)
			}
		}
		pc.negotiatedFeatures.Store(0)
		pc.telemetrySeq.Store(0)
		pc.lastTelemetryAt.Store(0)
		pc.lastTelemetrySoft.Store(false)
		pc.path = PathState{}
		pc.previousPath = drainingPath{}
		pc.sendPath.Store(0)
		if pc.flowPin != nil {
			pc.flowPin.Reset()
		}
		if pc.flowSched != nil {
			pc.flowSched.Reset()
		}
		if pc.dupTracker != nil {
			pc.dupTracker.Reset()
		}
		pc.resetBlockBudgets()
		pc.datagramRoutes = datagramRoutes{}
		for _, s := range pc.lanes {
			if s.candidate != nil && s.candidate.sessionID != sessionID {
				staleConns = append(staleConns, s.candidate)
				s.candidate = nil
			}
			if prevSession != 0 {
				s.discardQueued()
			}
			s.queue.Store(&payloadQueue{sessionID: sessionID})
			s.health.SetDormant(false, time.Now())
			if old := s.active.Swap(nil); old != nil {
				old.draining.Store(true)
				s.health.OnDisconnected()
				if s.shaper != nil {
					s.shaper.SetDormant(true)
				}
				staleConns = append(staleConns, old)
			}
		}
	}
	lc.onWriteError = func() { pc.DetachLane(slot, lc) }
	var replacedOld *laneConn
	if old := slot.installLocked(lc, pc.dormant.Load()); old != nil {
		if prevSession == sessionID && old.connInstanceID != lc.connInstanceID {
			replacedOld = old
			pc.engine.stats.ReplaceServerPublished.Add(1)
		} else {
			staleConns = append(staleConns, old)
		}
	}
	pc.syncSlotBlockBudget(slot, lc.pathID)
	pc.sessionMu.Unlock()
	pc.refreshActiveLaneCount()

	if replacedOld != nil {
		// Keep old lane drain reads alive across the final Pong #2 confirmation window.
		minDrain := min(pc.cfg.DrainMax.Duration(), max(pc.cfg.DrainIdle.Duration(), pc.cfg.Health.PongTimeout))
		go pc.engine.drainAndCloseWithFloor(pc.ctx, replacedOld, minDrain)
	}
	for _, old := range staleConns {
		go pc.engine.drainAndClose(pc.ctx, old)
	}

	return nil
}

// PickConnectIPLane selects an available lane slot for a pure RFC 9484 connect-ip
// connection (which carries no CtrlLaneInit) and returns a valid sessionID.
func (pc *PeerContext) PickConnectIPLane() (laneID int, sessionID uint64) {
	pc.sessionMu.Lock()
	defer pc.sessionMu.Unlock()

	sid := pc.dedup.SessionID()
	if sid == 0 {
		sid = randomNonZeroSessionID()
		pc.dedup.RotateSession(sid)
	}

	// Prefer the first unoccupied slot.
	for i, s := range pc.lanes {
		if s.active.Load() == nil {
			return i, sid
		}
	}
	// All slots occupied (e.g. MBB replacement): replace oldest active slot.
	oldestIdx := 0
	var oldestTime time.Time
	for i, s := range pc.lanes {
		if lc := s.active.Load(); lc != nil {
			if oldestTime.IsZero() || lc.createdAt.Before(oldestTime) {
				oldestTime = lc.createdAt
				oldestIdx = i
			}
		}
	}
	return oldestIdx, sid
}

// DetachLane removes lc from slot if it is still the active connection.
func (pc *PeerContext) DetachLane(slot *laneSlot, lc *laneConn) {
	if slot.disconnect(lc) {
		pc.refreshActiveLaneCount()
	}
	lc.Close()
	pc.untrackConn(lc)
}

// SetDormant updates peer-side dormant state (synced from client CtrlDormant).
func (pc *PeerContext) SetDormant(dormant bool, now time.Time) {
	pc.sessionMu.Lock()
	defer pc.sessionMu.Unlock()
	pc.setDormantLocked(dormant, now)
}
func (pc *PeerContext) setDormantLocked(dormant bool, now time.Time) {
	pc.dormant.Store(dormant)
	pc.refreshLocked(now)
}

func (pc *PeerContext) validSource(pkt []byte) bool {
	// Enforce strict IPv4 source-IP anti-spoofing: PeerConfig assigns a dedicated
	// IPv4 address per peer, so any non-IPv4 (including IPv6), malformed, or
	// mismatched srcIP packet is unconditionally dropped and classified.
	if len(pkt) < 1 || (pkt[0]>>4) != 4 {
		pc.stats.SpoofDrops.Add(1)
		pc.stats.SpoofNonIPv4.Add(1)
		pc.engine.stats.SpoofDrops.Add(1)
		pc.engine.stats.SpoofNonIPv4.Add(1)
		return false
	}
	if len(pkt) < 20 {
		pc.stats.SpoofDrops.Add(1)
		pc.stats.SpoofInvalidIHL.Add(1)
		pc.engine.stats.SpoofDrops.Add(1)
		pc.engine.stats.SpoofInvalidIHL.Add(1)
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		pc.stats.SpoofDrops.Add(1)
		pc.stats.SpoofInvalidIHL.Add(1)
		pc.engine.stats.SpoofDrops.Add(1)
		pc.engine.stats.SpoofInvalidIHL.Add(1)
		return false
	}
	var srcIP [4]byte
	copy(srcIP[:], pkt[12:16])
	if srcIP != pc.AssignedIP {
		pc.stats.SpoofDrops.Add(1)
		pc.engine.stats.SpoofDrops.Add(1)
		if pkt[9] == ProtoICMP {
			pc.stats.SpoofICMPSrcMismatch.Add(1)
			pc.engine.stats.SpoofICMPSrcMismatch.Add(1)
		} else {
			pc.stats.SpoofSrcMismatch.Add(1)
			pc.engine.stats.SpoofSrcMismatch.Add(1)
		}
		return false
	}

	return true
}

// ValidateAndDeliverInbound enforces session isolation, dual-send deduplication,
// and strict IPv4 source-IP anti-spoofing before writing pkt to the server TUN.
func (pc *PeerContext) ValidateAndDeliverInbound(lc *laneConn, item DecodedItem) {
	if pc.IsRevoked() {
		return
	}

	pkt := item.Data
	if len(pkt) == 0 {
		return
	}

	if !pc.validSource(pkt) {
		return
	}

	pc.sessionMu.Lock()
	if pc.IsRevoked() {
		pc.sessionMu.Unlock()
		return
	}
	if pc.layered && (pc.path.ActivePathID == 0 || !lc.canReceive(pc.path, pc.previousPath)) {
		pc.sessionMu.Unlock()
		return
	}
	outcome := DedupAccept
	if !lc.connectIPMode && item.SubType == SubDualIP {
		outcome = pc.dedup.Check(lc.sessionID, item.DedupID)
	} else if !pc.dedup.AcceptsSession(lc.sessionID) {
		outcome = DedupStaleSession
	}
	switch outcome {
	case DedupDuplicate:
		pc.sessionMu.Unlock()
		pc.stats.DedupHits.Add(1)
		pc.engine.stats.DedupHits.Add(1)
		return
	case DedupStaleSession:
		pc.sessionMu.Unlock()
		pc.stats.StaleSessionDrops.Add(1)
		pc.engine.stats.StaleSessionDrops.Add(1)
		return
	}
	v := pc.viewLocked()
	if s := v.lane(lc.laneID); s != nil && s.current(lc) {
		if pc.dormant.Load() {
			pc.setDormantLocked(false, time.Now())
		}

		v.learn(pc.lanes, pc.flowPin, &pc.udp, lc, ParseAndClassify(pkt), len(pkt), item.SubType == SubDualIP, time.Now())
	}
	pc.sessionMu.Unlock()
	if _, err := pc.engine.tun.WritePacket(pkt); err != nil {
		return
	}
	pc.stats.RxPackets.Add(1)
	pc.stats.RxBytes.Add(uint64(len(pkt)))
	pc.engine.stats.RxPackets.Add(1)
	pc.engine.stats.RxBytes.Add(uint64(len(pkt)))
}

// RouteOutboundPacket schedules a server TUN packet strictly onto this peer's
// isolated lane pool.
func (pc *PeerContext) RouteOutboundPacket(pkt []byte) {
	pc.sessionMu.Lock()
	defer pc.sessionMu.Unlock()
	if pc.IsRevoked() || (pc.layered && pc.path.ActivePathID == 0) {
		return
	}
	now := time.Now()
	if pc.dormant.Load() {
		// Server-initiated outbound packet wakes peer-side dormant state immediately.
		pc.setDormantLocked(false, now)
	}

	if HasECT(pkt) {
		pc.stats.ECTPacketsSeen.Add(1)
		pc.engine.stats.ECTPacketsSeen.Add(1)
	}

	meta := ParseAndClassify(pkt)
	pc.stats.TxPackets.Add(1)
	pc.stats.TxBytes.Add(uint64(len(pkt)))
	pc.engine.stats.TxPackets.Add(1)
	pc.engine.stats.TxBytes.Add(uint64(len(pkt)))

	var dupRes DupACKResult
	if pc.dupTracker != nil {
		dupRes = pc.dupTracker.Observe(meta)
	}
	isPriorityACK := meta.IsPureACK || (meta.ValidTCPHeader && meta.HasSACK && meta.PayloadLen == 0) || dupRes.IsDupACK || dupRes.WindowReopen
	flowKey, _ := FlowKeyFromMeta(meta)

	v := pc.viewLocked()
	if pc.cfg.FlowSchedule.Migration && pc.cfg.FlowSchedule.Mode != "static" && pc.flowSched != nil && pc.flowPin != nil {
		maybeMigrateGraduatedFlow(v, pc.lanes, pc.flowPin, pc.flowSched, meta, flowKey, len(pkt), now, pc.engine.stats, &pc.stats)
	}
	slot, immediate := v.choose(pc.lanes, pc.flowPin, &pc.datagramRoutes, meta, len(pkt), now)
	item := outboundPacket{
		epoch:      v.epoch(),
		subType:    SubIPComplete,
		data:       pkt,
		enqueuedAt: now,
		immediate:  immediate || isPriorityACK,
		isACK:      isPriorityACK,
		isControl:  meta.IsControl,
		flowKey:    flowKey,
		flowHash:   meta.FlowHash,
	}
	if slot != nil && meta.IsDual && !pc.connectIP && slotCanDualSend(slot, pc.cfg, len(pkt)) {
		item.subType = SubDualIP
		item.dedupID = uint16(pc.dedupSeq.Add(1))
		sent := enqueueDual(v, slot, meta.SymFlowHash, item, pc.enqueueOnSlot, pc.engine.stats, &pc.stats)
		pc.stats.DualCandidates.Add(1)
		pc.stats.DualCopiesSent.Add(sent)
		pc.engine.stats.DualCandidates.Add(1)
		pc.engine.stats.DualCopiesSent.Add(sent)
		return
	}
	pc.enqueueOnSlot(slot, item)
}

func (pc *PeerContext) enqueueOnSlot(slot *laneSlot, item outboundPacket) bool {
	if slot == nil {
		pc.stats.NoHealthyConnDrops.Add(1)
		pc.engine.stats.NoHealthyConnDrops.Add(1)
		if !item.suppressUniqueDrop {
			recordPacketDrop(pc.engine.stats, &pc.stats, item)
		}
		return false
	}
	marked := false
	if slot.bulkRole(item.epoch.PathID) && slot.congested(pc.cfg) {
		marked = MarkECNCE(item.data)
	}
	if ok, usedACK := slot.enqueueWithBackpressure(item, pc.cfg, pc.engine.stats, &pc.stats); ok {
		if marked {
			pc.stats.ECNMarked.Add(1)
			pc.engine.stats.ECNMarked.Add(1)
		}
		if usedACK {
			pc.stats.ACKPriorityPackets.Add(1)
			pc.engine.stats.ACKPriorityPackets.Add(1)
		}
		if slot.bulkRole(item.epoch.PathID) {
			pc.engine.stats.BulkTxPackets.Add(1)
		} else {
			pc.engine.stats.Lane0TxPackets.Add(1)
		}
		return true
	}
	if slot.bulkRole(item.epoch.PathID) {
		pc.stats.BulkDrops.Add(1)
		pc.engine.stats.BulkDrops.Add(1)
	} else {
		pc.stats.Lane0Drops.Add(1)
		pc.engine.stats.Lane0Drops.Add(1)
	}
	if !item.suppressUniqueDrop {
		recordPacketDrop(pc.engine.stats, &pc.stats, item)
	}
	return false
}

func (pc *PeerContext) laneWriteLoop(slot *laneSlot) {
	slot.writeLoopRunning.Store(true)
	defer slot.writeLoopRunning.Store(false)

	dispatchServerACK := func(ackPkt outboundPacket) bool {
		if ackPkt.owner != slot.queue.Load() {
			ackPkt.release()
			return true
		}
		lc := slot.active.Load()
		if lc == nil || !slot.accepts(ackPkt) {
			if !failoverPacketAcrossLanes(pc.lanes, slot, ackPkt, pc.enqueueOnSlot) {
				pc.stats.NoHealthyConnDrops.Add(1)
				pc.engine.stats.NoHealthyConnDrops.Add(1)
				recordPacketDrop(pc.engine.stats, &pc.stats, ackPkt)
			}
			return true
		}
		if err := slot.shaper.enqueueACK(pc.ctx, ackPkt.queued()); err != nil {
			ackPkt.release()
			return false
		}
		return true
	}

	ackBurst := 0
	for {
		// Keep TFCShaper's bulk FIFO shallow (<= maxShaperBulkDepth) so live
		// Bulk backlog stays in slot.fairQ under ComputeQueueBudgets + DRR, and
		// never block slot.ackCh while waiting for shaper bulk capacity.
		if !pc.connectIP && slot.shaperBulkSaturated() {
			if slot.ackCh != nil {
				select {
				case ackPkt := <-slot.ackCh:
					ackBurst++
					if !dispatchServerACK(ackPkt) {
						return
					}
					continue
				default:
				}
			}
			select {
			case <-pc.ctx.Done():
				return
			case ackPkt := <-slot.ackCh:
				ackBurst++
				if !dispatchServerACK(ackPkt) {
					return
				}
			case <-slot.shaper.bulkDrainCh:
			}
			continue
		}

		var pkt outboundPacket
		var ok bool
		pkt, ok = slot.popNextOutboundNonBlocking(&ackBurst)
		if !ok {
			select {
			case <-pc.ctx.Done():
				return
			case pkt = <-slot.ackCh:
				ackBurst++
			case pkt = <-slot.sendCh:
				ackBurst = 0
			case <-slot.fairNotifyCh:
				pkt, ok = slot.popFair()
				if !ok {
					continue
				}
				ackBurst = 0
			}
		}

		if pkt.owner != slot.queue.Load() {
			pkt.release()
			continue
		}
		lc := slot.active.Load()
		if lc == nil || !slot.accepts(pkt) {
			if !failoverPacketAcrossLanes(pc.lanes, slot, pkt, pc.enqueueOnSlot) {
				pc.stats.NoHealthyConnDrops.Add(1)
				pc.engine.stats.NoHealthyConnDrops.Add(1)
				recordPacketDrop(pc.engine.stats, &pc.stats, pkt)
			}
			continue
		}

		if pc.connectIP {
			if pkt.owner != slot.queue.Load() {
				pkt.release()
				continue
			}
			_, n, err := lc.writeOnSlot(shapedBlock{data: pkt.data, owner: pkt.owner, epoch: pkt.epoch, items: []queuedItem{pkt.queued()}, starts: []time.Time{pkt.enqueuedAt}})
			pkt.release()
			if err != nil {
				_, fReason := classifyConnError(err, true)
				pc.engine.stats.FramingErrors.Add(1)
				pc.engine.stats.RecordFramingErrorReason(fReason)
				continue
			}
			slot.txBytes.Add(int64(n))
			continue
		}

		item := pkt.queued()
		if pkt.isACK {
			if err := slot.shaper.enqueueACK(pc.ctx, item); err != nil {
				pkt.release()
				return
			}
			continue
		}
		if err := slot.enqueueBulkWithACKPreemption(pc.ctx, item, dispatchServerACK); err != nil {
			pkt.release()
			return
		}
	}
}

func (pc *PeerContext) emitShapedBlock(slot *laneSlot, b shapedBlock) error {
	lc, n, err := slot.emitBlock(b, pc.lanes, pc.enqueueOnSlot, pc.engine.stats)
	if err != nil && pc.ctx.Err() == nil && !lc.draining.Load() {
		_, fReason := classifyConnError(err, true)
		pc.engine.stats.FramingErrors.Add(1)
		pc.engine.stats.RecordFramingErrorReason(fReason)
	}
	slot.txBytes.Add(int64(n))
	return nil
}

func (pc *PeerContext) healthLoop() {
	tick := healthEvalInterval(pc.cfg.Health)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-pc.ctx.Done():
			return
		case now := <-ticker.C:
			for _, slot := range pc.lanes {
				lc, act := slot.evaluate(now)
				if lc != nil && act.SoftReplace {
					pc.triggerServerSoftReplace(slot, lc, AdvisoryWriteStall, 0, 0, now)
				}
				if act.State == LaneBlackholed && act.StateChanged {
					pc.engine.stats.BlackholeDetections.Add(1)
					pc.engine.stats.RecordReconnectReason(ReconnectReasonBlackhole)
					go pc.DetachLane(slot, lc)
				}
			}
			pc.evaluateServerSoftReplace(now)
			pc.maybeSendPathTelemetry(now)
		}
	}
}

func (pc *PeerContext) softReplaceCooldown() time.Duration {
	cd := 5 * pc.cfg.Health.EffectiveSoftReplaceAfter()
	if cd < 2*time.Second {
		cd = 2 * time.Second
	}
	if cd > 10*time.Second {
		cd = 10 * time.Second
	}
	return cd
}

func (pc *PeerContext) triggerServerSoftReplace(slot *laneSlot, lc *laneConn, reason uint8, retransPm uint16, delivKbps uint32, now time.Time) {
	if lc == nil || lc.connectIPMode || lc.draining.Load() || lc.closed.Load() || pc.dormant.Load() {
		return
	}
	// Only request client-side replacement when another usable lane exists on the
	// same path, serialized to at most 1 per path per cooldown window.
	if verifiedOn(pc.lanes, lc.pathID, lc) == nil {
		return
	}
	pid := lc.pathID
	if int(pid) >= len(pc.softReplaceLast) {
		pid = 0
	}
	last := pc.softReplaceLast[pid].Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < pc.softReplaceCooldown() {
		return
	}
	if !pc.softReplaceLast[pid].CompareAndSwap(last, now.UnixNano()) {
		return
	}

	// Phase 2 negotiated CtrlLaneAdvisory: advise client (sole dialer) to run
	// Make-Before-Break Soft-Replace without abruptly tearing down lc first.
	if pc.layered && lc.pathID >= 1 && lc.pathID <= MaxPathsV13 &&
		(pc.negotiatedFeatures.Load()&FeatureLaneAdvisory) != 0 {
		var notifyLC *laneConn
		pc.sessionMu.Lock()
		layout := pc.layoutLocked()
		if layout != nil {
			if expID, ok := layout.PathExpressSlotID(lc.pathID); ok && expID < len(pc.lanes) {
				if expLC := pc.lanes[expID].usable(); expLC != nil && expLC != lc && (expLC.negotiatedFeatures.Load()&FeatureLaneAdvisory) != 0 {
					notifyLC = expLC
				}
			}
		}
		pc.sessionMu.Unlock()
		if notifyLC == nil && (lc.negotiatedFeatures.Load()&FeatureLaneAdvisory) != 0 {
			notifyLC = lc
		}
		if notifyLC != nil {
			if raw, err := EncodeCtrlLaneAdvisory(CtrlLaneAdvisoryMsg{
				PathID:          lc.pathID,
				LaneID:          uint8(slot.id),
				Reason:          reason,
				RetransPermille: retransPm,
				DeliveryKbps:    delivKbps,
			}); err == nil {
				pc.engine.stats.LaneAdvisoriesSent.Add(1)
				go func() {
					_ = notifyLC.sendControlNow(raw)
				}()
				return
			}
		}
	}

	pc.engine.stats.SoftReplacements.Add(1)
	pc.engine.stats.RecordReconnectReason(ReconnectReasonSoftReplace)
	go func() {
		_ = lc.sendControlNow(EncodeCtrlDrain(uint8(slot.id)))
	}()
}

func (pc *PeerContext) evaluateServerSoftReplace(now time.Time) {
	if pc.dormant.Load() || pc.connectIP {
		return
	}
	softAfter := pc.cfg.Health.EffectiveSoftReplaceAfter()
	var peerBulkRate [5]float64
	var healthyBulkCount [5]int
	for _, s := range pc.lanes {
		lc := s.active.Load()
		if lc == nil || lc.draining.Load() || lc.closed.Load() || !s.bulkRole(lc.pathID) {
			continue
		}
		m := lc.latestMetrics()
		if m == nil || !m.Sample.Valid || m.Stalled || s.health.State() != LaneHealthy {
			continue
		}
		pid := lc.pathID
		if int(pid) >= len(peerBulkRate) {
			pid = 0
		}
		if m.RetransRatio <= 0.02 {
			healthyBulkCount[pid]++
			rate := m.EffectiveRateBps
			if rate <= 0 {
				rate = m.DeliveryRateBps
			}
			if rate > peerBulkRate[pid] {
				peerBulkRate[pid] = rate
			}
		}
	}

	for _, s := range pc.lanes {
		lc := s.active.Load()
		if lc == nil || lc.draining.Load() || lc.closed.Load() {
			continue
		}
		m := lc.latestMetrics()
		if m == nil || !m.Sample.Valid {
			continue
		}
		retransPm := uint16(clampFloat(m.RetransRatio*1000.0, 0, 1000))
		rate := m.EffectiveRateBps
		if rate <= 0 {
			rate = m.DeliveryRateBps
		}
		delivKbps := uint32(max(0.0, rate/1000.0))
		if m.TxOutstanding && m.AckStallAge >= softAfter {
			pc.triggerServerSoftReplace(s, lc, AdvisoryWriteStall, retransPm, delivKbps, now)
			continue
		}
		pid := lc.pathID
		if int(pid) >= len(peerBulkRate) {
			pid = 0
		}
		if s.bulkRole(lc.pathID) && healthyBulkCount[pid] >= 1 && peerBulkRate[pid] > 0 &&
			!m.AppLimited && m.RetransRatio > 0.02 && rate < 0.40*peerBulkRate[pid] {
			since := lc.highLossSince.Load()
			if since == 0 {
				lc.highLossSince.Store(now.UnixNano())
			} else if now.Sub(time.Unix(0, since)) >= 10*time.Second {
				reason := AdvisoryHighLoss
				if m.RetransRatio <= 0.02 {
					reason = AdvisoryLowDelivery
				}
				pc.triggerServerSoftReplace(s, lc, reason, retransPm, delivKbps, now)
			}
		} else {
			lc.highLossSince.Store(0)
		}
	}
}

func (pc *PeerContext) getOrCreateBlockBudget(pathID uint8) *PathBlockBudget {
	pc.budgetMu.Lock()
	defer pc.budgetMu.Unlock()
	if pc.blockBudgets == nil {
		pc.blockBudgets = make(map[uint8]*PathBlockBudget)
	}
	pbb, ok := pc.blockBudgets[pathID]
	if !ok {
		pbb = NewPathBlockBudget(pathID, pc.cfg.Transport, pc.cfg.TFC.MSSAlignment, pc.cfg.TFC.packCap(), pc.cfg.TFC.Buckets)
		pc.blockBudgets[pathID] = pbb
	}
	return pbb
}

func (pc *PeerContext) syncSlotBlockBudget(slot *laneSlot, pathID uint8) {
	if slot == nil || slot.shaper == nil || pc.cfg.TFC.MSSAlignment == MSSAlignmentOff {
		return
	}
	pc.budgetMu.Lock()
	pbb := pc.blockBudgets[pathID]
	pc.budgetMu.Unlock()
	if pbb == nil {
		return
	}
	b := pbb.Current()
	if b.Revision > 0 && slot.budgetRevision.Load() != b.Revision {
		if err := slot.shaper.SetDynamicBudget(b.AlignedCap, b.LegacyCap, b.Buckets); err == nil {
			slot.budgetRevision.Store(b.Revision)
		}
	}
}

// removeLaneFromBlockBudgetLocked updates pathID's MSS block budget after a
// lane disconnects. Caller MUST hold pc.sessionMu.
func (pc *PeerContext) removeLaneFromBlockBudgetLocked(pathID uint8, laneID int, now time.Time) {
	pc.budgetMu.Lock()
	pbb := pc.blockBudgets[pathID]
	pc.budgetMu.Unlock()
	if pbb == nil {
		return
	}
	if b, changed := pbb.RemoveLane(laneID, now); changed {
		applyBudgetToPathLanes(pc.lanes, pc.layoutLocked(), pathID, b)
	}
}

func (pc *PeerContext) resetBlockBudgets() {
	pc.budgetMu.Lock()
	for _, pbb := range pc.blockBudgets {
		pbb.Reset()
	}
	pc.budgetMu.Unlock()
	for _, s := range pc.lanes {
		s.budgetRevision.Store(0)
	}
}

func (pc *PeerContext) metricsLoop() {
	tick := metricsBaseTick(pc.cfg.TCPMetrics)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	readFn := ReadTCPSample
	if pc.engine != nil && pc.engine.readTCPSample != nil {
		readFn = pc.engine.readTCPSample
	}

	for {
		select {
		case <-pc.ctx.Done():
			return
		case now := <-ticker.C:
			activePath := uint8(pc.sendPath.Load())
			pc.sessionMu.Lock()
			layout := pc.layoutLocked()
			pc.sessionMu.Unlock()
			for _, slot := range pc.lanes {
				lc := slot.active.Load()
				if lc == nil {
					continue
				}
				sampleSlotTCPMetrics(slot, lc, pc.cfg, readFn, pc.getOrCreateBlockBudget, pc.lanes, layout, activePath, now)
			}
			pc.maybeSendPathTelemetry(now)
		}
	}
}

// Snapshot builds an atomic diagnostic snapshot for this peer.
func (pc *PeerContext) Snapshot(now time.Time) PeerStatsSnapshot {
	lanes := make([]LaneStatsSnapshot, len(pc.lanes))
	var pay, chaff, ctrl, hdr uint64
	var aligned, oversize, frags, padBytes, gapBytes, supCong, supLoss, supBudget uint64
	for i, s := range pc.lanes {
		lanes[i] = s.snapshot(now)
		if s.shaper != nil {
			tfcSn := s.shaper.StatsSnapshot()
			pay += tfcSn.PayloadBytes
			chaff += tfcSn.ChaffBytes
			ctrl += tfcSn.ControlBytes
			hdr += tfcSn.HeaderBytes
			aligned += tfcSn.AlignedBlocks
			oversize += tfcSn.OversizePreservedBlocks
			frags += tfcSn.FragmentedIPPackets
			padBytes += tfcSn.PaddingBytes
			gapBytes += tfcSn.GapChaffBytes
			supCong += tfcSn.GapSuppressedCongestion
			supLoss += tfcSn.GapSuppressedLoss
			supBudget += tfcSn.GapSuppressedBudget
		}
	}
	var exp float64
	if pay > 0 {
		exp = float64(pay+chaff+ctrl+hdr) / float64(pay)
	}
	return PeerStatsSnapshot{
		PeerID:                  pc.PeerID,
		AssignedIP:              net.IP(pc.AssignedIP[:]).String(),
		Revoked:                 pc.IsRevoked(),
		ActiveLanes:             pc.ActiveLaneCount(),
		SessionID:               pc.SessionID(),
		TxPackets:               pc.stats.TxPackets.Load(),
		TxBytes:                 pc.stats.TxBytes.Load(),
		RxPackets:               pc.stats.RxPackets.Load(),
		RxBytes:                 pc.stats.RxBytes.Load(),
		DualCandidates:          pc.stats.DualCandidates.Load(),
		DualCopiesSent:          pc.stats.DualCopiesSent.Load(),
		DedupHits:               pc.stats.DedupHits.Load(),
		StaleSessionDrops:       pc.stats.StaleSessionDrops.Load(),
		SpoofDrops:              pc.stats.SpoofDrops.Load(),
		Lane0Drops:              pc.stats.Lane0Drops.Load(),
		BulkDrops:               pc.stats.BulkDrops.Load(),
		NoHealthyConnDrops:      pc.stats.NoHealthyConnDrops.Load(),
		ECTPacketsSeen:          pc.stats.ECTPacketsSeen.Load(),
		ECNMarked:               pc.stats.ECNMarked.Load(),
		TFCPayloadBytes:         pay,
		TFCChaffBytes:           chaff,
		TFCExpansionRatio:       exp,
		Lanes:                   lanes,
		SpoofNonIPv4:            pc.stats.SpoofNonIPv4.Load(),
		SpoofInvalidIHL:         pc.stats.SpoofInvalidIHL.Load(),
		SpoofSrcMismatch:        pc.stats.SpoofSrcMismatch.Load(),
		SpoofICMPSrcMismatch:    pc.stats.SpoofICMPSrcMismatch.Load(),
		UniqueIPDrops:           pc.stats.UniqueIPDrops.Load(),
		DupCopyDrops:            pc.stats.DupCopyDrops.Load(),
		FlowMigrations:          pc.stats.FlowMigrations.Load(),
		EmergencyMigrations:     pc.stats.EmergencyMigrations.Load(),
		ACKPriorityPackets:      pc.stats.ACKPriorityPackets.Load(),
		AlignedBlocks:           aligned,
		OversizePreservedBlocks: oversize,
		FragmentedIPPackets:     frags,
		PaddingBytes:            padBytes,
		GapChaffBytes:           gapBytes,
		GapSuppressedCongestion: supCong,
		GapSuppressedLoss:       supLoss,
		GapSuppressedBudget:     supBudget,
		ActiveLayoutVersion:     pc.activeLayoutVersion(),
		NegotiatedFeatures:      pc.negotiatedFeatures.Load(),
	}
}

// PeerTable manages all server-side PeerContexts with O(1) lookup by peerID
// and assigned TUN IPv4 address, synchronized atomically with PeerStore.
type PeerTable struct {
	engine *Engine
	store  *PeerStore

	mu        sync.RWMutex
	parentCtx context.Context
	byPeerID  map[string]*PeerContext
	byTunIP   map[[4]byte]*PeerContext
	order     []string
}

// NewPeerTable constructs a PeerTable synchronized with store.
func NewPeerTable(engine *Engine, store *PeerStore) *PeerTable {
	pt := &PeerTable{
		engine:   engine,
		store:    store,
		byPeerID: make(map[string]*PeerContext),
		byTunIP:  make(map[[4]byte]*PeerContext),
	}
	store.OnRevoke(func(peerID string) {
		pt.RevokePeer(peerID)
	})
	return pt
}

// Start initializes PeerContexts for all active peers currently in PeerStore.
func (pt *PeerTable) Start(ctx context.Context) error {
	pt.mu.Lock()
	pt.parentCtx = ctx
	pt.mu.Unlock()

	for _, rec := range pt.store.ActivePeers() {
		if err := pt.ensureActivePeer(rec); err != nil {
			return err
		}
	}
	return nil
}

func (pt *PeerTable) ensureActivePeer(rec PeerRecord) error {
	var old *PeerContext
	pt.mu.Lock()
	defer func() {
		pt.mu.Unlock()
		// Revoke closes sockets and refreshes the table-wide active count.
		if old != nil {
			old.Revoke()
			old.Wait()
		}
	}()

	if pt.parentCtx == nil {
		return nil
	}
	if existing, ok := pt.byPeerID[rec.ID]; ok && !existing.IsRevoked() && existing.AssignedIP == rec.AssignedIP {
		return nil
	}
	pc, err := newPeerContext(pt.parentCtx, pt.engine, rec)
	if err != nil {
		return err
	}
	old = pt.byPeerID[rec.ID]
	if old != nil && pt.byTunIP[old.AssignedIP] == old {
		delete(pt.byTunIP, old.AssignedIP)
	}
	pt.byPeerID[rec.ID] = pc
	pt.byTunIP[rec.AssignedIP] = pc
	found := false
	for _, id := range pt.order {
		if id == rec.ID {
			found = true
			break
		}
	}
	if !found {
		pt.order = append(pt.order, rec.ID)
	}
	return nil
}

// ActiveByID returns the active PeerContext for peerID, or nil if unknown/revoked.
func (pt *PeerTable) ActiveByID(peerID string) *PeerContext {
	pt.mu.RLock()
	pc := pt.byPeerID[peerID]
	pt.mu.RUnlock()
	if pc == nil || pc.IsRevoked() {
		return nil
	}
	return pc
}

// LookupByIP performs O(1) outbound TUN -> Peer lookup by destination IPv4.
func (pt *PeerTable) LookupByIP(dstIP [4]byte) *PeerContext {
	pt.mu.RLock()
	pc := pt.byTunIP[dstIP]
	pt.mu.RUnlock()
	if pc == nil || pc.IsRevoked() {
		return nil
	}
	return pc
}

// RevokePeer immediately revokes peerID online: marks revoked=true, removes from
// byTunIP, and closes ALL active & draining connections with zero disruption to others.
func (pt *PeerTable) RevokePeer(peerID string) bool {
	pt.mu.Lock()
	pc, ok := pt.byPeerID[peerID]
	if ok {
		if cur, exists := pt.byTunIP[pc.AssignedIP]; exists && cur == pc {
			delete(pt.byTunIP, pc.AssignedIP)
		}
	}
	pt.mu.Unlock()

	if !ok || pc == nil {
		return false
	}
	pc.Revoke()
	pc.Wait()
	return true
}

// ReloadPeers atomically reloads PeerStore and reconciles PeerTable:
// revoked/removed peers are immediately disconnected, newly added active peers
// are provisioned, and unaffected active peers experience zero disruption.
func (pt *PeerTable) ReloadPeers(peers []PeerConfig) ([]string, error) {
	revokedIDs, err := pt.store.Reload(peers)
	if err != nil {
		return nil, err
	}
	for _, rec := range pt.store.ActivePeers() {
		if err := pt.ensureActivePeer(rec); err != nil {
			return revokedIDs, err
		}
	}
	return revokedIDs, nil
}

// TotalActiveLanes returns the sum of active lanes across all active peers.
func (pt *PeerTable) TotalActiveLanes() int64 {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	var total int64
	for _, pc := range pt.byPeerID {
		if !pc.IsRevoked() {
			total += pc.ActiveLaneCount()
		}
	}
	return total
}

// CloseAll closes all connections across all peers and waits for their goroutines.
func (pt *PeerTable) CloseAll() {
	pt.mu.RLock()
	list := make([]*PeerContext, 0, len(pt.byPeerID))
	for _, pc := range pt.byPeerID {
		list = append(list, pc)
	}
	pt.mu.RUnlock()

	for _, pc := range list {
		pc.Revoke()
	}
	for _, pc := range list {
		pc.Wait()
	}
}

// Snapshots returns ordered per-peer snapshots and aggregated TFC/sojourn metrics.
func (pt *PeerTable) Snapshots(now time.Time) (peers []PeerStatsSnapshot, maxP95 float64, tfcPay, tfcChaff, tfcCtrl, tfcHdr uint64) {
	pt.mu.RLock()
	ordered := make([]*PeerContext, 0, len(pt.order))
	for _, id := range pt.order {
		if pc := pt.byPeerID[id]; pc != nil {
			ordered = append(ordered, pc)
		}
	}
	pt.mu.RUnlock()

	peers = make([]PeerStatsSnapshot, 0, len(ordered))
	for _, pc := range ordered {
		sn := pc.Snapshot(now)
		peers = append(peers, sn)
		for _, s := range pc.lanes {
			if p95 := s.health.SojournP95Ms(); p95 > maxP95 {
				maxP95 = p95
			}
			if s.shaper != nil {
				ts := s.shaper.StatsSnapshot()
				tfcPay += ts.PayloadBytes
				tfcChaff += ts.ChaffBytes
				tfcCtrl += ts.ControlBytes
				tfcHdr += ts.HeaderBytes
			}
		}
	}
	return peers, maxP95, tfcPay, tfcChaff, tfcCtrl, tfcHdr
}

func randomNonZeroSessionID() uint64 {
	var b [8]byte
	for {
		_, _ = io.ReadFull(rand.Reader, b[:])
		v := binary.BigEndian.Uint64(b[:])
		if v != 0 {
			return v
		}
	}
}
