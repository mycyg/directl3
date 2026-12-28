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

	sessionMu sync.Mutex
	dedup     *SessionDedup
	dedupSeq  atomic.Uint32

	lanes   []*laneSlot
	flowPin *FlowCoherencyTable
	stats   PeerStats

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
		dedup:        NewSessionDedup(rec.ID, 0),
		lanes:        make([]*laneSlot, cfg.Lanes),
		flowPin:      NewFlowCoherencyTable(cfg.HandshakeCoherentBytes, cfg.HandshakeCoherentTTL.Duration()),
		trackedConns: make(map[*laneConn]struct{}),
		ctx:          ctx,
		cancel:       cancel,
	}
	pc.dedupSeq.Store(uint32(NewInitialDedupSeq(cfg.DeterministicDedupZero)))

	for i := 0; i < cfg.Lanes; i++ {
		slot, err := newLaneSlot(i, cfg, isConnectIP, func(s *laneSlot) func([]byte) error {
			return func(block []byte) error {
				return pc.emitShapedBlock(s, block)
			}
		})
		if err != nil {
			cancel()
			return nil, fmt.Errorf("init peer %q lane %d: %w", rec.ID, i, err)
		}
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

	if !pc.connectIP {
		pc.wg.Add(1)
		go func() {
			defer pc.wg.Done()
			pc.healthLoop()
		}()
	}
}

// IsRevoked reports whether this peer has been revoked online.
func (pc *PeerContext) IsRevoked() bool {
	return pc.revoked.Load()
}

// SessionID returns the currently active client session ID for this peer.
func (pc *PeerContext) SessionID() uint64 {
	return pc.dedup.SessionID()
}

// ActiveLaneCount returns how many lane slots currently hold an active connection.
func (pc *PeerContext) ActiveLaneCount() int64 {
	return pc.stats.ActiveLanes.Load()
}

func (pc *PeerContext) refreshActiveLaneCount() {
	var n int64
	for _, slot := range pc.lanes {
		if slot.active.Load() != nil {
			n++
		}
	}
	pc.stats.ActiveLanes.Store(n)
	pc.engine.refreshServerTotalActiveLanes()
}

// Revoke immediately marks the peer revoked, cancels its background workers,
// detaches all lane slots, and force-closes EVERY active and draining connection.
func (pc *PeerContext) Revoke() {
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
	if pc.IsRevoked() {
		return nil, nil, ErrPeerRevoked
	}
	if laneID < 0 || laneID >= len(pc.lanes) {
		return nil, nil, fmt.Errorf("lane_id %d out of range [0..%d]", laneID, len(pc.lanes)-1)
	}
	if sessionID == 0 {
		return nil, nil, errors.New("zero session_id rejected")
	}

	var staleConns []*laneConn

	pc.sessionMu.Lock()
	prevSession := pc.dedup.SessionID()
	if prevSession != sessionID {
		if !pc.dedup.RotateSession(sessionID) {
			pc.sessionMu.Unlock()
			pc.stats.StaleSessionDrops.Add(1)
			pc.engine.stats.StaleSessionDrops.Add(1)
			return nil, nil, fmt.Errorf("stale/retired session %x rejected for peer %q", sessionID, pc.PeerID)
		}
		// Brand-new session (e.g. restarted client): detach all slots belonging to the previous session.
		if prevSession != 0 {
			if pc.flowPin != nil {
				pc.flowPin.Reset()
			}
			for _, s := range pc.lanes {
				if old := s.active.Load(); old != nil && old.sessionID != sessionID {
					if s.active.CompareAndSwap(old, nil) {
						old.draining.Store(true)
						s.health.OnDisconnected()
						if s.shaper != nil {
							s.shaper.SetDormant(true)
						}
						staleConns = append(staleConns, old)
					}
				}
			}
		}
	}
	pc.sessionMu.Unlock()

	slot := pc.lanes[laneID]
	lc := newLaneConn(laneID, pc.PeerID, sessionID, "", conn, slot.ctrlPacker, pc.connectIP, RollTarget{})
	if !pc.trackConn(lc) {
		lc.Close()
		return nil, nil, ErrPeerRevoked
	}

	if prev := slot.active.Swap(lc); prev != nil {
		prev.draining.Store(true)
	}
	now := time.Now()
	slot.health.OnConnected(now)
	if slot.shaper != nil {
		slot.shaper.SetDormant(pc.dormant.Load())
	}
	pc.refreshActiveLaneCount()

	// Immediately measure lane RTT via 1 directed CtrlPing so RTT-aware coherent
	// lane selection has real measured ewmaRTT within ~1 RTT of lane attach/roll.
	if !pc.connectIP && !pc.dormant.Load() {
		if seq, monoNs, ok := slot.health.TriggerProbe(now); ok {
			_ = lc.sendControlNow(EncodeCtrlPing(seq, monoNs))
		}
	}

	// Schedule bounded cleanup of superseded previous-session sockets (non-blocking).
	for _, old := range staleConns {
		go pc.engine.drainAndClose(pc.ctx, old)
	}

	return lc, slot, nil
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
	if slot.active.CompareAndSwap(lc, nil) {
		slot.health.OnDisconnected()
		if slot.shaper != nil {
			slot.shaper.SetDormant(true)
		}
		pc.refreshActiveLaneCount()
	}
	lc.Close()
	pc.untrackConn(lc)
}

// SetDormant updates peer-side dormant state (synced from client CtrlDormant).
func (pc *PeerContext) SetDormant(dormant bool, now time.Time) {
	pc.dormant.Store(dormant)
	for _, slot := range pc.lanes {
		slot.health.SetDormant(dormant, now)
		if slot.shaper != nil {
			if dormant || slot.active.Load() == nil {
				slot.shaper.SetDormant(true)
			} else {
				slot.shaper.SetDormant(false)
			}
		}
	}
}

// ValidateAndDeliverInbound enforces session isolation, dual-send deduplication,
// and strict IPv4 source-IP anti-spoofing before writing pkt to the server TUN.
func (pc *PeerContext) ValidateAndDeliverInbound(lc *laneConn, item DecodedItem) {
	if pc.IsRevoked() {
		return
	}

	// Non-connect-ip sessions enforce strict sessionID isolation so delayed or
	// hijacked frames from superseded client sessions cannot inject or pollute dedup.
	if !lc.connectIPMode {
		if item.SubType == SubDualIP {
			outcome := pc.dedup.Check(lc.sessionID, item.DedupID)
			switch outcome {
			case DedupStaleSession:
				pc.stats.StaleSessionDrops.Add(1)
				pc.engine.stats.StaleSessionDrops.Add(1)
				return
			case DedupDuplicate:
				pc.stats.DedupHits.Add(1)
				pc.engine.stats.DedupHits.Add(1)
				return
			}
		} else {
			if !pc.dedup.AcceptsSession(lc.sessionID) {
				pc.stats.StaleSessionDrops.Add(1)
				pc.engine.stats.StaleSessionDrops.Add(1)
				return
			}
		}
	}

	pkt := item.Data
	if len(pkt) == 0 {
		return
	}

	// Enforce strict IPv4 source-IP anti-spoofing: PeerConfig assigns a dedicated
	// IPv4 address per peer, so any non-IPv4 (including IPv6), malformed, or
	// mismatched srcIP packet is unconditionally dropped and counted as SpoofDrops.
	srcIP, _, ok := ExtractIPv4SrcDst(pkt)
	if !ok || srcIP != pc.AssignedIP {
		pc.stats.SpoofDrops.Add(1)
		pc.engine.stats.SpoofDrops.Add(1)
		return
	}

	if pc.dormant.Load() {
		pc.SetDormant(false, time.Now())
	}

	if len(pc.lanes) > 1 && pc.flowPin != nil {
		if meta := ParseAndClassify(pkt); meta.Proto == ProtoTCP {
			pc.flowPin.ObserveInboundWithDual(meta.SymFlowHash, lc.laneID, len(pkt), meta.IsTCPSYN, item.SubType == SubDualIP, time.Now(), pc.lanes)
		}
	}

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
	if pc.IsRevoked() {
		return
	}
	now := time.Now()
	if pc.dormant.Load() {
		// Server-initiated outbound packet wakes peer-side dormant state immediately.
		pc.SetDormant(false, now)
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

	// Bidirectional handshake-phase coherent lane pinning for multi-lane TCP flows:
	// keeps SYN-ACK, ServerHello+Cert, Finished, and initial HTTP response locked
	// onto the winning fast lane with 0ms immediate flush.
	if meta.Proto == ProtoTCP && len(pc.lanes) > 1 && pc.flowPin != nil {
		if pinnedSlot, inHandshake := pc.flowPin.PickOrPin(
			meta.SymFlowHash, len(pkt), meta.IsTCPSYN, meta.IsTCPFINRST, now, pc.lanes,
		); inHandshake && pinnedSlot != nil {
			if meta.IsDual && !pc.connectIP {
				dedupID := uint16(pc.dedupSeq.Add(1))
				pc.stats.DualCandidates.Add(1)
				pc.engine.stats.DualCandidates.Add(1)

				if pc.enqueueOnSlot(pinnedSlot, outboundPacket{
					subType:    SubDualIP,
					dedupID:    dedupID,
					data:       pkt,
					enqueuedAt: now,
					immediate:  true,
				}, false) {
					pc.stats.DualCopiesSent.Add(1)
					pc.engine.stats.DualCopiesSent.Add(1)
				}

				if altSlot := selectAltHealthyLane(pc.lanes, pinnedSlot, meta.SymFlowHash); altSlot != nil {
					pktCopy := make([]byte, len(pkt))
					copy(pktCopy, pkt)
					if pc.enqueueOnSlot(altSlot, outboundPacket{
						subType:    SubDualIP,
						dedupID:    dedupID,
						data:       pktCopy,
						enqueuedAt: now,
						immediate:  true,
					}, false) {
						pc.stats.DualCopiesSent.Add(1)
						pc.engine.stats.DualCopiesSent.Add(1)
					}
				}
				return
			}

			pc.enqueueOnSlot(pinnedSlot, outboundPacket{
				subType:    SubIPComplete,
				data:       pkt,
				enqueuedAt: now,
				immediate:  true,
			}, pinnedSlot.isBulk)
			return
		}
	}

	// Pure RFC 9484 connect-ip mode: no SubDualIP wrapper, raw complete IP packets only.
	if pc.connectIP {
		if meta.IsExpress {
			pc.enqueueExpress(outboundPacket{
				subType:    SubIPComplete,
				data:       pkt,
				enqueuedAt: now,
				immediate:  true,
			})
			return
		}
		var slot *laneSlot
		if meta.Proto == ProtoTCP && pc.flowPin != nil {
			slot = pc.flowPin.GraduatedBulkLane(meta.SymFlowHash, now, pc.lanes)
		}
		if slot == nil {
			slot = pickBulkLaneForFlow(pc.lanes, meta.FlowHash)
		}
		pc.enqueueBulk(slot, pkt, now)
		return
	}

	if meta.IsDual {
		dedupID := uint16(pc.dedupSeq.Add(1))
		pc.stats.DualCandidates.Add(1)
		pc.engine.stats.DualCandidates.Add(1)

		if pc.enqueueExpress(outboundPacket{
			subType:    SubDualIP,
			dedupID:    dedupID,
			data:       pkt,
			enqueuedAt: now,
			immediate:  true,
		}) {
			pc.stats.DualCopiesSent.Add(1)
			pc.engine.stats.DualCopiesSent.Add(1)
		}

		if len(pc.lanes) > 1 {
			if bulkSlot := pickHealthyBulkLane(pc.lanes, meta.FlowHash); bulkSlot != nil {
				pktCopy := make([]byte, len(pkt))
				copy(pktCopy, pkt)
				select {
				case bulkSlot.sendCh <- outboundPacket{
					subType:    SubDualIP,
					dedupID:    dedupID,
					data:       pktCopy,
					enqueuedAt: now,
					immediate:  true,
				}:
					pc.stats.DualCopiesSent.Add(1)
					pc.engine.stats.DualCopiesSent.Add(1)
					pc.engine.stats.BulkTxPackets.Add(1)
				default:
				}
			}
		}
		return
	}

	if meta.IsExpress {
		pc.enqueueExpress(outboundPacket{
			subType:    SubIPComplete,
			data:       pkt,
			enqueuedAt: now,
			immediate:  true,
		})
		return
	}

	var slot *laneSlot
	if meta.Proto == ProtoTCP && pc.flowPin != nil {
		slot = pc.flowPin.GraduatedBulkLane(meta.SymFlowHash, now, pc.lanes)
	}
	if slot == nil {
		slot = pickBulkLaneForFlow(pc.lanes, meta.FlowHash)
	}
	pc.enqueueBulk(slot, pkt, now)
}

func (pc *PeerContext) enqueueOnSlot(slot *laneSlot, item outboundPacket, allowECN bool) bool {
	if slot == nil {
		pc.stats.NoHealthyConnDrops.Add(1)
		pc.engine.stats.NoHealthyConnDrops.Add(1)
		return false
	}
	marked := false
	if allowECN && slot.isBulk && len(slot.sendCh) >= pc.cfg.BulkECNThreshold {
		marked = MarkECNCE(item.data)
	}
	select {
	case slot.sendCh <- item:
		if marked {
			pc.stats.ECNMarked.Add(1)
			pc.engine.stats.ECNMarked.Add(1)
		}
		if slot.isBulk {
			pc.engine.stats.BulkTxPackets.Add(1)
		} else {
			pc.engine.stats.Lane0TxPackets.Add(1)
		}
		return true
	default:
		if slot.isBulk {
			pc.stats.BulkDrops.Add(1)
			pc.engine.stats.BulkDrops.Add(1)
		} else {
			pc.stats.Lane0Drops.Add(1)
			pc.engine.stats.Lane0Drops.Add(1)
		}
		return false
	}
}

func (pc *PeerContext) enqueueExpress(item outboundPacket) bool {
	slot := pickExpressLane(pc.lanes)
	if slot == nil {
		pc.stats.NoHealthyConnDrops.Add(1)
		pc.engine.stats.NoHealthyConnDrops.Add(1)
		return false
	}
	select {
	case slot.sendCh <- item:
		pc.engine.stats.Lane0TxPackets.Add(1)
		return true
	default:
		pc.stats.Lane0Drops.Add(1)
		pc.engine.stats.Lane0Drops.Add(1)
		return false
	}
}

func (pc *PeerContext) enqueueBulk(slot *laneSlot, pkt []byte, now time.Time) {
	if slot == nil || !slot.isHealthyForSend() {
		// Fall back to any healthy lane (including Lane 0 during keep_lane0 server wake).
		if fallback := pickAnyHealthyLane(pc.lanes, 0); fallback != nil {
			slot = fallback
		} else {
			pc.stats.NoHealthyConnDrops.Add(1)
			pc.engine.stats.NoHealthyConnDrops.Add(1)
			return
		}
	}

	qLen := len(slot.sendCh)
	if qLen >= cap(slot.sendCh) {
		pc.stats.BulkDrops.Add(1)
		pc.engine.stats.BulkDrops.Add(1)
		return
	}
	marked := false
	if qLen >= pc.cfg.BulkECNThreshold {
		marked = MarkECNCE(pkt)
	}
	select {
	case slot.sendCh <- outboundPacket{
		subType:    SubIPComplete,
		data:       pkt,
		enqueuedAt: now,
	}:
		if marked {
			pc.stats.ECNMarked.Add(1)
			pc.engine.stats.ECNMarked.Add(1)
		}
		pc.engine.stats.BulkTxPackets.Add(1)
	default:
		pc.stats.BulkDrops.Add(1)
		pc.engine.stats.BulkDrops.Add(1)
	}
}

func (pc *PeerContext) laneWriteLoop(slot *laneSlot) {
	for {
		select {
		case <-pc.ctx.Done():
			return
		case pkt := <-slot.sendCh:
			slot.health.RecordSojourn(time.Since(pkt.enqueuedAt))
			lc := slot.active.Load()
			if lc == nil || !slot.isHealthyForSend() {
				if !failoverPacketAcrossLanes(pc.lanes, slot, pkt) {
					pc.stats.NoHealthyConnDrops.Add(1)
					pc.engine.stats.NoHealthyConnDrops.Add(1)
				}
				continue
			}

			if pc.connectIP {
				n, err := lc.writeBlock(pkt.data)
				if err != nil {
					pc.engine.stats.FramingErrors.Add(1)
					pc.DetachLane(slot, lc)
					if !failoverPacketAcrossLanes(pc.lanes, slot, pkt) {
						pc.stats.NoHealthyConnDrops.Add(1)
						pc.engine.stats.NoHealthyConnDrops.Add(1)
					}
					continue
				}
				slot.txBytes.Add(int64(n))
				slot.health.OnTx(time.Now())
				continue
			}

			item := TFCItem{
				SubType:   pkt.subType,
				DedupID:   pkt.dedupID,
				Data:      pkt.data,
				Immediate: pkt.immediate,
			}
			if err := slot.shaper.EnqueueBlocking(pc.ctx, item); err != nil {
				return
			}
		}
	}
}

func (pc *PeerContext) emitShapedBlock(slot *laneSlot, block []byte) error {
	lc, drop := slot.selectTxConnForBlock(block)
	if drop || lc == nil {
		return nil
	}
	n, err := lc.writeBlock(block)
	if err != nil {
		slot.onTxBlockWriteFailed(block)
		if pc.ctx.Err() == nil && !lc.draining.Load() {
			pc.engine.stats.FramingErrors.Add(1)
		}
		pc.DetachLane(slot, lc)
		return nil
	}
	slot.onTxBlockWritten(lc, block)
	slot.txBytes.Add(int64(n))
	if blockContainsDataSubEntry(block) {
		slot.health.OnTx(time.Now())
	}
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
				lc := slot.active.Load()
				if lc == nil {
					continue
				}
				act := slot.health.Evaluate(now)
				if act.SendPing {
					if err := lc.sendControlNow(EncodeCtrlPing(act.PingSeq, act.PingMonoNs)); err != nil {
						pc.DetachLane(slot, lc)
						continue
					}
				}
				if act.State == LaneBlackholed && act.StateChanged {
					pc.engine.stats.BlackholeDetections.Add(1)
					pc.DetachLane(slot, lc)
				}
			}
		}
	}
}

// Snapshot builds an atomic diagnostic snapshot for this peer.
func (pc *PeerContext) Snapshot(now time.Time) PeerStatsSnapshot {
	lanes := make([]LaneStatsSnapshot, len(pc.lanes))
	var pay, chaff, ctrl, hdr uint64
	for i, s := range pc.lanes {
		lanes[i] = s.snapshot(now)
		if s.shaper != nil {
			tfcSn := s.shaper.StatsSnapshot()
			pay += tfcSn.PayloadBytes
			chaff += tfcSn.ChaffBytes
			ctrl += tfcSn.ControlBytes
			hdr += tfcSn.HeaderBytes
		}
	}
	var exp float64
	if pay > 0 {
		exp = float64(pay+chaff+ctrl+hdr) / float64(pay)
	}
	return PeerStatsSnapshot{
		PeerID:             pc.PeerID,
		AssignedIP:         net.IP(pc.AssignedIP[:]).String(),
		Revoked:            pc.IsRevoked(),
		ActiveLanes:        pc.ActiveLaneCount(),
		SessionID:          pc.SessionID(),
		TxPackets:          pc.stats.TxPackets.Load(),
		TxBytes:            pc.stats.TxBytes.Load(),
		RxPackets:          pc.stats.RxPackets.Load(),
		RxBytes:            pc.stats.RxBytes.Load(),
		DualCandidates:     pc.stats.DualCandidates.Load(),
		DualCopiesSent:     pc.stats.DualCopiesSent.Load(),
		DedupHits:          pc.stats.DedupHits.Load(),
		StaleSessionDrops:  pc.stats.StaleSessionDrops.Load(),
		SpoofDrops:         pc.stats.SpoofDrops.Load(),
		Lane0Drops:         pc.stats.Lane0Drops.Load(),
		BulkDrops:          pc.stats.BulkDrops.Load(),
		NoHealthyConnDrops: pc.stats.NoHealthyConnDrops.Load(),
		ECTPacketsSeen:     pc.stats.ECTPacketsSeen.Load(),
		ECNMarked:          pc.stats.ECNMarked.Load(),
		TFCPayloadBytes:    pay,
		TFCChaffBytes:      chaff,
		TFCExpansionRatio:  exp,
		Lanes:              lanes,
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
	pt.mu.Lock()
	defer pt.mu.Unlock()

	if pt.parentCtx == nil {
		return nil
	}
	if existing, ok := pt.byPeerID[rec.ID]; ok && !existing.IsRevoked() && existing.AssignedIP == rec.AssignedIP {
		return nil
	}
	// If peer was previously revoked or changed IP, replace its context cleanly.
	if old, ok := pt.byPeerID[rec.ID]; ok {
		delete(pt.byTunIP, old.AssignedIP)
		old.Revoke()
	}

	pc, err := newPeerContext(pt.parentCtx, pt.engine, rec)
	if err != nil {
		return err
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
