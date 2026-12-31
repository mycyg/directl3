package directl3

import (
	"context"
	"errors"
	"math"
	"sync/atomic"
	"time"
)

var ErrTopologyMismatch = errors.New("TopologyMismatch")

type LaneReadiness uint32

const (
	Dialing LaneReadiness = iota
	Authenticated
	Attached
	Verified
)

func (lc *laneConn) Readiness() LaneReadiness {
	if lc == nil {
		return Dialing
	}
	return LaneReadiness(lc.ready.Load())
}

func (lc *laneConn) Verified() bool {
	return lc.Readiness() == Verified && !lc.draining.Load()
}
func (s *laneSlot) usable() *laneConn {
	lc := s.active.Load()
	if !lc.Verified() || lc.closed.Load() || s.health.State() == LaneBlackholed {
		return nil
	}
	return lc
}

type PendingSwitch struct {
	PathID   uint8
	Gen      uint32
	Timeouts int
	conn     *laneConn
	deadline time.Time
}
type PathState struct {
	ActivePathID            uint8
	CommittedGen, IssuedGen uint32
	Pending                 *PendingSwitch
}

func (p PathState) snapshot() PathState {
	if p.Pending != nil {
		q := *p.Pending
		q.conn = nil
		p.Pending = &q
	}
	return p
}
func (e *Engine) PathState() PathState {
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	return e.path.snapshot()
}
func (pc *PeerContext) PathState() PathState {
	pc.sessionMu.Lock()
	defer pc.sessionMu.Unlock()
	return pc.path.snapshot()
}
func (lc *laneConn) sendPath(flags, id uint8, value uint32) error {
	b, err := EncodeCtrlPathState(CtrlPathStateMsg{flags, id, value})
	if err != nil {
		return err
	}
	return lc.sendControlNow(b)
}

// sessionMu protects both membership and the committed pair. The returned
// reply is a value so the caller can release the lock before writing.
func (pc *PeerContext) acceptSet(lc *laneConn, m CtrlPathStateMsg) (CtrlPathStateMsg, bool) {
	pc.sessionMu.Lock()
	defer pc.sessionMu.Unlock()
	p := &pc.path
	if !pc.layered || pc.IsRevoked() || !pc.dedup.AcceptsSession(lc.sessionID) ||
		lc.laneID < 0 || lc.laneID >= len(pc.lanes) || lc.slot != pc.lanes[lc.laneID] ||
		lc.pathID != m.PathID || !lc.slot.current(lc) || !lc.Verified() ||
		verifiedOn(pc.lanes, m.PathID, nil) == nil {
		return CtrlPathStateMsg{}, false
	}
	switch {
	case m.Value > p.CommittedGen:
		if p.ActivePathID != m.PathID {
			if p.ActivePathID != 0 {
				pc.flowPin.Reset()
				if pc.flowSched != nil {
					pc.flowSched.Reset()
				}
				if pc.dupTracker != nil {
					pc.dupTracker.Reset()
				}
				pc.datagramRoutes = datagramRoutes{}
			}
			pc.previousPath = drainingPath{p.ActivePathID, time.Now().Add(pc.cfg.DrainMax.Duration())}
		}
		p.ActivePathID, p.CommittedGen = m.PathID, m.Value
		pc.sendPath.Store(uint32(m.PathID))
		pc.telemetrySeq.Store(0)
		pc.lastTelemetryAt.Store(0)
		pc.refreshLocked(time.Now())
	case m.Value == p.CommittedGen && m.PathID != p.ActivePathID:
		pc.engine.stats.PathConflicts.Add(1)
		return CtrlPathStateMsg{}, false
	}
	return CtrlPathStateMsg{PathAck, p.ActivePathID, p.CommittedGen}, true
}

func verifiedOn(slots []*laneSlot, id uint8, avoid *laneConn) *laneConn {
	var same *laneConn
	for _, s := range slots {
		if lc := s.usable(); lc != nil && lc.pathID == id {
			if lc != avoid {
				return lc
			}
			same = lc
		}
	}
	return same
}
func pathRTO(srtt time.Duration) time.Duration {
	if srtt <= 0 {
		return time.Second
	}
	return min(2*time.Second, max(500*time.Millisecond, 3*srtt))
}

func (e *Engine) layered() bool { return e.cfg.layout != nil && !e.legacy.Load() }
func (e *Engine) notifyPath() {
	select {
	case e.pathWake <- struct{}{}:
	default:
	}
}
func (e *Engine) entryFor(id uint8) EntryConfig {
	for _, entry := range e.entryMgr.Entries() {
		if entry.PathID == id {
			return entry
		}
	}
	return EntryConfig{}
}
func (m *EntryManager) commitPath(id uint8) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, v := range m.entries {
		if v.PathID == id && i != m.activeIdx {
			m.activeIdx = i
			m.lastSwitchAt = time.Now()
			m.switches.Add(1)
			return
		}
	}
}

func (e *Engine) acceptAck(lc *laneConn, m CtrlPathStateMsg) {
	e.pathMu.Lock()
	p := &e.path
	q := p.Pending
	if q == nil || q.conn != lc || m.PathID != q.PathID || m.Value != q.Gen || lc.pathID != m.PathID || lc.sessionID != e.SessionID() || !lc.slot.current(lc) || !lc.Verified() {
		e.pathMu.Unlock()
		return
	}
	now := time.Now()
	prevActive := p.ActivePathID
	if p.ActivePathID != m.PathID {
		e.warm.checking = nil
		e.warm.review = nil
		e.warm.alerted = false
		e.warm.stableSince = time.Time{}
		clear(e.warm.queueSince[:])
		e.warm.lastSwitchAt = now
		e.warm.preSwitchTarget = 0
		if e.useLanePlan() {
			e.warm.requested = [5]bool{}
			e.warm.failed[m.PathID] = false
		}
		e.previousPath = drainingPath{p.ActivePathID, now.Add(e.cfg.DrainMax.Duration())}
		e.flowPin.Reset()
		if e.flowSched != nil {
			e.flowSched.Reset()
		}
		if e.dupTracker != nil {
			e.dupTracker.Reset()
		}
		e.datagramRoutes = datagramRoutes{}
	}
	clear(e.lastTelemetrySeq[:])
	p.ActivePathID, p.CommittedGen, p.Pending = m.PathID, m.Value, nil
	e.restarting = false
	e.entryMgr.commitPath(m.PathID)
	e.sendPath.Store(uint32(m.PathID))
	if e.useLanePlan() {
		e.recomputeLanePlanLocked()
	}
	e.waking = e.waking && !e.activeRestoredLocked()
	e.refreshLocked(now)
	if prevActive != 0 && prevActive != m.PathID && e.pathQuality != nil {
		e.pathQuality.RecordSwitch(prevActive, m.PathID, now)
	}
	for _, pkt := range e.heldRetry {
		pkt.release()
		for _, s := range e.lanes {
			if s.queue.Load() == pkt.owner {
				if !e.viewLocked().retry(s, pkt, e.enqueueClientOnSlot) {
					e.stats.NoHealthyConnDrops.Add(1)
				}
				break
			}
		}
	}
	e.heldRetry = nil
	held := e.held
	e.held = nil
	e.pathMu.Unlock()
	e.notifyPath()
	e.broadcastWake()
	if e.dormant.IsDormant() {
		go e.syncDormant(time.Now())
	}
	for _, pkt := range held {
		e.RouteOutboundPacket(pkt)
	}
}

// Called with pathMu held. Only the controller writes SET. A pending
// generation is never reused for a different target, even on fallback.
func (e *Engine) issueLocked(lc *laneConn) {
	p := &e.path
	e.warm.forced = nil
	e.sendPath.Store(0)
	e.refreshLocked(time.Now())
	if p.IssuedGen >= math.MaxUint32-1 {
		session := randomNonZeroSessionID()
		atomic.StoreUint64(&e.sessionID, session)
		e.dedup.RotateSession(session)
		e.path = PathState{}
		e.warm = warmupState{}
		e.restarting = false
		e.previousPath = drainingPath{}
		e.negotiatedFeatures.Store(0)
		clear(e.lastTelemetrySeq[:])
		e.cancelActiveProbe()
		e.flowPin.Reset()
		if e.flowSched != nil {
			e.flowSched.Reset()
		}
		if e.dupTracker != nil {
			e.dupTracker.Reset()
		}
		if e.pathQuality != nil {
			e.pathQuality.Reset()
		}
		e.resetBlockBudgets()
		e.datagramRoutes = datagramRoutes{}
		e.clearHeldLocked()
		for _, s := range e.lanes {
			if old := s.active.Load(); old != nil {
				s.disconnectLocked(old)
				go old.Close()
			}
			s.queue.Store(&payloadQueue{sessionID: session})
			s.discardQueued()
		}
		e.broadcastWake()
		return
	}
	p.IssuedGen++
	p.Pending = &PendingSwitch{PathID: lc.pathID, Gen: p.IssuedGen, conn: lc}
	e.notifyPath()
}

func (e *Engine) forcePath() (EntryConfig, bool) {
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	if !e.restarting && e.path.Pending == nil && e.sendPath.Load() != 0 {
		if entry := e.selectPathLocked(time.Now(), e.path.ActivePathID); entry.PathID != 0 {
			return entry, true
		}
	}
	return e.ActiveEntry(), false
}

// Record loss under the same lock as removal. Even a very fast redial
// must not resurrect an uncertain generation after losing the last target.
func (e *Engine) lostPathLocked() {
	if !e.layered() {
		return
	}
	target := e.path.ActivePathID
	if q := e.path.Pending; q != nil {
		target = q.PathID
	}
	if verifiedOn(e.lanes, target, nil) == nil {
		if e.path.Pending != nil {
			e.restarting = false
		}
		e.path.Pending = nil
		e.sendPath.Store(0)
		// Previously optional cold repairs become necessary on total loss.
		e.broadcastWake()
	}
	e.notifyPath()
}

func (e *Engine) nextSet(now time.Time) (*laneConn, uint32, time.Duration) {
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	p := &e.path
	q := p.Pending
	if e.restarting && q == nil {
		return nil, 0, 0
	}
	if q == nil {
		if e.sendPath.Load() != 0 && verifiedOn(e.lanes, p.ActivePathID, nil) != nil {
			return nil, 0, 0
		}
	} else if next := verifiedOn(e.lanes, q.PathID, q.conn); next != nil {
		if q.conn.slot.usable() == q.conn {
			if now.Before(q.deadline) {
				return nil, 0, q.deadline.Sub(now)
			}
			if !q.deadline.IsZero() {
				q.Timeouts++
			} else {
				next = q.conn
			}
		}
		q.conn = next
		// Recheck live health on every retry. After two misses prefer a
		// healthy connection over a degraded one on the same path.
		if q.Timeouts >= 2 && next.slot.health.State() != LaneHealthy {
			for _, s := range e.lanes {
				if c := s.usable(); c != nil && c.pathID == q.PathID && s.health.State() == LaneHealthy {
					q.conn = c
					break
				}
			}
		}
		q.deadline = now.Add(pathRTO(q.conn.slot.health.RTT()))
		return q.conn, q.Gen, q.deadline.Sub(now)
	}
	e.sendPath.Store(0)
	e.selectPathLocked(now, 0)
	return nil, 0, 0
}

func (e *Engine) pathLoop(ctx context.Context) {
	var timeout <-chan time.Time
	sample := time.NewTicker(time.Second)
	defer sample.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sample.C:
			e.currentThroughputKBps()
			continue
		case <-timeout:
		case <-e.pathWake:
		}
		lc, gen, delay := e.nextSet(time.Now())
		timeout = nil
		if delay > 0 {
			timeout = time.After(delay)
		}
		if lc != nil {
			if err := lc.sendPath(PathSet, lc.pathID, gen); err != nil {
				lc.Close()
			}
		}
	}
}

func (e *Engine) clearHeldLocked() {
	for _, pkt := range e.heldRetry {
		pkt.release()
	}
	e.held = nil
	e.heldRetry = nil
}
