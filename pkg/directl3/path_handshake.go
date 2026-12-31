package directl3

import (
	"context"
	"errors"
	"log"
	"time"
)

func (lc *laneConn) canSend() bool {
	return lc.pathID == 0 || (lc.Verified() && lc.slot.active.Load() == lc && lc.slot.sendPath.Load() == uint32(lc.pathID))
}

type drainingPath struct {
	id    uint8
	until time.Time
}

func (lc *laneConn) canReceive(p PathState, previous drainingPath) bool {
	return lc.pathID == 0 || lc.pathID == p.ActivePathID || (lc.pathID == previous.id && time.Now().Before(previous.until)) || (p.Pending != nil && lc.pathID == p.Pending.PathID)
}

// Owned exclusively by the handshake reader. Do not touch slot health until
// the peer's publication evidence has been checked.
type verificationProbe struct {
	seq  uint32
	sent time.Time
	rtt  time.Duration
}

func (lc *laneConn) challenge() error {
	v := &lc.verification
	v.seq++
	v.sent = time.Now()
	return lc.sendControlNow(EncodeCtrlPing(v.seq, v.sent.UnixNano()))
}
func (lc *laneConn) confirm(data []byte) bool {
	v := &lc.verification
	seq, stamp, err := DecodeCtrlPong(data)
	elapsed := time.Since(v.sent)
	if err != nil || seq != v.seq || stamp != v.sent.UnixNano() || elapsed >= lc.slot.health.cfg.PongTimeout {
		return false
	}
	v.rtt = elapsed
	// The first matched echo is also the client-side attachment proof.
	lc.ready.CompareAndSwap(uint32(Authenticated), uint32(Attached))
	lc.ready.Store(uint32(Verified))
	return true
}
func (s *laneSlot) releaseCandidate(lc *laneConn) {
	s.mu.Lock()
	if s.candidate == lc {
		s.candidate = nil
	}
	s.mu.Unlock()
}

func (pc *PeerContext) legacyItem(item DecodedItem, laneID int) bool {
	b := item.Data
	if len(b) == 0 {
		return false
	}
	if item.SubType != SubControl {
		return pc.validSource(b)
	}
	var err error
	switch b[0] {
	case CtrlPing:
		_, _, err = DecodeCtrlPing(b)
	case CtrlPong:
		_, _, err = DecodeCtrlPong(b)
	case CtrlKeepalive:
		_, err = DecodeCtrlKeepalive(b)
	case CtrlDrain:
		id, err := DecodeCtrlDrain(b)
		return err == nil && int(id) == laneID
	case CtrlDormant:
		_, _, err = DecodeCtrlDormant(b)
	default:
		return false
	}
	return err == nil
}

// No session or slot mutation before classification. Consume the first
// traditional block exactly once, preserving the fragment reassembler.
func (e *Engine) stageServer(pc *PeerContext, c TransportConn, r *FragReassembler, id int, sid uint64, total, ingress uint8, stage *string) {
	s := pc.lanes[id]
	lc := newLaneConn(s, pc.PeerID, sid, "", c, false, RollTarget{})
	if ingress == 0 || !pc.trackConn(lc) {
		lc.Close()
		return
	}
	defer pc.DetachLane(s, lc)
	defer s.releaseCandidate(lc)
	if c.SetReadDeadline(time.Now().Add(e.cfg.HandshakeTimeout.Duration())) != nil {
		return
	}
	var capSeen bool
	var digest uint32
	for {
		block, err := c.ReadBlock()
		if err != nil {
			return
		}
		items, _, err := r.UnpackBlock(block)
		if err != nil {
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonDecode)
			return
		}
		for i, item := range items {
			b := item.Data
			if item.SubType == SubControl && len(b) > 0 && b[0] == CtrlPathState {
				m, err := DecodeCtrlPathState(b, true)
				if err != nil || capSeen || m.Flags != PathCAP {
					e.stats.InvalidPathFrames.Add(1)
					continue
				}
				digest = m.Value
				capSeen = true
				continue
			}
			if !capSeen {
				if !pc.legacyItem(item, id) {
					continue
				}
				if c.SetReadDeadline(time.Time{}) != nil || pc.publish(lc) != nil {
					return
				}
				*stage = ""
				e.serverItems(pc, lc, s, items[i:], time.Now())
				e.serverReadLoop(pc, lc, s, r)
				return
			}
			if item.SubType != SubControl {
				return
			}
			seq, stamp, err := DecodeCtrlPing(b)
			if err != nil {
				return
			}
			e.verifyServer(pc, lc, r, ingress, total, digest, seq, stamp, stage)
			return
		}
	}
}

func (e *Engine) matchServerLayout(total uint8, digest uint32) (matched *PathLayout, totalOK bool) {
	if e.cfg.layout != nil && digest == e.cfg.layout.Digest {
		return e.cfg.layout, int(total) == len(e.cfg.layout.Lanes)
	}
	if e.cfg.compatLayoutV1 != nil && digest == e.cfg.compatLayoutV1.Digest {
		return e.cfg.compatLayoutV1, int(total) == len(e.cfg.compatLayoutV1.Lanes)
	}
	return nil, false
}

// Only a matching formal lane reserves a candidate. A misplaced Lane 0
// or a mismatched digest never enters the session publication path.
func (e *Engine) verifyServer(pc *PeerContext, lc *laneConn, r *FragReassembler, ingress, total uint8, digest, seq uint32, stamp int64, stage *string) {
	c, s, id, sid := lc.conn, lc.slot, lc.laneID, lc.sessionID
	matched, totalOK := e.matchServerLayout(total, digest)
	mismatch := matched == nil
	replyDigest := e.cfg.layout.Digest
	var path uint8
	var probeOnly bool
	if !mismatch {
		replyDigest = matched.Digest
		if !totalOK || id < 0 || id >= len(matched.Lanes) {
			*stage = StageLaneValidate
			return
		}
		path = matched.Lanes[id].PathID
		probeOnly = path != ingress
		if probeOnly && id != 0 {
			*stage = StageLaneValidate
			return
		}
	}
	pc.sessionMu.Lock()
	active := uint8(0)
	if pc.dedup.AcceptsSession(sid) {
		active = pc.path.ActivePathID
		// A live Peer session is strictly bound to one PathLayout version.
		if !mismatch && pc.activeLayout != nil && pc.activeLayout != matched {
			mismatch = true
			replyDigest = pc.activeLayout.Digest
		}
	}
	if !mismatch && !probeOnly {
		if s.candidate != nil || pc.IsRevoked() || pc.dedup.IsRetiredSession(sid) || (pc.dedup.AcceptsSession(sid) && !pc.layered) {
			pc.sessionMu.Unlock()
			return
		}
		lc.layout = matched
		lc.pathID = path
		s.candidate = lc
		lc.ready.Store(uint32(Attached))
	}
	pc.sessionMu.Unlock()
	// Read Ping before replying so even an unbuffered full-duplex transport
	// can carry the three independent client blocks without crossed writes.
	if lc.sendPath(PathCAPAck, active, replyDigest) != nil {
		return
	}
	if mismatch {
		e.stats.PathConflicts.Add(1)
		log.Printf("%v for peer %s", ErrTopologyMismatch, pc.PeerID)
		return
	}
	if lc.sendControlNow(EncodeCtrlPong(seq, stamp)) != nil {
		return
	}
	if probeOnly {
		*stage = ""
		return
	}
	if lc.challenge() != nil {
		return
	}
	if c.SetReadDeadline(time.Now().Add(e.cfg.Health.PongTimeout)) != nil {
		return
	}
	for {
		block, err := c.ReadBlock()
		if err != nil {
			return
		}
		items, _, err := r.UnpackBlock(block)
		if err != nil {
			return
		}
		for j, reply := range items {
			if reply.SubType == SubControl && len(reply.Data) > 0 && reply.Data[0] == CtrlPathState {
				e.stats.InvalidPathFrames.Add(1)
				continue
			}
			if reply.SubType != SubControl || !lc.confirm(reply.Data) {
				return
			}
			if c.SetReadDeadline(time.Time{}) != nil || pc.publish(lc) != nil {
				return
			}
			*stage = ""
			// Only the published reader may answer Ping #2 or accept SET.
			e.serverItems(pc, lc, s, items[j+1:], time.Now())
			e.serverReadLoop(pc, lc, s, r)
			return
		}
	}
}

var errValidation = errors.New("lane verification failed")
var errProbeOnly = errors.New("lane 0 probe completed on alternate ingress")

// negotiate owns the sole reader until publication. With a planned
// replacement, Pong #2 is the only proof that the Exit installed it.
func (e *Engine) negotiate(ctx context.Context, s *laneSlot, entry EntryConfig, old *laneConn, probe bool) error {
	if !s.rolling.CompareAndSwap(false, true) {
		return errValidation
	}
	defer s.rolling.Store(false)
	return e.negotiateOwned(ctx, s, entry, old, probe)
}

func (e *Engine) negotiateOwned(ctx context.Context, s *laneSlot, entry EntryConfig, old *laneConn, probe bool) error {
	lc, err := e.dialClientLane(ctx, s, entry)
	if err != nil {
		return err
	}
	installed := false
	defer func() {
		if !installed {
			s.releaseCandidate(lc)
			lc.Close()
			e.untrackConn(lc)
		}
	}()
	if lc.connectIPMode {
		return errValidation
	}
	e.pathMu.Lock()
	if s.active.Load() != old || s.candidate != nil || lc.sessionID != e.SessionID() || ctx.Err() != nil {
		e.pathMu.Unlock()
		return errValidation
	}
	baseline := e.path.CommittedGen
	lc.pathID = e.cfg.layout.Lanes[s.id].PathID
	s.candidate = lc
	e.pathMu.Unlock()
	var oldInstanceID uint64
	if old != nil {
		oldInstanceID = old.connInstanceID
	}
	r := NewFragReassembler(MaxPayloadSize)
	var finalAuthorized bool
	err = e.verifyClient(ctx, lc, old, entry, probe, baseline, r, &finalAuthorized)
	legacy := errors.Is(err, errLegacy)
	if err != nil && !legacy {
		if ctx.Err() == nil && !errors.Is(err, errProbeOnly) && !errors.Is(err, errValidation) {
			if errors.Is(err, ErrTopologyMismatch) && e.pathQuality != nil && entry.PathID != 0 {
				e.pathQuality.RecordTopologyConflict(entry.PathID, true)
			}
			e.dialFailure(entry.PathID, errorStage(err, StageCapability))
		}
		if old != nil && ctx.Err() == nil && !errors.Is(err, errProbeOnly) {
			e.stats.RecordReconnectReason(ReconnectReasonMBBFailure)
		}
		if finalAuthorized && old != nil {
			// Server was already authorized to publish the replacement, yet
			// Pong #2 failed/timed out. Do not assume old is still active on
			// server: detach old matching exact connInstanceID, let old drain
			// cleanly, and signal immediate recovery on this slot.
			e.stats.ReplaceRecoveryRequired.Add(1)
			var recoverOld *laneConn
			e.pathMu.Lock()
			if cur := s.active.Load(); cur != nil && cur == old && cur.connInstanceID == oldInstanceID {
				cur.draining.Store(true)
				if s.disconnectLocked(cur) {
					recoverOld = cur
				}
			}
			e.pathMu.Unlock()
			if recoverOld != nil {
				e.refreshClientActiveLaneCount()
				go e.drainAndClose(ctx, recoverOld)
			}
			if ctx.Err() == nil && e.clientLaneShouldBeOpen(s) {
				select {
				case s.reconnectCh <- struct{}{}:
				default:
				}
			}
		}
		return err
	}
	if err = lc.conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	wasPlannedReplace := old != nil
	e.pathMu.Lock()
	// After Exit commits, EOF on the old socket may race Pong #2.
	// A vacant slot is safe to fill, a different incumbent is not.
	if old != nil && s.active.Load() == nil {
		old = nil
	}
	if !e.installable(ctx, lc, old) {
		e.pathMu.Unlock()
		return errValidation
	}
	s.candidate = nil
	if legacy {
		lc.pathID = 0
		e.legacy.Store(true)
		e.entryMgr.commitPath(entry.PathID)
	}
	lc.onWriteError = func() { e.detachClientConnOnError(ctx, s, lc) }
	s.installLocked(lc, e.dormant.IsDormant())
	if wasPlannedReplace {
		e.stats.ReplaceClientConfirmed.Add(1)
	}
	e.syncSlotBlockBudget(s, lc.pathID)
	e.verifiedLocked(entry.PathID)
	if e.waking && e.activeRestoredLocked() {
		e.waking = false
		e.broadcastWake()
	}
	if lc.pathID != 0 && e.path.Pending == nil && e.sendPath.Load() == 0 {
		if baseline == 0 || e.restarting {
			e.issueLocked(lc)
		} else {
			e.selectPathLocked(time.Now(), 0)
		}
	}
	e.pathMu.Unlock()
	installed = true
	e.startClientReader(ctx, s, lc, old, old != nil, r)
	return nil
}

// pathMu must be held for the pre-commit check and again at publication.
func (e *Engine) installable(ctx context.Context, lc, old *laneConn) bool {
	s := lc.slot
	return s.candidate == lc && s.active.Load() == old && lc.sessionID == e.SessionID() &&
		ctx.Err() == nil && lc.Verified() && e.dormantAllows(s)
}

var errLegacy = errors.New("ordered legacy Pong")

func (e *Engine) verifyClient(ctx context.Context, lc, old *laneConn, entry EntryConfig, probe bool, baseline uint32, r *FragReassembler, finalAuthorized *bool) (failure error) {
	stage := StageCapability
	defer func() {
		if failure != nil && failure != errLegacy && failure != errProbeOnly {
			failure = &StageError{Stage: stage, Err: failure}
		}
	}()
	var err error
	if err = lc.sendPath(PathCAP, 0, e.cfg.layout.Digest); err != nil {
		return err
	}
	if err = lc.challenge(); err != nil {
		return err
	}
	if err = lc.conn.SetReadDeadline(time.Now().Add(e.cfg.Health.PongTimeout)); err != nil {
		return err
	}

	var capOK, pongOK, final bool
	var legacyReply []byte
	for {
		block, err := lc.conn.ReadBlock()
		if err != nil {
			return err
		}
		items, _, err := r.UnpackBlock(block)
		if err != nil {
			return err
		}
		for _, item := range items {
			b := item.Data
			if len(b) == 0 {
				continue
			}
			if item.SubType != SubControl {
				if final {
					e.clientData(ctx, lc, item, time.Now())
				}
				continue
			}
			switch b[0] {
			case CtrlPathState:
				m, err := DecodeCtrlPathState(b, false)
				if err != nil || m.Flags != PathCAPAck || capOK {
					e.stats.InvalidPathFrames.Add(1)
					continue
				}
				if m.Value != e.cfg.layout.Digest {
					return ErrTopologyMismatch
				}
				capOK = true
				stage = StageDirectedPong
				if m.PathID == 0 && baseline != 0 {
					e.pathMu.Lock()
					// Parallel CAPs can all observe zero before the first SET.
					// Coalesce them until ACK and ignore replies from before that commit.
					if !e.restarting && baseline == e.path.CommittedGen && lc.sessionID == e.SessionID() {
						e.sendPath.Store(0)
						e.refreshLocked(time.Now())
						e.path.Pending = nil
						e.restarting = true
					}
					e.pathMu.Unlock()
				}
				continue
			case CtrlPong:
				if !lc.confirm(b) {
					return errors.New("invalid directed Pong")
				}
				if !capOK {
					if !probe {
						return errors.New("missing CAP_ACK")
					}
					if legacyReply != nil {
						if err = lc.sendControlNow(legacyReply); err != nil {
							return err
						}
					}
					return errLegacy
				}
				if !final {
					if entry.PathID != lc.pathID {
						return errProbeOnly
					}
					pongOK = true
					continue
				}
			case CtrlPing:
				seq, stamp, err := DecodeCtrlPing(b)
				if err != nil {
					return err
				}
				if !capOK && probe {
					// The old Exit can write its initial Ping while processing our Ping.
					// Read its ordered Pong before replying to avoid crossed pipe writes.
					legacyReply = EncodeCtrlPong(seq, stamp)
					continue
				}
				if !pongOK || final {
					return errors.New("out-of-order verification Ping")
				}
				e.pathMu.Lock()
				valid := e.installable(ctx, lc, old) && (old == nil || !e.stats.CommonFailure.Load())
				// A shadow dial can span a protection or reclamation decision.
				// Recheck before the final Pong authorizes Exit publication.
				if baseline != 0 && entry.PathID != e.path.ActivePathID && e.sendPath.Load() != 0 {
					if e.useLanePlan() {
						plan := e.currentLanePlanLocked()
						valid = valid && plan.ShouldBeOpen(lc.laneID) && !e.stats.CommonFailure.Load()
					} else if entry.StandbyMode == StandbyCold {
						valid = valid && e.warm.requested[entry.PathID] && !e.stats.CommonFailure.Load()
					}
				}
				e.pathMu.Unlock()
				if !valid {
					return errValidation
				}
				if err = lc.sendControlNow(EncodeCtrlPong(seq, stamp)); err != nil {
					return err
				}
				if old != nil {
					final = true
					if finalAuthorized != nil {
						*finalAuthorized = true
					}
					if err = lc.challenge(); err != nil {
						return err
					}
					if err = lc.conn.SetReadDeadline(time.Now().Add(e.cfg.Health.PongTimeout)); err != nil {
						return err
					}
					continue
				}
			default:
				continue
			}
			return nil
		}
	}
}

func (e *Engine) bootstrap(ctx context.Context) error {
	for i := 0; ; i++ {
		for _, entry := range e.entryMgr.Entries() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			err := e.negotiate(ctx, e.lanes[0], entry, nil, true)
			if errors.Is(err, errProbeOnly) {
				for _, id := range e.cfg.layout.ByPath[entry.PathID] {
					if e.cfg.layout.Lanes[id].Role == RoleExpress {
						err = e.negotiate(ctx, e.lanes[id], entry, nil, false)
						break
					}
				}
			}
			if err == nil || errors.Is(err, ErrTopologyMismatch) {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(reconnectBackoffs[min(i, len(reconnectBackoffs)-1)]):
		}
	}
}
