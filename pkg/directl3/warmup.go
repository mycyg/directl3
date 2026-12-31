package directl3

import "time"

// All decisions share pathMu with SET/ACK and slot publication. Only the
// maintainer dials a requested slot; MBB uses the same slot.rolling owner.
type warmupState struct {
	failures             [3][5]time.Time
	requested, failed    [5]bool
	queueSince           [16]time.Time
	stableSince          time.Time
	alerted              bool
	review, forced       *laneConn
	checking             *laneConn
	nextCheck, lastProof time.Time
	checks               int
}

func (e *Engine) dialFailure(id uint8, stage string) {
	e.stats.recordStage("", stage, false)
	if !e.layered() {
		return
	}
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	now := time.Now()
	// A failure to establish TCP is distinct from a peer rejecting
	// authentication after a successful handshake.
	group := 0
	switch stage {
	case StageTLSHandshake, StagePeerAuth:
		group = 1
	case StageLaneWrite, StageCapability, StageDirectedPong:
		group = 2
	}
	e.warm.failures[group][id] = now
	if e.correlatedLocked(now) {
		for _, s := range e.lanes {
			if s.usable() != nil && s.health.State() == LaneHealthy {
				e.stats.CommonFailure.Store(true)
				return
			}
		}
	}
}

// Each cell holds only the last failure of one path at that stage.
func (e *Engine) correlatedLocked(now time.Time) bool {
	for _, group := range e.warm.failures {
		count := 0
		for _, at := range group {
			if !at.IsZero() && now.Sub(at) <= e.cfg.EntryFailover.CommonFailureWindow.Duration() {
				count++
			}
		}
		if count >= 2 {
			return true
		}
	}
	return false
}

func (e *Engine) verifiedLocked(id uint8) {
	clear(e.warm.failures[:])
	e.warm.failed[id] = false
	if e.stats.CommonFailure.Swap(false) {
		e.broadcastWake()
	}
}

func (e *Engine) requestColdLocked(emergency bool) {
	if e.dormant.IsDormant() || e.path.Pending != nil || e.waking || (!emergency && e.stats.CommonFailure.Load()) {
		return
	}
	for _, entry := range e.entryMgr.Entries() {
		id := entry.PathID
		if entry.StandbyMode != StandbyCold || id == e.path.ActivePathID || e.warm.failed[id] {
			continue
		}
		if lc := verifiedOn(e.lanes, id, nil); lc != nil {
			if lc.slot.health.State() == LaneHealthy {
				return
			}
			continue
		}
		if !e.warm.requested[id] {
			e.warm.requested[id] = true
			for _, i := range e.cfg.layout.ByPath[id] {
				if !e.lanes[i].isBulk {
					select {
					case e.lanes[i].reconnectCh <- struct{}{}:
					default:
					}
				}
			}
		}
		return
	}
}

func (lc *laneConn) proof() (time.Time, int) {
	h := lc.slot.health
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastRTTAt, h.missedPongs
}

func (lc *laneConn) recheckLocked(now time.Time) {
	s := lc.slot
	if !lc.probeWriting {
		if seq, _, ok := s.health.TriggerProbe(now); ok {
			s.probe(lc, seq)
		}
	}
}

// A missed Express probe does not invalidate a fresh Bulk on the same path.
func (e *Engine) standbyLocked(id uint8, now time.Time) *laneConn {
	var best *laneConn
	for _, i := range e.cfg.layout.ByPath[id] {
		lc := e.lanes[i].usable()
		if lc == nil {
			continue
		}
		at, missed := lc.proof()
		if missed != 0 {
			continue
		}
		healthy := lc.slot.health.State() == LaneHealthy
		if healthy && lc != e.warm.review && now.Sub(at) <= e.cfg.EntryFailover.StandbyFreshness.Duration() {
			return lc
		}
		if best == nil || healthy {
			best = lc
		}
	}
	return best
}

// skip is the current path for manual switches and zero for recovery.
// A stale target must prove reachability before issuing a generation.
func (e *Engine) selectPathLocked(now time.Time, skip uint8) EntryConfig {
	for _, entry := range e.entryMgr.Entries() {
		if entry.PathID == skip {
			continue
		}
		var lc *laneConn
		if entry.PathID == e.path.ActivePathID {
			lc = verifiedOn(e.lanes, entry.PathID, nil)
		} else {
			lc = e.standbyLocked(entry.PathID, now)
		}
		if lc == nil {
			continue
		}
		last, _ := lc.proof()
		if lc.pathID != e.path.ActivePathID && (lc == e.warm.review || now.Sub(last) > e.cfg.EntryFailover.StandbyFreshness.Duration()) {
			if skip != 0 {
				e.warm.forced = lc
			}
			lc.recheckLocked(now)
			return entry
		}
		e.issueLocked(lc)
		return entry
	}
	if skip == 0 {
		e.requestColdLocked(true)
	}
	return EntryConfig{}
}

func (e *Engine) reviewHotLocked(now time.Time, probe bool) {
	for _, entry := range e.entryMgr.Entries() {
		if entry.StandbyMode != StandbyHot || entry.PathID == e.path.ActivePathID {
			continue
		}
		if lc := e.standbyLocked(entry.PathID, now); lc != nil && lc.slot.health.State() == LaneHealthy {
			if probe {
				e.warm.review = lc
				lc.recheckLocked(now)
			}
			return
		}
	}
	e.requestColdLocked(false)
}

func (e *Engine) checkFailbackLocked(now time.Time, kbps float64) {
	w, c := &e.warm, e.cfg.EntryFailover
	var target *laneConn
	for _, entry := range e.entryMgr.Entries() {
		if entry.PathID == e.path.ActivePathID {
			break
		}
		// Probe the same healthy lane across checks, even if its previous
		// proof ages out before the next check. Freshness gates SET below.
		for _, i := range e.cfg.layout.ByPath[entry.PathID] {
			if lc := e.lanes[i].usable(); lc != nil && lc.slot.health.State() == LaneHealthy {
				target = lc
				break
			}
		}
		if target != nil {
			break
		}
	}
	if target != w.checking {
		w.checking = target
		w.checks = 0
		w.nextCheck = time.Time{}
		w.lastProof = time.Time{}
	}
	if target == nil {
		return
	}
	proof, _ := target.proof()
	if proof.After(w.lastProof) && !w.lastProof.IsZero() {
		w.checks++
		w.lastProof = time.Time{}
	}
	if w.checks >= c.FailbackHealthyChecks && now.Sub(proof) <= c.StandbyFreshness.Duration() && kbps <= c.FailbackIdleKBps && now.Sub(time.Unix(0, e.lastHandshake.Load())) >= c.HandshakeQuietWindow.Duration() {
		e.issueLocked(target)
		return
	}
	if !now.Before(w.nextCheck) {
		w.lastProof = proof
		target.recheckLocked(now)
		w.nextCheck = now.Add(c.FailbackCheckInterval.Duration())
	}
}

func (e *Engine) warmupTick(now time.Time, missedPath uint8) {
	e.throughputMu.Lock()
	kbps := e.lastKBps
	sampled := e.sampled
	e.throughputMu.Unlock()
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	w, c := &e.warm, e.cfg.EntryFailover
	id := e.path.ActivePathID
	// If only planned rolls failed, there may be no missing lane whose
	// repair could release protection. Age out the evidence in that case.
	if e.stats.CommonFailure.Load() && !e.correlatedLocked(now) {
		e.stats.CommonFailure.Store(false)
		e.broadcastWake()
	}
	if e.dormant.IsDormant() || e.path.Pending != nil || e.sendPath.Load() == 0 {
		w.stableSince = time.Time{}
		clear(w.queueSince[:])
		w.alerted = false
		w.checking = nil
		if e.sendPath.Load() == 0 && e.path.Pending == nil {
			e.notifyPath()
		}
		return
	}
	if lc := w.forced; lc != nil {
		_, misses := lc.proof()
		if lc.slot.usable() != lc || misses > 0 {
			w.forced = nil
		} else {
			lc.recheckLocked(now)
			return
		}
	}
	stable := true
	queued, sustained := 0, 0
	missed := missedPath == id
	for _, i := range e.cfg.layout.ByPath[id] {
		s := e.lanes[i]
		lc := s.usable()
		if lc == nil || s.health.State() != LaneHealthy {
			stable = false
		}
		if lc != nil {
			_, n := lc.proof()
			missed = missed || n > 0
		}
		if lc == nil || s.health.SojournP95Ms() <= float64(c.WarmupQueueThreshold)/float64(time.Millisecond) {
			w.queueSince[i] = time.Time{}
			continue
		}
		queued++
		if w.queueSince[i].IsZero() {
			w.queueSince[i] = now
		} else if now.Sub(w.queueSince[i]) >= c.WarmupQueueWindow.Duration() {
			sustained++
		}
	}
	alert := missed || sustained >= 2
	if lc := w.review; lc != nil {
		_, n := lc.proof()
		if lc.slot.usable() != lc || n > 0 {
			w.review = nil
			e.requestColdLocked(false)
		} else if !e.stats.CommonFailure.Load() {
			lc.recheckLocked(now)
		}
	}
	if !e.stats.CommonFailure.Load() && alert && w.review == nil {
		e.reviewHotLocked(now, !w.alerted || missedPath == id)
	}
	w.alerted = alert && !e.stats.CommonFailure.Load()
	if sampled && !e.stats.CommonFailure.Load() {
		e.checkFailbackLocked(now, kbps)
	}
	if e.entryFor(id).StandbyMode != StandbyPrimary || !stable || alert || queued >= 2 || w.review != nil || e.stats.CommonFailure.Load() {
		w.stableSince = time.Time{}
		return
	}
	if w.stableSince.IsZero() {
		w.stableSince = now
	}
	if now.Sub(w.stableSince) < c.RecoveryStableWindow.Duration() {
		return
	}
	w.requested, w.failed = [5]bool{}, [5]bool{}
	for _, s := range e.lanes {
		lc := s.active.Load()
		if lc == nil || lc.pathID == id || lc.draining.Load() || s.rolling.Load() {
			continue
		}
		// Keep the hot Express. Its takeover-only Bulk can retire along
		// with the cold sockets once all in-flight fragments have drained.
		if !s.isBulk && e.entryFor(lc.pathID).StandbyMode != StandbyCold {
			continue
		}
		s.txFragMu.Lock()
		draining := s.txFragConn == lc
		s.txFragMu.Unlock()
		if !draining && s.queue.Load().pending.Load() == 0 {
			s.disconnectLocked(lc)
			lc.draining.Store(true)
			go lc.Close()
		}
	}
	e.refreshClientActiveLaneCount()
}
