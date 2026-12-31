package directl3

import "time"

// All decisions share pathMu with SET/ACK and slot publication. Only the
// maintainer dials a requested slot; MBB uses the same slot.rolling owner.
type warmupState struct {
	failures             [3][5]time.Time
	requested, failed    [5]bool
	queueSince           [MaxLayoutLanesV13]time.Time
	stableSince          time.Time
	alerted              bool
	review, forced       *laneConn
	checking             *laneConn
	nextCheck, lastProof time.Time
	checks               int

	// DirectL3 v1.3 Phase 2 elastic LanePlan & dynamic Hot Standby state.
	hotPathID       uint8
	wokenHotPathID  uint8
	preSwitchTarget uint8
	probePathID     uint8
	plan            LanePlan
	lastSwitchAt    time.Time
}

func (e *Engine) useLanePlan() bool {
	return e.layered() && (e.cfg.LaneScaling.Enabled || (e.cfg.layout != nil && e.cfg.layout.Version == LayoutVersionV2))
}

func (e *Engine) recomputeLanePlanLocked() LanePlan {
	if !e.layered() || e.cfg.layout == nil || e.entryMgr == nil {
		e.warm.plan = LanePlan{}
		return e.warm.plan
	}
	entries := e.entryMgr.Entries()
	activeID := e.path.ActivePathID

	var scores map[uint8]HotCandidateScore
	if e.pathQuality != nil || e.warm.hotPathID != 0 {
		scores = make(map[uint8]HotCandidateScore, len(entries))
		var refRate float64
		if e.pathQuality != nil {
			for _, entry := range entries {
				if entry.PathID == 0 {
					continue
				}
				if q, ok := e.pathQuality.Snapshot(entry.PathID); ok {
					if q.RefRateBps > refRate {
						refRate = q.RefRateBps
					}
					if q.DeliveryBps > refRate {
						refRate = q.DeliveryBps
					}
				}
			}
		}
		for _, entry := range entries {
			pid := entry.PathID
			if pid == 0 || pid == activeID {
				continue
			}
			var q PathQuality
			if e.pathQuality != nil {
				q, _ = e.pathQuality.Snapshot(pid)
			}
			scores[pid] = HotCandidateScoreFromQuality(q, refRate, pid == e.warm.hotPathID, e.warm.failed[pid])
		}
	}

	hotID := SelectBestHotStandby(entries, activeID, scores)
	e.warm.hotPathID = hotID

	var probing map[uint8]bool
	commonFail := e.stats.CommonFailure.Load()
	noSendPath := e.sendPath.Load() == 0
	for pid := uint8(1); pid <= MaxPathsV13; pid++ {
		if (e.warm.requested[pid] && (!commonFail || noSendPath)) || e.warm.probePathID == pid {
			if probing == nil {
				probing = make(map[uint8]bool)
			}
			probing[pid] = true
		}
	}

	plan := ComputeLanePlan(e.cfg.layout, entries, e.cfg.LaneScaling, activeID, hotID, probing)
	if e.warm.preSwitchTarget != 0 && e.warm.preSwitchTarget != activeID {
		plan.MarkPreSwitchWarmup(e.cfg.layout, e.warm.preSwitchTarget, true)
	}
	e.warm.plan = plan
	return plan
}

func (e *Engine) currentLanePlanLocked() LanePlan {
	if e.warm.plan.ActivePathID != e.path.ActivePathID || e.warm.plan.TotalSteadyDesired == 0 {
		return e.recomputeLanePlanLocked()
	}
	return e.warm.plan
}

func (e *Engine) dialFailure(id uint8, stage string) {
	e.stats.recordStage("", stage, false)
	if !e.layered() {
		return
	}
	now := time.Now()
	if e.pathQuality != nil && id != 0 {
		e.pathQuality.RecordProbeFailure(id, now)
	}
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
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
	if e.pathQuality != nil && id != 0 {
		e.pathQuality.RecordTopologyConflict(id, false)
		e.pathQuality.RecordVerified(id, time.Now())
	}
	if e.stats.CommonFailure.Swap(false) {
		e.broadcastWake()
	}
}

func (e *Engine) requestColdPathLocked(id uint8) bool {
	if id == 0 || id == e.path.ActivePathID || e.warm.failed[id] {
		return false
	}
	if e.dormant.IsDormant() || e.path.Pending != nil || e.waking || e.stats.CommonFailure.Load() {
		return false
	}
	if lc := verifiedOn(e.lanes, id, nil); lc != nil {
		return false
	}
	if !e.warm.requested[id] {
		e.warm.requested[id] = true
		if e.useLanePlan() {
			e.recomputeLanePlanLocked()
		}
		for _, i := range e.cfg.layout.ByPath[id] {
			if !e.lanes[i].isBulk {
				select {
				case e.lanes[i].reconnectCh <- struct{}{}:
				default:
				}
			}
		}
	}
	return true
}

func (e *Engine) requestColdLocked(emergency bool) {
	if e.dormant.IsDormant() || e.path.Pending != nil || e.waking || (!emergency && e.stats.CommonFailure.Load()) {
		return
	}
	for _, entry := range e.entryMgr.Entries() {
		id := entry.PathID
		isCold := entry.StandbyMode == StandbyCold
		if e.useLanePlan() {
			isCold = id != e.path.ActivePathID && id != e.warm.hotPathID
		}
		if !isCold || id == e.path.ActivePathID || e.warm.failed[id] {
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
			if e.useLanePlan() {
				e.recomputeLanePlanLocked()
			}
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
	if e.useLanePlan() && e.warm.hotPathID != 0 && e.warm.hotPathID != e.path.ActivePathID {
		if lc := e.standbyLocked(e.warm.hotPathID, now); lc != nil && lc.slot.health.State() == LaneHealthy {
			if probe {
				e.warm.review = lc
				lc.recheckLocked(now)
			}
			return
		}
		e.requestColdLocked(false)
		return
	}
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
		if c.AdaptivePrimary && e.pathQuality != nil {
			if !e.pathQuality.CanFailback(e.path.ActivePathID, target.pathID, now) {
				return
			}
		}
		e.issueLocked(target)
		return
	}
	if !now.Before(w.nextCheck) {
		w.lastProof = proof
		target.recheckLocked(now)
		w.nextCheck = now.Add(c.FailbackCheckInterval.Duration())
	}
}

// adaptiveWarmupLocked implements DirectL3 v1.3 Phase 1 Grey-Failure candidate
// probing and Adaptive Primary promotion over existing CtrlPathState (0x07) SET/ACK.
// Only runs when EntryFailover.AdaptivePrimary is true.
func (e *Engine) adaptiveWarmupLocked(now time.Time, activeID uint8) (switched bool, activeDegraded bool) {
	if !e.cfg.EntryFailover.AdaptivePrimary || e.pathQuality == nil || activeID == 0 {
		return false, false
	}
	activeQ := e.pathQuality.Evaluate(activeID, now)
	if activeQ.State != PathSuspect && activeQ.State != PathSoftDegraded {
		return false, false
	}
	if e.stats.CommonFailure.Load() {
		return false, true
	}

	entries := e.entryMgr.Entries()
	refRate := activeQ.RefRateBps
	if activeQ.DeliveryBps > refRate {
		refRate = activeQ.DeliveryBps
	}

	candQualities := make([]PathQuality, len(entries))
	for idx, entry := range entries {
		cid := entry.PathID
		if cid == 0 || cid == activeID {
			continue
		}
		cq := e.pathQuality.Evaluate(cid, now)
		candQualities[idx] = cq
		if cq.RefRateBps > refRate {
			refRate = cq.RefRateBps
		}
		if cq.DeliveryBps > refRate {
			refRate = cq.DeliveryBps
		}
	}

	activeCost := PathCost(activeQ, refRate)
	activeRate := effectivePathRate(activeQ)
	activePerLaneRate := activeRate
	if activeLanes := 1 + activeQ.TotalBulk; activeLanes > 1 && activeRate > 0 {
		activePerLaneRate = activeRate / float64(activeLanes)
	}
	freshWin := e.cfg.EntryFailover.StandbyFreshness.Duration()
	probeTTL := max(freshWin, DefaultCapacityProbeCooldown)

	var (
		bestLC             *laneConn
		bestQ              PathQuality
		bestCost           float64
		foundBetterStandby bool
		coldDialing        bool
	)

	// Sequentially probe Hot Standby and Cold Standbys without getting stuck on
	// a degraded Hot Standby: any standby that is unavailable, degraded, or fails
	// Level 3 capacity probing advances probing to the next standby.
	for idx, entry := range entries {
		cid := entry.PathID
		if cid == 0 || cid == activeID || e.warm.failed[cid] {
			continue
		}
		cq := candQualities[idx]
		if cq.TopologyConflict {
			continue
		}
		clc := e.standbyLocked(cid, now)
		if clc == nil {
			if e.useLanePlan() && cid == e.warm.hotPathID {
				if expID, ok := e.cfg.layout.PathExpressSlotID(cid); ok && expID < len(e.lanes) {
					if e.lanes[expID].active.Load() == nil && !e.lanes[expID].rolling.Load() {
						select {
						case e.lanes[expID].reconnectCh <- struct{}{}:
						default:
						}
					}
				}
				coldDialing = true
				continue
			}
			isCold := entry.StandbyMode == StandbyCold
			if e.useLanePlan() {
				isCold = cid != e.warm.hotPathID
			}
			if isCold && !coldDialing && !foundBetterStandby {
				if e.requestColdPathLocked(cid) || e.warm.requested[cid] {
					coldDialing = true
				}
			}
			continue
		}

		// Candidate has a live verified lane; refresh directed Pong proof if stale.
		lastProof, misses := clc.proof()
		if misses > 0 {
			continue
		}
		if freshWin > 0 && (lastProof.IsZero() || now.Sub(lastProof) > freshWin) {
			clc.recheckLocked(now)
		}

		if (cq.State == PathHealthy || cq.State == PathUnknown) && clc.slot.health.State() == LaneHealthy && cq.ConsecutiveProbeFails == 0 {
			// When FeatureCapacityProbe is negotiated, validate candidate
			// downlink capacity via a bounded 16 KiB control-plane probe before
			// promoting, so Ping-alive yet bandwidth-starved relays are rejected.
			laneHasProbe := (clc.negotiatedFeatures.Load() & FeatureCapacityProbe) != 0
			sessionHasProbe := (e.negotiatedFeatures.Load() & FeatureCapacityProbe) != 0
			if !laneHasProbe && sessionHasProbe && now.Sub(clc.createdAt) < 2*time.Second {
				// Wait briefly for post-publish CtrlFeatures(Ack) on this freshly
				// opened candidate lane before bypassing Level 3 probing.
				coldDialing = true
				continue
			}
			if laneHasProbe {
				outcome, fresh, anyRunning, thisRunning := e.capacityProbeStateLocked(cid, now, probeTTL)
				if !fresh {
					if !anyRunning {
						if e.startCapacityProbeLocked(clc, ProbeDirDownlink, DefaultProbeFirstRoundBytes, activePerLaneRate) {
							coldDialing = true
						}
					} else if thisRunning {
						coldDialing = true
					}
					continue
				}
				if !outcome.passed {
					continue
				}
			}

			candCost := PathCost(cq, refRate)
			if bestLC == nil || candCost < bestCost {
				bestLC = clc
				bestQ = cq
				bestCost = candCost
			}
			// If this standby is already meaningfully healthier than active, no need
			// to warm additional cold standbys unless it later fails verification.
			if candCost <= activeCost*0.85 || (activeRate > 0 && effectivePathRate(cq) >= 1.5*activeRate) {
				foundBetterStandby = true
			}
		}
		// Candidate is degraded or not meaningfully better: keep scanning so
		// subsequent Cold Standbys get warmed and probed sequentially!
	}

	if activeQ.State == PathSoftDegraded && bestLC != nil {
		lastProof, _ := bestLC.proof()
		if freshWin <= 0 || now.Sub(lastProof) <= freshWin {
			if promote, _ := e.pathQuality.ShouldPromote(activeQ, bestQ, refRate, now); promote {
				e.issueLocked(bestLC)
				return true, true
			}
		}
	}

	return false, true
}

func (e *Engine) warmupTick(now time.Time, missedPath uint8) {
	if e.cfg.EntryFailover.AdaptivePrimary && e.pathQuality != nil {
		e.maybeRecordPathQualitySamples(now)
	}
	e.throughputMu.Lock()
	kbps := e.lastKBps
	sampled := e.sampled
	e.throughputMu.Unlock()
	var reclaimClose []*laneConn
	var wakeForPlan bool
	defer func() {
		if len(reclaimClose) > 0 {
			e.refreshClientActiveLaneCount()
			for _, old := range reclaimClose {
				go func(c *laneConn, lid uint8) {
					_ = c.sendControlNow(EncodeCtrlDrain(lid))
					c.Close()
				}(old, uint8(old.laneID))
			}
		}
		if wakeForPlan {
			e.broadcastWake()
		}
	}()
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
	adaptiveSwitched, adaptiveDegraded := e.adaptiveWarmupLocked(now, id)
	if adaptiveSwitched {
		w.stableSince = time.Time{}
		return
	}
	stable := !adaptiveDegraded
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
	if e.useLanePlan() {
		prevHot := w.hotPathID
		// Once active path is healthy & stable for RecoveryStableWindow, clear
		// stale cold probe requests and transient failure marks.
		if stable && !alert && queued < 2 && w.review == nil && !e.stats.CommonFailure.Load() {
			if w.stableSince.IsZero() {
				w.stableSince = now
			} else if now.Sub(w.stableSince) >= c.RecoveryStableWindow.Duration() {
				w.requested, w.failed = [5]bool{}, [5]bool{}
			}
		} else {
			w.stableSince = time.Time{}
		}
		plan := e.recomputeLanePlanLocked()
		if plan.HotPathID != 0 && (plan.HotPathID != prevHot || plan.HotPathID != w.wokenHotPathID) {
			w.wokenHotPathID = plan.HotPathID
			wakeForPlan = true
		}
		reclaimGrace := min(300*time.Millisecond, e.cfg.DrainIdle.Duration())
		activeHasExpress := verifiedOn(e.lanes, id, nil) != nil
		graceElapsed := w.lastSwitchAt.IsZero() || now.Sub(w.lastSwitchAt) >= reclaimGrace
		if activeHasExpress && graceElapsed {
			newHotReady := plan.HotPathID == 0 || verifiedOn(e.lanes, plan.HotPathID, nil) != nil
			for _, s := range e.lanes {
				lc := s.active.Load()
				if lc == nil || lc.draining.Load() || s.rolling.Load() || plan.ShouldBeOpen(s.id) {
					continue
				}
				if e.isSlotProbing(s.id) {
					continue
				}
				// While a newly elected Hot Standby is still dialing, briefly keep an
				// old healthy Hot Express unless it is failed/degraded or from a
				// superseded Bulk slot.
				if !s.isBulk && lc.pathID != id && !newHotReady && !w.failed[lc.pathID] {
					if e.pathQuality == nil {
						continue
					}
					if q, ok := e.pathQuality.Snapshot(lc.pathID); !ok || (q.State == PathHealthy && q.ConsecutiveProbeFails == 0) {
						continue
					}
				}
				s.txFragMu.Lock()
				draining := s.txFragConn == lc
				s.txFragMu.Unlock()
				if !draining && s.queue.Load().pending.Load() == 0 {
					s.disconnectLocked(lc)
					lc.draining.Store(true)
					reclaimClose = append(reclaimClose, lc)
				}
			}
		}
		return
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
