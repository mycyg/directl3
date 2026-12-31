package directl3

import (
	"context"
	"math"
	"time"
)

const (
	// Phase2FeatureBits advertises all DirectL3 v1.3 Phase 2 negotiated
	// control-plane capabilities (strictly post-publish via CtrlFeatures 0x08).
	Phase2FeatureBits uint32 = FeaturePathTelemetry | FeatureCapacityProbe | FeatureLaneAdvisory

	DefaultPathTelemetryInterval      = 2 * time.Second
	DefaultPathTelemetryTransitionMin = 250 * time.Millisecond
	DefaultCapacityProbeTimeout         = 4 * time.Second
	DefaultCapacityProbeMinPassBps      = 512_000.0   // 64 KB/s floor (rejects Relay-B ~27 KB/s starvation)
	DefaultCapacityProbeSlowStartCapBps = 1_000_000.0 // 16 KiB probe on ~85ms WAN is initcwnd slow-start bounded
	DefaultCapacityProbeCooldown        = 15 * time.Second
)

var probeZeroPayload [MaxProbeChunkSize]byte

type clientCapacityProbe struct {
	probeID        uint32
	pathID         uint8
	laneID         int
	connInstanceID uint64
	direction      uint8
	targetBytes    uint32
	chunkSize      uint16
	startedAt      time.Time
	firstDataAt    time.Time
	lastDataAt     time.Time
	bytesRecv      uint32
	finalDataSeen  bool
	resCh          chan CtrlPathProbeResMsg
}

type capacityProbeOutcome struct {
	at           time.Time
	passed       bool
	deliveryBps  float64
	retransRatio float64
}

type serverUplinkProbe struct {
	probeID        uint32
	pathID         uint8
	connInstanceID uint64
	targetBytes    uint32
	startedAt      time.Time
	firstDataAt    time.Time
	lastDataAt     time.Time
	bytesRecv      uint32
	doneCh         chan struct{}
}

// --- Post-Publish CtrlFeatures (0x08) Negotiation ---

func (e *Engine) sendFeaturesOffer(ctx context.Context, lc *laneConn) {
	if lc == nil || lc.connectIPMode || e.legacy.Load() || lc.closed.Load() || lc.draining.Load() {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}
	raw, err := EncodeCtrlFeatures(CtrlFeaturesMsg{
		Version:     FeaturesVersionV1,
		Kind:        FeaturesOffer,
		FeatureBits: Phase2FeatureBits,
	})
	if err != nil {
		return
	}
	_ = lc.sendControlNow(raw)
}

func (e *Engine) handleServerFeatures(pc *PeerContext, lc *laneConn, slot *laneSlot, payload []byte) {
	if lc == nil || lc.connectIPMode {
		return
	}
	msg, err := DecodeCtrlFeatures(payload)
	if err != nil || msg.Kind != FeaturesOffer {
		return
	}
	agreed := msg.FeatureBits & Phase2FeatureBits

	pc.sessionMu.Lock()
	ok := !pc.IsRevoked() && pc.dedup.AcceptsSession(lc.sessionID) && slot.current(lc)
	if ok {
		lc.negotiatedFeatures.Store(agreed)
		pc.negotiatedFeatures.Store(agreed)
	}
	pc.sessionMu.Unlock()
	if !ok {
		return
	}

	ack, err := EncodeCtrlFeatures(CtrlFeaturesMsg{
		Version:     FeaturesVersionV1,
		Kind:        FeaturesAck,
		FeatureBits: agreed,
	})
	if err != nil {
		return
	}
	// Reply asynchronously so serverReadLoop never stalls on unbuffered pipes.
	go func() {
		_ = lc.sendControlNow(ack)
	}()
}

func (e *Engine) handleClientFeatures(lc *laneConn, slot *laneSlot, payload []byte) {
	if lc == nil || lc.connectIPMode || e.legacy.Load() {
		return
	}
	msg, err := DecodeCtrlFeatures(payload)
	if err != nil || msg.Kind != FeaturesAck {
		return
	}
	agreed := msg.FeatureBits & Phase2FeatureBits

	slot.mu.Lock()
	if slot.current(lc) && lc.sessionID == e.SessionID() {
		lc.negotiatedFeatures.Store(agreed)
		e.negotiatedFeatures.Store(agreed)
	}
	slot.mu.Unlock()
}

// --- Bidirectional CtrlPathTelemetry (0x09) ---

func (pc *PeerContext) maybeSendPathTelemetry(now time.Time) {
	if pc == nil || pc.connectIP || pc.dormant.Load() || pc.IsRevoked() {
		return
	}
	if (pc.negotiatedFeatures.Load() & FeaturePathTelemetry) == 0 {
		return
	}

	var (
		targetLC         *laneConn
		activePath       uint8
		gen              uint32
		retransPm        uint16
		delivKbps        uint32
		goodputKbps      uint32
		queueP95Ms       uint16
		stalledLanes     uint8
		healthyBulk      uint8
		anyNonAppLimited bool
		anyActivity      bool
		softDegraded     bool
	)

	curTxBytes := pc.stats.TxBytes.Load()
	prevTxBytes := pc.lastTelemetryTxBytes.Load()

	pc.sessionMu.Lock()
	layout := pc.layoutLocked()
	if !pc.layered || layout == nil || pc.path.ActivePathID == 0 || pc.path.CommittedGen == 0 {
		pc.sessionMu.Unlock()
		return
	}
	activePath = pc.path.ActivePathID
	gen = pc.path.CommittedGen

	var (
		dSegs, dRetrans uint64
		retransHintSum  float64
		retransHintCnt  int
		delivBps        float64
		goodputBps      float64
		maxQueueMs      float64
		stalled         int
		healthyB        int
		totalBulk       int
		fallbackLC      *laneConn
	)

	type laneSamplePair struct {
		lc     *laneConn
		sample TCPSample
	}
	var sampledConns []laneSamplePair

	for _, id := range layout.ByPath[activePath] {
		if int(id) >= len(pc.lanes) {
			continue
		}
		s := pc.lanes[id]
		isBulk := s.bulkRole(activePath)
		if isBulk {
			totalBulk++
		}
		lc := s.active.Load()
		if lc == nil || lc.draining.Load() || lc.closed.Load() {
			continue
		}
		if lc.Verified() && s.health.State() != LaneBlackholed && (lc.negotiatedFeatures.Load()&FeaturePathTelemetry) != 0 {
			if !isBulk && targetLC == nil {
				targetLC = lc
			} else if fallbackLC == nil {
				fallbackLC = lc
			}
		}

		hSnap := s.health.Snapshot()
		if hSnap.SojournP95Ms > maxQueueMs {
			maxQueueMs = hSnap.SojournP95Ms
		}
		if s.queue.Load().pending.Load() > 0 {
			anyActivity = true
		}

		laneStalled := false
		if inFlight, age := lc.currentWriteAge(now); inFlight {
			anyActivity = true
			if age >= max(200*time.Millisecond, 2*hSnap.RTT) {
				laneStalled = true
			}
		}
		if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
			// Peek without consuming so sub-2s ticks never discard segment deltas
			// before a telemetry frame is actually emitted.
			segs, ret := lc.peekPathRetransDelta(m.Sample)
			sampledConns = append(sampledConns, laneSamplePair{lc: lc, sample: m.Sample})
			dSegs += segs
			dRetrans += ret
			if m.RetransRatio > 0 {
				retransHintSum += m.RetransRatio
				retransHintCnt++
			}
			rate := m.EffectiveRateBps
			if rate <= 0 {
				rate = m.DeliveryRateBps
			}
			delivBps += rate
			goodputBps += m.AckRateBps
			if qMs := float64(m.KernelQueueDelay) / float64(time.Millisecond); qMs > maxQueueMs {
				maxQueueMs = qMs
			}
			if m.Stalled {
				laneStalled = true
			}
			if !m.AppLimited {
				anyNonAppLimited = true
				if rate > 0 {
					anyActivity = true
				}
			}
			if m.TxOutstanding || m.AckRateBps > 0 {
				anyActivity = true
			}
		}
		if laneStalled {
			stalled++
		}
		if isBulk && lc.Verified() && hSnap.State == LaneHealthy && !laneStalled {
			healthyB++
		}
	}
	pc.sessionMu.Unlock()

	if targetLC == nil {
		targetLC = fallbackLC
	}
	if targetLC == nil {
		return
	}

	if curTxBytes > prevTxBytes {
		anyActivity = true
	}

	var retransRatio float64
	if dSegs > 0 {
		retransRatio = clampFloat(float64(dRetrans)/float64(dSegs), 0, 1)
	} else if retransHintCnt > 0 {
		retransRatio = clampFloat(retransHintSum/float64(retransHintCnt), 0, 1)
	}
	retransPm = uint16(math.Round(retransRatio * 1000.0))
	if retransPm > 1000 {
		retransPm = 1000
	}
	if delivBps > 0 {
		k := delivBps / 1000.0
		if k > float64(math.MaxUint32) {
			delivKbps = math.MaxUint32
		} else {
			delivKbps = uint32(k)
		}
	}
	if goodputBps > 0 {
		k := goodputBps / 1000.0
		if k > float64(math.MaxUint32) {
			goodputKbps = math.MaxUint32
		} else {
			goodputKbps = uint32(k)
		}
	}
	if maxQueueMs > 0 {
		if maxQueueMs > float64(math.MaxUint16) {
			queueP95Ms = math.MaxUint16
		} else {
			queueP95Ms = uint16(math.Round(maxQueueMs))
		}
	}
	if stalled > MaxLanesPerPath {
		stalled = MaxLanesPerPath
	}
	stalledLanes = uint8(stalled)
	if healthyB > MaxLanesPerPath-1 {
		healthyB = MaxLanesPerPath - 1
	}
	healthyBulk = uint8(healthyB)

	if retransPm >= 10 || stalledLanes > 0 || queueP95Ms >= 50 {
		anyActivity = true
	}
	softDegraded = retransPm >= 20 ||
		(totalBulk > 0 && stalled*2 >= totalBulk) ||
		queueP95Ms >= 120

	prevSoft := pc.lastTelemetrySoft.Load()
	transition := softDegraded != prevSoft
	if !anyActivity && !transition {
		return
	}

	minInterval := DefaultPathTelemetryInterval
	if transition {
		minInterval = DefaultPathTelemetryTransitionMin
	}
	lastNs := pc.lastTelemetryAt.Load()
	elapsed := DefaultPathTelemetryInterval
	if lastNs != 0 {
		elapsed = now.Sub(time.Unix(0, lastNs))
		if elapsed < minInterval {
			return
		}
	}
	if !pc.lastTelemetryAt.CompareAndSwap(lastNs, now.UnixNano()) {
		return
	}
	// Advance per-lane baseline segment counters now that emission is committed.
	for _, sp := range sampledConns {
		sp.lc.consumePathRetransDelta(sp.sample)
	}
	pc.lastTelemetrySoft.Store(softDegraded)
	pc.lastTelemetryTxBytes.Store(curTxBytes)

	winMs := uint16(min(math.MaxUint16, max(1, int(elapsed/time.Millisecond))))
	var flags uint16
	if !anyNonAppLimited {
		flags |= TelemetryFlagAppLimited
	}
	if softDegraded {
		flags |= TelemetryFlagSoftDegraded
	}

	msg := CtrlPathTelemetryMsg{
		PathID:          activePath,
		Generation:      gen,
		SampleSeq:       pc.telemetrySeq.Add(1),
		WindowMs:        winMs,
		Flags:           flags,
		RetransPermille: retransPm,
		DeliveryKbps:    delivKbps,
		GoodputKbps:     goodputKbps,
		QueueP95Ms:      queueP95Ms,
		StalledLanes:    stalledLanes,
		HealthyBulk:     healthyBulk,
	}
	raw, err := EncodeCtrlPathTelemetry(msg)
	if err != nil {
		return
	}
	pc.engine.stats.TelemetryFramesSent.Add(1)
	go func() {
		_ = targetLC.sendControlNow(raw)
	}()
}

func (e *Engine) handleClientPathTelemetry(lc *laneConn, payload []byte, now time.Time) {
	if lc == nil || lc.connectIPMode {
		return
	}
	msg, err := DecodeCtrlPathTelemetry(payload)
	if err != nil {
		return
	}

	e.pathMu.Lock()
	valid := e.layered() &&
		lc.sessionID == e.SessionID() &&
		lc.pathID == msg.PathID &&
		msg.PathID == e.path.ActivePathID &&
		msg.Generation == e.path.CommittedGen
	if valid && msg.SampleSeq != 0 {
		if msg.SampleSeq <= e.lastTelemetrySeq[msg.PathID] {
			valid = false
		} else {
			e.lastTelemetrySeq[msg.PathID] = msg.SampleSeq
		}
	}
	e.pathMu.Unlock()
	if !valid {
		return
	}

	e.stats.TelemetryFramesRecv.Add(1)
	if e.pathQuality != nil {
		e.pathQuality.RecordDownlinkTelemetry(msg, now)
	}
}

// --- Bounded Authenticated Capacity Probing (CtrlPathProbe* 0x0C-0x0E) ---

// capacityProbeStateLocked inspects cached probe outcome and running state.
// Safe to call while holding e.pathMu (lock order: pathMu -> probeMu).
func (e *Engine) capacityProbeStateLocked(pathID uint8, now time.Time, ttl time.Duration) (outcome capacityProbeOutcome, fresh bool, anyRunning bool, thisRunning bool) {
	if ttl <= 0 {
		ttl = DefaultCapacityProbeCooldown
	}
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	if e.activeProbe != nil {
		anyRunning = true
		if e.activeProbe.pathID == pathID {
			thisRunning = true
		}
	}
	if int(pathID) < len(e.probeHistory) {
		outcome = e.probeHistory[pathID]
		fresh = !outcome.at.IsZero() && now.Sub(outcome.at) <= ttl
	}
	return outcome, fresh, anyRunning, thisRunning
}

// isSlotProbing reports whether slotID currently owns an active Level 3 probe.
// Safe to call while holding e.pathMu (lock order: pathMu -> probeMu).
func (e *Engine) isSlotProbing(slotID int) bool {
	e.probeMu.Lock()
	running := e.activeProbe != nil && e.activeProbe.laneID == slotID
	e.probeMu.Unlock()
	return running
}

// cancelActiveProbe clears any in-flight capacity probe state on session renewal.
// Safe to call while holding e.pathMu (lock order: pathMu -> probeMu).
func (e *Engine) cancelActiveProbe() {
	e.probeMu.Lock()
	if e.activeProbe != nil {
		select {
		case e.activeProbe.resCh <- CtrlPathProbeResMsg{
			ProbeID: e.activeProbe.probeID,
			PathID:  e.activeProbe.pathID,
			Status:  ProbeStatusTimeout,
		}:
		default:
		}
		e.activeProbe = nil
	}
	clear(e.probeHistory[:])
	e.probeMu.Unlock()
}

// startCapacityProbeLocked initiates at most 1 concurrent authenticated Level 3
// capacity probe on verified candidate lane lc. Caller MUST hold e.pathMu.
func (e *Engine) startCapacityProbeLocked(lc *laneConn, direction uint8, targetBytes uint32, activeRateBps float64) bool {
	if lc == nil || lc.connectIPMode || lc.closed.Load() || lc.draining.Load() || !lc.Verified() {
		return false
	}
	if lc.pathID < 1 || lc.pathID > MaxPathsV13 || (lc.negotiatedFeatures.Load()&FeatureCapacityProbe) == 0 {
		return false
	}
	e.runCtxMu.RLock()
	ctx := e.runCtx
	e.runCtxMu.RUnlock()
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	if targetBytes == 0 {
		targetBytes = DefaultProbeFirstRoundBytes
	}
	if targetBytes > MaxProbeTargetBytes {
		targetBytes = MaxProbeTargetBytes
	}

	e.probeMu.Lock()
	if e.activeProbe != nil {
		e.probeMu.Unlock()
		return false
	}
	probeID := e.nextProbeID.Add(1)
	if probeID == 0 {
		probeID = e.nextProbeID.Add(1)
	}
	p := &clientCapacityProbe{
		probeID:        probeID,
		pathID:         lc.pathID,
		laneID:         lc.laneID,
		connInstanceID: lc.connInstanceID,
		direction:      direction,
		targetBytes:    targetBytes,
		chunkSize:      MaxProbeChunkSize,
		startedAt:      time.Now(),
		resCh:          make(chan CtrlPathProbeResMsg, 1),
	}
	e.activeProbe = p
	e.probeMu.Unlock()

	e.warm.probePathID = lc.pathID
	e.stats.CapacityProbesRun.Add(1)

	go e.runClientCapacityProbe(ctx, lc, p, activeRateBps)
	return true
}

func (e *Engine) runClientCapacityProbe(ctx context.Context, lc *laneConn, p *clientCapacityProbe, activeRateBps float64) {
	reqBytes, err := EncodeCtrlPathProbeReq(CtrlPathProbeReqMsg{
		ProbeID:     p.probeID,
		PathID:      p.pathID,
		Direction:   p.direction,
		TargetBytes: p.targetBytes,
		ChunkSize:   p.chunkSize,
	})

	var (
		res       CtrlPathProbeResMsg
		gotRes    bool
		sendFailed bool
	)

	if err != nil || lc.sendControlNow(reqBytes) != nil {
		sendFailed = true
	} else if p.direction == ProbeDirUplink {
		if !e.streamProbeDataChunks(ctx, lc, p.probeID, p.pathID, p.targetBytes, p.chunkSize, DefaultCapacityProbeTimeout) {
			sendFailed = true
		}
	}

	if !sendFailed {
		timer := time.NewTimer(DefaultCapacityProbeTimeout)
		select {
		case <-ctx.Done():
			timer.Stop()
		case res = <-p.resCh:
			timer.Stop()
			gotRes = true
		case <-timer.C:
		}
	}

	now := time.Now()
	e.probeMu.Lock()
	bytesRecv := p.bytesRecv
	firstAt := p.firstDataAt
	lastAt := p.lastDataAt
	startedAt := p.startedAt
	if e.activeProbe == p {
		e.activeProbe = nil
	}
	e.probeMu.Unlock()

	if ctx != nil && ctx.Err() != nil {
		e.pathMu.Lock()
		if e.warm.probePathID == p.pathID {
			e.warm.probePathID = 0
		}
		e.pathMu.Unlock()
		return
	}

	var (
		passed       bool
		probeBps     float64
		retransRatio float64
	)

	if gotRes && res.Status == ProbeStatusOK {
		retransRatio = clampFloat(float64(res.RetransPermille)/1000.0, 0, 1)
		serverBps := float64(res.DeliveryKbps) * 1000.0

		var actualBytes uint32
		var measuredBps float64
		if p.direction == ProbeDirDownlink {
			actualBytes = bytesRecv
			if actualBytes > 0 {
				transferElapsed := lastAt.Sub(firstAt)
				totalElapsed := lastAt.Sub(startedAt)
				if totalElapsed <= 0 {
					totalElapsed = now.Sub(startedAt)
				}
				rtt := lc.slot.health.RTT()
				if rtt <= 0 && res.MinRTTUs > 0 {
					rtt = time.Duration(res.MinRTTUs) * time.Microsecond
				}
				adjustedTotal := totalElapsed
				if rtt > 0 && adjustedTotal > rtt {
					adjustedTotal -= rtt
				}
				elapsed := transferElapsed
				if adjustedTotal > elapsed {
					elapsed = adjustedTotal
				}
				if elapsed < time.Millisecond {
					elapsed = time.Millisecond
				}
				measuredBps = float64(actualBytes) * 8.0 / elapsed.Seconds()
			}
			probeBps = measuredBps
			if serverBps > 0 && (probeBps <= 0 || serverBps < probeBps) {
				probeBps = serverBps
			}
		} else {
			actualBytes = res.BytesReceived
			if actualBytes > 0 {
				elapsed := time.Duration(max(uint32(1), res.ElapsedMs)) * time.Millisecond
				measuredBps = float64(actualBytes) * 8.0 / elapsed.Seconds()
			}
			probeBps = measuredBps
			if serverBps > 0 && (probeBps <= 0 || serverBps < probeBps) {
				probeBps = serverBps
			}
			if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
				if m.RetransRatio > retransRatio {
					retransRatio = m.RetransRatio
				}
				if m.DeliveryRateBps > 0 && (probeBps <= 0 || m.DeliveryRateBps < probeBps) {
					probeBps = m.DeliveryRateBps
				}
			}
		}

		// Also factor client-side observed loss on this lane if available.
		if p.direction == ProbeDirDownlink {
			if m := lc.latestMetrics(); m != nil && m.Sample.Valid && m.RetransRatio > retransRatio {
				retransRatio = m.RetransRatio
			}
		}

		enoughBytes := actualBytes >= p.targetBytes/2
		lowLoss := retransRatio < 0.02
		aboveFloor := probeBps >= DefaultCapacityProbeMinPassBps
		activeTarget := activeRateBps * 0.85
		if activeTarget > DefaultCapacityProbeSlowStartCapBps {
			activeTarget = DefaultCapacityProbeSlowStartCapBps
		}
		beatsActive := activeRateBps <= 0 || probeBps >= activeTarget
		passed = enoughBytes && lowLoss && aboveFloor && beatsActive
	}

	e.probeMu.Lock()
	if int(p.pathID) < len(e.probeHistory) {
		e.probeHistory[p.pathID] = capacityProbeOutcome{
			at:           now,
			passed:       passed,
			deliveryBps:  probeBps,
			retransRatio: retransRatio,
		}
	}
	e.probeMu.Unlock()

	if passed {
		e.stats.CapacityProbesPassed.Add(1)
	} else {
		e.stats.CapacityProbesRejected.Add(1)
	}
	if e.pathQuality != nil {
		e.pathQuality.RecordCapacityProbeResult(p.pathID, passed, probeBps, retransRatio, now)
	}

	var hotChanged bool
	e.pathMu.Lock()
	if e.warm.probePathID == p.pathID {
		e.warm.probePathID = 0
	}
	if !passed && p.pathID != e.path.ActivePathID {
		// Rejecting a cold standby releases its temporary probe socket and lets
		// adaptiveWarmupLocked immediately advance to the next cold candidate.
		if e.warm.requested[p.pathID] {
			e.warm.requested[p.pathID] = false
			e.warm.failed[p.pathID] = true
		}
	}
	if e.useLanePlan() {
		prevHot := e.warm.hotPathID
		e.recomputeLanePlanLocked()
		hotChanged = e.warm.hotPathID != prevHot
	}
	e.pathMu.Unlock()
	if hotChanged {
		e.broadcastWake()
	}
}

func (e *Engine) streamProbeDataChunks(ctx context.Context, lc *laneConn, probeID uint32, pathID uint8, targetBytes uint32, chunkSize uint16, timeout time.Duration) bool {
	if chunkSize == 0 || chunkSize > MaxProbeChunkSize {
		chunkSize = MaxProbeChunkSize
	}
	deadline := time.Now().Add(timeout)
	var sent uint32
	var seq uint16
	for sent < targetBytes {
		if (ctx != nil && ctx.Err() != nil) || lc.closed.Load() || time.Now().After(deadline) {
			return false
		}
		rem := targetBytes - sent
		n := uint32(chunkSize)
		if rem < n {
			n = rem
		}
		var flags uint8
		if sent+n >= targetBytes {
			flags = ProbeDataFinal
		}
		raw, err := EncodeCtrlPathProbeData(CtrlPathProbeDataMsg{
			ProbeID: probeID,
			PathID:  pathID,
			Seq:     seq,
			Flags:   flags,
			Data:    probeZeroPayload[:n],
		})
		if err != nil {
			return false
		}
		if err := lc.sendControlNow(raw); err != nil {
			return false
		}
		sent += n
		seq++
	}
	return true
}

func (e *Engine) handleClientProbeData(lc *laneConn, payload []byte, now time.Time) {
	if lc == nil || lc.connectIPMode {
		return
	}
	msg, err := DecodeCtrlPathProbeData(payload)
	if err != nil {
		return
	}

	e.probeMu.Lock()
	p := e.activeProbe
	if p != nil && p.probeID == msg.ProbeID && p.pathID == msg.PathID && p.connInstanceID == lc.connInstanceID {
		if p.firstDataAt.IsZero() {
			p.firstDataAt = now
		}
		p.lastDataAt = now
		p.bytesRecv += uint32(len(msg.Data))
		if (msg.Flags & ProbeDataFinal) != 0 {
			p.finalDataSeen = true
		}
	}
	e.probeMu.Unlock()
}

func (e *Engine) handleClientProbeRes(lc *laneConn, payload []byte) {
	if lc == nil || lc.connectIPMode {
		return
	}
	msg, err := DecodeCtrlPathProbeRes(payload)
	if err != nil {
		return
	}

	e.probeMu.Lock()
	p := e.activeProbe
	if p != nil && p.probeID == msg.ProbeID && p.pathID == msg.PathID && p.connInstanceID == lc.connInstanceID {
		select {
		case p.resCh <- msg:
		default:
		}
	}
	e.probeMu.Unlock()
}

func (e *Engine) handleServerProbeReq(pc *PeerContext, lc *laneConn, slot *laneSlot, payload []byte, now time.Time) {
	if lc == nil || lc.connectIPMode {
		return
	}
	req, err := DecodeCtrlPathProbeReq(payload)
	if err != nil {
		return
	}

	sendReject := func() {
		raw, encErr := EncodeCtrlPathProbeRes(CtrlPathProbeResMsg{
			ProbeID: req.ProbeID,
			PathID:  req.PathID,
			Status:  ProbeStatusRejected,
		})
		if encErr == nil {
			go func() { _ = lc.sendControlNow(raw) }()
		}
	}

	pc.sessionMu.Lock()
	valid := pc.layered && !pc.IsRevoked() && pc.dedup.AcceptsSession(lc.sessionID) &&
		slot.current(lc) && lc.Verified() && lc.pathID == req.PathID &&
		(lc.negotiatedFeatures.Load()&FeatureCapacityProbe) != 0
	pc.sessionMu.Unlock()
	if !valid {
		sendReject()
		return
	}

	if !pc.probeActive.CompareAndSwap(false, true) {
		sendReject()
		return
	}

	if req.Direction == ProbeDirDownlink {
		go pc.runServerDownlinkProbe(lc, req)
		return
	}

	// Uplink probe: track incoming CtrlPathProbeData on this authenticated lane.
	up := &serverUplinkProbe{
		probeID:        req.ProbeID,
		pathID:         req.PathID,
		connInstanceID: lc.connInstanceID,
		targetBytes:    req.TargetBytes,
		startedAt:      now,
		doneCh:         make(chan struct{}),
	}
	pc.uplinkProbeMu.Lock()
	pc.uplinkProbe = up
	pc.uplinkProbeMu.Unlock()

	go func() {
		timer := time.NewTimer(DefaultCapacityProbeTimeout)
		defer timer.Stop()
		select {
		case <-up.doneCh:
			return
		case <-pc.ctx.Done():
		case <-timer.C:
		}
		pc.uplinkProbeMu.Lock()
		if pc.uplinkProbe != up {
			pc.uplinkProbeMu.Unlock()
			return
		}
		bytesRecv := up.bytesRecv
		elapsedMs := uint32(max(int64(1), time.Since(up.startedAt).Milliseconds()))
		pc.uplinkProbe = nil
		pc.uplinkProbeMu.Unlock()
		pc.probeActive.Store(false)

		if raw, encErr := EncodeCtrlPathProbeRes(CtrlPathProbeResMsg{
			ProbeID:       up.probeID,
			PathID:        up.pathID,
			Status:        ProbeStatusTimeout,
			BytesReceived: bytesRecv,
			ElapsedMs:     elapsedMs,
		}); encErr == nil {
			_ = lc.sendControlNow(raw)
		}
	}()
}

func (pc *PeerContext) runServerDownlinkProbe(lc *laneConn, req CtrlPathProbeReqMsg) {
	defer pc.probeActive.Store(false)

	readFn := ReadTCPSample
	if pc.engine != nil && pc.engine.readTCPSample != nil {
		readFn = pc.engine.readTCPSample
	}

	var startSample TCPSample
	if s, err := readFn(lc.conn.RawConn()); err == nil && s.Valid {
		startSample = s
	} else if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
		startSample = m.Sample
	}

	startAt := time.Now()
	ok := pc.engine.streamProbeDataChunks(pc.ctx, lc, req.ProbeID, req.PathID, req.TargetBytes, req.ChunkSize, DefaultCapacityProbeTimeout)
	elapsed := time.Since(startAt)
	if elapsed < time.Millisecond {
		elapsed = time.Millisecond
	}

	var endSample TCPSample
	if s, err := readFn(lc.conn.RawConn()); err == nil && s.Valid {
		endSample = s
	} else if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
		endSample = m.Sample
	}

	var (
		retransPm uint16
		delivKbps uint32
		minRTTUs  uint32
	)
	if endSample.Valid {
		minRTTUs = endSample.MinRTTUs
		if minRTTUs == 0 {
			minRTTUs = endSample.SRTTUs
		}
		// Never report a stale AppLimited handshake-idle delivery_rate as a probe
		// ceiling; fresh standby sockets haven't received probe ACKs yet when
		// write() returns from the kernel buffer.
		if endSample.DeliveryRateBps > 0 && !endSample.AppLimited {
			k := endSample.DeliveryRateBps / 1000
			if k > math.MaxUint32 {
				delivKbps = math.MaxUint32
			} else {
				delivKbps = uint32(k)
			}
		}
		if startSample.Valid {
			dSegs := deltaUint32(startSample.DataSegsOut, endSample.DataSegsOut)
			dRet := deltaUint32(startSample.TotalRetrans, endSample.TotalRetrans)
			if dSegs > 0 {
				pm := uint32(math.Round(clampFloat(float64(dRet)/float64(dSegs), 0, 1) * 1000.0))
				if pm > 1000 {
					pm = 1000
				}
				retransPm = uint16(pm)
			}
		}
		if retransPm == 0 {
			if m := lc.latestMetrics(); m != nil && m.Sample.Valid && m.RetransRatio > 0 {
				pm := uint32(math.Round(clampFloat(m.RetransRatio, 0, 1) * 1000.0))
				if pm > 1000 {
					pm = 1000
				}
				retransPm = uint16(pm)
			}
		}
	}

	status := ProbeStatusOK
	sentBytes := req.TargetBytes
	if !ok {
		status = ProbeStatusTimeout
		sentBytes = 0
	}
	resBytes, err := EncodeCtrlPathProbeRes(CtrlPathProbeResMsg{
		ProbeID:         req.ProbeID,
		PathID:          req.PathID,
		Status:          status,
		BytesReceived:   sentBytes,
		ElapsedMs:       uint32(elapsed.Milliseconds()),
		RetransPermille: retransPm,
		DeliveryKbps:    delivKbps,
		MinRTTUs:        minRTTUs,
	})
	if err == nil {
		_ = lc.sendControlNow(resBytes)
	}
}

func (e *Engine) handleServerProbeData(pc *PeerContext, lc *laneConn, payload []byte, now time.Time) {
	if lc == nil || lc.connectIPMode {
		return
	}
	msg, err := DecodeCtrlPathProbeData(payload)
	if err != nil {
		return
	}

	var (
		finished  bool
		probeID   uint32
		pathID    uint8
		bytesRecv uint32
		elapsed   time.Duration
	)
	pc.uplinkProbeMu.Lock()
	up := pc.uplinkProbe
	if up != nil && up.probeID == msg.ProbeID && up.pathID == msg.PathID && up.connInstanceID == lc.connInstanceID {
		if up.firstDataAt.IsZero() {
			up.firstDataAt = now
		}
		up.lastDataAt = now
		up.bytesRecv += uint32(len(msg.Data))
		if (msg.Flags & ProbeDataFinal) != 0 {
			finished = true
			probeID = up.probeID
			pathID = up.pathID
			bytesRecv = up.bytesRecv
			elapsed = up.lastDataAt.Sub(up.firstDataAt)
			if elapsed < time.Millisecond {
				elapsed = now.Sub(up.startedAt)
			}
			if elapsed < time.Millisecond {
				elapsed = time.Millisecond
			}
			pc.uplinkProbe = nil
			close(up.doneCh)
		}
	}
	pc.uplinkProbeMu.Unlock()

	if !finished {
		return
	}
	pc.probeActive.Store(false)

	var delivKbps uint32
	if bytesRecv > 0 {
		bps := float64(bytesRecv) * 8.0 / elapsed.Seconds()
		k := bps / 1000.0
		if k > float64(math.MaxUint32) {
			delivKbps = math.MaxUint32
		} else {
			delivKbps = uint32(k)
		}
	}
	var minRTTUs uint32
	if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
		minRTTUs = m.Sample.MinRTTUs
		if minRTTUs == 0 {
			minRTTUs = m.Sample.SRTTUs
		}
	}
	if raw, encErr := EncodeCtrlPathProbeRes(CtrlPathProbeResMsg{
		ProbeID:       probeID,
		PathID:        pathID,
		Status:        ProbeStatusOK,
		BytesReceived: bytesRecv,
		ElapsedMs:     uint32(elapsed.Milliseconds()),
		DeliveryKbps:  delivKbps,
		MinRTTUs:      minRTTUs,
	}); encErr == nil {
		go func() { _ = lc.sendControlNow(raw) }()
	}
}

// --- Server -> Client CtrlLaneAdvisory (0x0F) ---

func (e *Engine) handleClientLaneAdvisory(lc *laneConn, payload []byte) {
	if lc == nil || lc.connectIPMode {
		return
	}
	msg, err := DecodeCtrlLaneAdvisory(payload)
	if err != nil {
		return
	}

	e.pathMu.Lock()
	var (
		targetSlot *laneSlot
		targetLC   *laneConn
	)
	if lc.sessionID == e.SessionID() && int(msg.LaneID) < len(e.lanes) {
		s := e.lanes[msg.LaneID]
		cur := s.active.Load()
		if cur != nil && !cur.draining.Load() && !cur.closed.Load() && cur.pathID == msg.PathID {
			targetSlot = s
			targetLC = cur
		}
	}
	e.pathMu.Unlock()

	if targetSlot == nil || targetLC == nil {
		return
	}

	e.stats.LaneAdvisoriesRecv.Add(1)

	reason := ReplaceHighLoss
	switch msg.Reason {
	case AdvisoryWriteStall:
		reason = ReplaceWriteStall
	case AdvisoryLowDelivery:
		reason = ReplaceLowDelivery
	default:
		reason = ReplaceHighLoss
	}

	e.runCtxMu.RLock()
	ctx := e.runCtx
	e.runCtxMu.RUnlock()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	e.triggerLaneReplacement(ctx, targetSlot, targetLC, reason)
}
