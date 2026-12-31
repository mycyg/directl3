package directl3

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var nextConnInstanceID atomic.Uint64

// ReplaceReason identifies why a Make-Before-Break lane replacement was initiated.
type ReplaceReason uint8

const (
	ReplaceLifecycle ReplaceReason = iota
	ReplaceHighLoss
	ReplaceWriteStall
	ReplaceLatePong
	ReplaceLowDelivery
)

func (r ReplaceReason) isSoft() bool {
	return r != ReplaceLifecycle
}

type payloadQueue struct {
	sessionID uint64
	pending   atomic.Int64
	mu        sync.Mutex
	waiting   list.List
}

type outboundPacket struct {
	epoch              PacketEpoch
	ticket             *list.Element
	owner              *payloadQueue
	subType            uint8
	dedupID            uint16
	data               []byte
	enqueuedAt         time.Time
	retried            bool
	dual               *dualRoute
	copyIndex          int
	immediate          bool
	isACK              bool
	isControl          bool
	suppressUniqueDrop bool
	flowKey            FlowKey
	flowHash           uint32
}

type laneConn struct {
	connInstanceID     uint64
	tune               SocketTuneConfig
	layout             *PathLayout
	pathID             uint8
	ready              atomic.Uint32
	negotiatedFeatures atomic.Uint32
	verification       verificationProbe

	onWriteError  func()
	slot          *laneSlot
	probeWriting  bool // protected by slot.mu
	laneID        int
	peerID        string
	sessionID     uint64
	entryName     string
	connectIPMode bool
	conn          TransportConn
	ctrlPacker    *TFCPacker
	createdAt     time.Time
	rollTarget    RollTarget

	tcpTracker     *TCPMetricsTracker
	metrics        atomic.Pointer[LaneMetrics]
	currentLowat   atomic.Int64
	lastLowatAt    atomic.Int64
	actualCC       atomic.Value // string
	writeStartedAt atomic.Int64 // unix nanos while WriteBlock is in-flight
	lastSampleAt   atomic.Int64 // unix nanos of last TCP_INFO sample
	highLossSince  atomic.Int64 // unix nanos when >2% retrans & <40% delivery began
	closeReason    atomic.Value // string (ReconnectReason*)

	pathDeltaMu          sync.Mutex
	hasPathDelta         bool
	prevPathSegsOut      uint32
	prevPathTotalRetrans uint32

	txBytes    atomic.Int64
	rxBytes    atomic.Int64
	lastActive atomic.Int64 // unix nanos
	draining   atomic.Bool

	writeMu   sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
}

func newLaneConn(
	slot *laneSlot,
	peerID string,
	sessionID uint64,
	entryName string,
	conn TransportConn,
	connectIPMode bool,
	rollTarget RollTarget,
) *laneConn {
	instID := nextConnInstanceID.Add(1)
	lc := &laneConn{
		connInstanceID: instID,
		slot:           slot,
		laneID:         slot.id,
		peerID:         peerID,
		sessionID:      sessionID,
		entryName:      entryName,
		connectIPMode:  connectIPMode,
		conn:           conn,
		ctrlPacker:     slot.ctrlPacker,
		createdAt:      time.Now(),
		rollTarget:     rollTarget,
		tcpTracker:     NewTCPMetricsTracker(instID),
	}
	lc.ready.Store(uint32(Authenticated))
	lc.touch()
	if conn != nil {
		if cc := ReadTCPCongestion(conn.RawConn()); cc != "" {
			lc.actualCC.Store(cc)
		}
	}
	return lc
}

func (lc *laneConn) currentWriteAge(now time.Time) (bool, time.Duration) {
	if lc == nil {
		return false, 0
	}
	started := lc.writeStartedAt.Load()
	if started == 0 {
		return false, 0
	}
	age := now.Sub(time.Unix(0, started))
	if age < 0 {
		age = 0
	}
	return true, age
}

func (lc *laneConn) latestMetrics() *LaneMetrics {
	if lc == nil {
		return nil
	}
	return lc.metrics.Load()
}

func (lc *laneConn) actualCCName() string {
	if lc == nil {
		return ""
	}
	if v := lc.actualCC.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func (lc *laneConn) syncSocketTelemetry(tune SocketTuneConfig) {
	if lc == nil || lc.conn == nil {
		return
	}
	if lc.lastLowatAt.Load() == 0 {
		lc.currentLowat.Store(int64(tune.EffectiveNotsentLowat()))
	}
	if cc := ReadTCPCongestion(lc.conn.RawConn()); cc != "" {
		lc.actualCC.Store(cc)
	}
}

func (lc *laneConn) setCloseReason(reason string) {
	if lc == nil || reason == "" {
		return
	}
	if lc.closeReason.Load() == nil {
		lc.closeReason.Store(reason)
	}
}

func (lc *laneConn) takeCloseReason(fallback string) string {
	if lc != nil {
		if v := lc.closeReason.Load(); v != nil {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	if fallback != "" {
		return fallback
	}
	return ReconnectReasonOther
}

func (lc *laneConn) peekPathRetransDelta(s TCPSample) (dSegs, dRetrans uint64) {
	if lc == nil || !s.Valid {
		return 0, 0
	}
	lc.pathDeltaMu.Lock()
	defer lc.pathDeltaMu.Unlock()
	if !lc.hasPathDelta {
		return 0, 0
	}
	return uint64(deltaUint32(lc.prevPathSegsOut, s.DataSegsOut)), uint64(deltaUint32(lc.prevPathTotalRetrans, s.TotalRetrans))
}

func (lc *laneConn) consumePathRetransDelta(s TCPSample) (dSegs, dRetrans uint64) {
	if lc == nil || !s.Valid {
		return 0, 0
	}
	lc.pathDeltaMu.Lock()
	defer lc.pathDeltaMu.Unlock()
	if !lc.hasPathDelta {
		lc.hasPathDelta = true
		lc.prevPathSegsOut = s.DataSegsOut
		lc.prevPathTotalRetrans = s.TotalRetrans
		return 0, 0
	}
	dSegs = uint64(deltaUint32(lc.prevPathSegsOut, s.DataSegsOut))
	dRetrans = uint64(deltaUint32(lc.prevPathTotalRetrans, s.TotalRetrans))
	lc.prevPathSegsOut = s.DataSegsOut
	lc.prevPathTotalRetrans = s.TotalRetrans
	return dSegs, dRetrans
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func classifyConnError(err error, isWrite bool) (reconnReason, framingReason string) {
	if err == nil {
		return ReconnectReasonOther, FramingErrorReasonOther
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ReconnectReasonPeerClose, FramingErrorReasonEOF
	}
	if isTimeoutErr(err) {
		if isWrite {
			return ReconnectReasonWriteTimeout, FramingErrorReasonTimeout
		}
		return ReconnectReasonReadTimeout, FramingErrorReasonTimeout
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return ReconnectReasonTCPReset, FramingErrorReasonReset
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection reset") || strings.Contains(msg, "broken pipe") || strings.Contains(msg, "connection aborted"):
		return ReconnectReasonTCPReset, FramingErrorReasonReset
	case strings.Contains(msg, "tls:") || strings.Contains(msg, "cipher:") || strings.Contains(msg, "message authentication") || strings.Contains(msg, "decrypt"):
		return ReconnectReasonTLSRead, FramingErrorReasonTLS
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		if isWrite {
			return ReconnectReasonWriteTimeout, FramingErrorReasonTimeout
		}
		return ReconnectReasonReadTimeout, FramingErrorReasonTimeout
	default:
		return ReconnectReasonOther, FramingErrorReasonOther
	}
}

func effectiveWriteTimeout(cfg HealthConfig, isControl bool) time.Duration {
	if isControl {
		to := cfg.EffectiveControlWriteTimeout()
		if !cfg.AdaptivePongTimeout && cfg.PongTimeout > 0 && cfg.PongTimeout < time.Second && cfg.ControlWriteTimeout == DefaultControlWriteTimeout {
			return cfg.PongTimeout
		}
		return to
	}
	to := cfg.EffectiveDataWriteTimeout()
	if !cfg.AdaptivePongTimeout && cfg.PongTimeout > 0 && cfg.PongTimeout < time.Second && cfg.DataWriteTimeout == DefaultDataWriteTimeout {
		return cfg.PongTimeout
	}
	return to
}

func (lc *laneConn) touch() {
	lc.lastActive.Store(time.Now().UnixNano())
}

func (lc *laneConn) idleDuration() time.Duration {
	return time.Since(time.Unix(0, lc.lastActive.Load()))
}

func (lc *laneConn) writeBlock(b shapedBlock) (n int, err error) {
	requested := time.Now()
	lc.writeMu.Lock()

	s := lc.slot
	// A session can retire while this block waits behind another write.
	chaff := len(b.data) > 0 && b.data[0] == SubChaffEnd
	stale := b.owner != nil && (b.owner != s.queue.Load() || !b.continuation && !s.current(lc))
	// Draining other sockets can outlast a complete sleep/wake cycle.
	// Check the notification under the same write lock as the newer one.
	if s.client != nil && b.owner == nil && len(b.data) >= SubEntryHeaderLen+2 &&
		b.data[0] == SubControl && b.data[SubEntryHeaderLen] == CtrlDormant {
		stale = !s.current(lc) || !lc.canSend() || (b.data[SubEntryHeaderLen+1] != 0) != s.client.dormant.IsDormant()
	}
	if stale || chaff && !lc.canSend() {
		lc.writeMu.Unlock()
		return 0, nil
	}
	isControlBlock := b.probeSeq != 0 || (b.owner == nil && !chaff)
	timeout := effectiveWriteTimeout(s.health.cfg, isControlBlock)
	defer func() {
		lc.writeStartedAt.Store(0)
		elapsed := time.Since(requested)
		s.mu.Lock()
		if s.active.Load() == lc {
			s.writeBlocked.Store(int64(elapsed))
		}
		s.mu.Unlock()
		if err != nil {
			reconnReason, _ := classifyConnError(err, true)
			lc.setCloseReason(reconnReason)
			if isTimeoutErr(err) {
				if st := s.engineStats(); st != nil {
					st.WriteTimeouts.Add(1)
				}
			}
			lc.Close()
		}
		lc.writeMu.Unlock()
		if err != nil && lc.onWriteError != nil {
			lc.onWriteError()
		}
	}()
	if err = lc.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return 0, err
	}
	if b.probeSeq != 0 {
		s.mu.Lock()
		if !s.current(lc) {
			s.mu.Unlock()
			return 0, lc.conn.SetWriteDeadline(time.Time{})
		}
		mono := s.health.startProbe(b.probeSeq, time.Now())
		s.mu.Unlock()
		blocks, packErr := lc.ctrlPacker.PackBatch([]TFCItem{{SubType: SubControl, Data: EncodeCtrlPing(b.probeSeq, mono)}})
		if packErr != nil {
			return 0, packErr
		}
		b.data = blocks[0]
	}
	// Final authorization after both writeMu and deadline setup. Never
	// hold the session lock over transport I/O.
	if b.owner != nil || chaff {
		s.mu.Lock()
		allowed := s.current(lc) && lc.canSend() && !lc.closed.Load()
		if b.owner != nil {
			if b.continuation {
				allowed = lc.canDrainLocked(b.epoch)
			} else {
				allowed = allowed && s.eligibleLocked(b.epoch)
			}
			allowed = allowed && b.owner == s.queue.Load()
		} else if s.shaper != nil {
			allowed = allowed && !s.shaper.IsDormant()
		}
		if !allowed {
			s.mu.Unlock()
			return 0, lc.conn.SetWriteDeadline(time.Time{})
		}
		now := time.Now()
		for i, at := range b.starts {
			if i < len(b.items) {
				b.owner.started(b.items[i].original.ticket)
			}
			if s.current(lc) {
				s.health.RecordSojourn(now.Sub(at))
			}
		}
		s.mu.Unlock()
	}
	lc.writeStartedAt.Store(time.Now().UnixNano())
	n, err = lc.conn.WriteBlock(b.data)
	lc.writeStartedAt.Store(0)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	lc.txBytes.Add(int64(n))
	lc.touch()
	// Publish TX before releasing writeMu so a later Ping covers exactly this prefix.
	if b.probeSeq != 0 || (b.owner != nil && (lc.connectIPMode || blockContainsDataSubEntry(b.data))) {
		s.mu.Lock()
		if s.current(lc) {
			if b.probeSeq != 0 {
				s.health.waitForPong(now)
			} else {
				s.health.OnTx(now)
			}
		}
		s.mu.Unlock()
	}
	return n, lc.conn.SetWriteDeadline(time.Time{})
}

func (lc *laneConn) sendControlNow(ctrlPayload []byte) error {
	if lc.connectIPMode {
		// Pure RFC 9484 Context ID 0x00 carries ONLY complete unmodified IP packets.
		return nil
	}
	if lc.ctrlPacker == nil {
		return errors.New("laneConn missing ctrlPacker")
	}
	blocks, err := lc.ctrlPacker.PackBatch([]TFCItem{{
		SubType: SubControl,
		Data:    ctrlPayload,
	}})
	if err != nil {
		return err
	}
	for _, blk := range blocks {
		if _, err := lc.writeBlock(shapedBlock{data: blk}); err != nil {
			return err
		}
	}
	return nil
}

// Once detached, a reader no longer has health probes to detect a lost FIN.
func (lc *laneConn) limitDrain(limit time.Duration) {
	if err := lc.conn.SetReadDeadline(time.Now().Add(limit)); err != nil {
		lc.Close()
	}
}

func (lc *laneConn) Close() {
	lc.closeOnce.Do(func() {
		lc.closed.Store(true)
		_ = lc.conn.Close()
	})
}

type laneSlot struct {
	candidate *laneConn // protected by mu
	sendPath  *atomic.Uint32
	client    *Engine
	peer      *PeerContext

	mu               *sync.Mutex // shared with sessionMu on the server
	queue            atomic.Pointer[payloadQueue]
	writeBlocked     atomic.Int64
	id               int
	isBulk           bool
	dynamicRole      atomic.Uint32 // optional atomic LaneRole override for server dual-layout sessions
	sendCh           chan outboundPacket
	ackCh            chan outboundPacket
	fairQ            *FlowFairQueue
	fairNotifyCh     chan struct{}
	writeLoopRunning atomic.Bool
	budgetRevision   atomic.Uint32
	active           atomic.Pointer[laneConn]
	rolling          atomic.Bool
	reconnectCh      chan struct{}
	readyCh          chan struct{}
	health           *LaneHealth
	shaper           *TFCShaper
	ctrlPacker       *TFCPacker
	txBytes          atomic.Int64
	rxBytes          atomic.Int64

	// Lightweight 10s rolling expansion ratio window for Adaptive Gap Chaff pressure.
	expMu        sync.Mutex
	expWinAt     time.Time
	expWinPay    uint64
	expWinWire   uint64
	expLastRatio float64

	// Fragment-chain affinity: pins multi-block AGGFRAG packets (e.g. 1380B MTU
	// split across 1360B TFC blocks) onto the originating laneConn across MBB rolls
	// and discards orphaned trailing fragments if the originating socket fails.
	txFragMu     sync.Mutex
	txFragConn   *laneConn
	txFragBroken bool
}

func (s *laneSlot) engineStats() *Stats {
	if s.client != nil {
		return s.client.stats
	}
	if s.peer != nil && s.peer.engine != nil {
		return s.peer.engine.stats
	}
	return nil
}

func (s *laneSlot) hasOpenTxFrag() bool {
	s.txFragMu.Lock()
	open := s.txFragConn != nil
	s.txFragMu.Unlock()
	return open
}

func (s *laneSlot) fairQLen() int {
	if s.fairQ == nil {
		return 0
	}
	return s.fairQ.Len()
}

func (s *laneSlot) popFair() (outboundPacket, bool) {
	if s.fairQ == nil {
		return outboundPacket{}, false
	}
	item, ok := s.fairQ.Dequeue()
	if !ok {
		return outboundPacket{}, false
	}
	pkt, ok := item.Meta.(outboundPacket)
	return pkt, ok
}

func (s *laneSlot) recentExpansionRatio(now time.Time) float64 {
	if s.shaper == nil {
		return 0
	}
	snap := s.shaper.StatsSnapshot()
	wire := snap.TotalWireBytes()
	pay := snap.PayloadBytes

	s.expMu.Lock()
	defer s.expMu.Unlock()
	if s.expWinAt.IsZero() {
		s.expWinAt = now
		s.expWinPay = pay
		s.expWinWire = wire
		return 0
	}
	dPay := deltaUint64(s.expWinPay, pay)
	dWire := deltaUint64(s.expWinWire, wire)
	if now.Sub(s.expWinAt) >= 10*time.Second {
		if dPay >= 16*1024 {
			s.expLastRatio = float64(dWire) / float64(dPay)
		} else {
			s.expLastRatio = 0
		}
		s.expWinAt = now
		s.expWinPay = pay
		s.expWinWire = wire
		return s.expLastRatio
	}
	if dPay >= 16*1024 {
		return float64(dWire) / float64(dPay)
	}
	return s.expLastRatio
}

func (s *laneSlot) pressureSnapshot() ShaperPressure {
	now := time.Now()
	lc := s.active.Load()
	p := ShaperPressure{
		Draining:         lc == nil || lc.draining.Load(),
		SendQueuePending: len(s.sendCh) + len(s.ackCh) + s.fairQLen(),
		OldestQueueWait:  time.Duration(s.queue.Load().oldestWaitMs(now) * float64(time.Millisecond)),
		ExpansionRatio:   s.recentExpansionRatio(now),
	}
	if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
		p.RetransRatio = m.RetransRatio
		p.KernelQueueDelay = m.KernelQueueDelay
		p.Stalled = m.Stalled
	}
	if lc != nil {
		if inFlight, age := lc.currentWriteAge(now); inFlight && age >= 200*time.Millisecond {
			p.Stalled = true
		}
	}
	if s.client != nil {
		if s.client.layered() && s.client.sendPath.Load() == 0 {
			p.PathSwitching = true
		}
		if lc != nil && lc.pathID != 0 && s.client.pathQuality != nil {
			if q, ok := s.client.pathQuality.Snapshot(lc.pathID); ok {
				p.PathSuspect = q.State == PathSuspect
				p.PathSoftDegraded = q.State == PathSoftDegraded
			}
		}
	}
	return p
}

func newLaneSlot(
	id int,
	cfg Config,
	connectIPMode bool,
	emitBuilder func(*laneSlot) func(shapedBlock) error,
) (*laneSlot, error) {
	isBulk := cfg.laneRole(id, cfg.layout != nil) == RoleBulk
	canBeBulk := isBulk
	canBeExpress := !isBulk
	if cfg.compatLayoutV1 != nil && id >= 0 && id < len(cfg.compatLayoutV1.Lanes) {
		if cfg.compatLayoutV1.Lanes[id].Role == RoleBulk {
			canBeBulk = true
		} else {
			canBeExpress = true
		}
	}
	qCap := cfg.BulkQueueCap
	if canBeExpress && cfg.ExpressQueueCap > qCap {
		qCap = cfg.ExpressQueueCap
	}
	if !canBeBulk {
		qCap = cfg.ExpressQueueCap
	}
	health, err := NewLaneHealth(id, cfg.Health)
	if err != nil {
		return nil, err
	}
	health.asyncProbe = true
	health.noProbes = connectIPMode
	slot := &laneSlot{
		mu:           new(sync.Mutex),
		id:           id,
		isBulk:       isBulk,
		sendCh:       make(chan outboundPacket, qCap),
		ackCh:        make(chan outboundPacket, DefaultTFCACKQueueCap),
		fairNotifyCh: make(chan struct{}, 1),
		reconnectCh:  make(chan struct{}, 1),
		readyCh:      make(chan struct{}, 1),
		health:       health,
	}
	if canBeBulk {
		hardBytes := max(128*1024, cfg.BulkQueueCap*max(cfg.TunMTU, DefaultTunMTU))
		slot.fairQ = NewFlowFairQueue(FlowFairQueueConfig{
			QuantumBytes:  2 * max(cfg.TunMTU, DefaultTunMTU),
			HardByteCap:   hardBytes,
			HardPacketCap: cfg.BulkQueueCap,
		})
	}
	slot.queue.Store(&payloadQueue{})
	if !connectIPMode {
		shaper, err := newShaper(cfg.TFC, emitBuilder(slot))
		if err != nil {
			return nil, err
		}
		if cfg.TFC.AdaptiveGapChaff {
			shaper.SetPressureFunc(slot.pressureSnapshot)
		}
		ctrlPacker, err := NewTFCPacker(cfg.TFC, shaper.Stats())
		if err != nil {
			return nil, err
		}
		slot.shaper = shaper
		slot.ctrlPacker = ctrlPacker
	}
	return slot, nil
}

// current is checked under mu together with the side effect it authorizes.
func (s *laneSlot) current(lc *laneConn) bool {
	return s.active.Load() == lc && !lc.draining.Load()
}

func (s *laneSlot) received(lc *laneConn, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current(lc) {
		s.health.OnRxValid(now)
	}
}

func (s *laneSlot) installLocked(lc *laneConn, dormant bool) *laneConn {
	old := s.active.Load()
	if old != nil {
		old.draining.Store(true)
	}
	now := time.Now()
	s.writeBlocked.Store(0)
	s.health.OnConnected(now)
	s.health.SetDormant(dormant, now)
	if s.shaper != nil {
		s.shaper.SetDormant(true)
	}
	if lc.Verified() {
		s.health.mu.Lock()
		s.health.hasRTT = true
		s.health.samples = 1
		s.health.ewmaRTT = lc.verification.rtt
		s.health.lastRTTAt = now
		s.health.mu.Unlock()
	}
	s.active.Store(lc)
	s.refreshLocked(now)
	if !lc.Verified() && !lc.connectIPMode {
		if seq, _, ok := s.health.TriggerProbe(now); ok {
			s.probe(lc, seq)
		}
	}
	return old
}

func (s *laneSlot) disconnect(lc *laneConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disconnectLocked(lc)
}

func (s *laneSlot) disconnectLocked(lc *laneConn) bool {
	cur := s.active.Load()
	if cur == nil || cur != lc || cur.connInstanceID != lc.connInstanceID {
		return false
	}
	if !s.active.CompareAndSwap(lc, nil) {
		return false
	}
	now := time.Now()
	s.health.OnDisconnected()
	if s.client != nil {
		s.client.removeLaneFromBlockBudget(lc.pathID, s.id, now)
		if lc.pathID == s.client.path.ActivePathID {
			s.client.warm.stableSince = time.Time{}
			s.client.warm.queueSince[s.id] = time.Time{}
		}
		s.client.lostPathLocked()
	} else if s.peer != nil {
		s.peer.removeLaneFromBlockBudgetLocked(lc.pathID, s.id, now)
	}
	if s.shaper != nil {
		s.shaper.SetDormant(true)
	}
	s.refreshLocked(now)
	return true
}

// Schedule under mu. The worker waits for writeMu without holding session state.
func (s *laneSlot) probe(lc *laneConn, seq uint32) {
	lc.probeWriting = true
	go func() {
		_, _ = lc.writeBlock(shapedBlock{probeSeq: seq})
		s.mu.Lock()
		lc.probeWriting = false
		s.mu.Unlock()
	}()
}

func (s *laneSlot) evaluate(now time.Time) (*laneConn, HealthAction) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lc := s.active.Load()
	if lc == nil || lc.draining.Load() || lc.probeWriting {
		return nil, HealthAction{}
	}
	s.health.sojourn.endInterval(s.queue.Load().pending.Load() == 0)
	act := s.health.Evaluate(now)
	isTimeoutReason := act.Reason == "pong_timeout_retry" || act.Reason == "pong_timeout_blackholed" || act.Reason == "pong_timeout_tcp_progress_soft_replace"
	if s.client != nil && isTimeoutReason {
		if s.client.pathQuality != nil && lc.pathID != 0 {
			s.client.pathQuality.RecordProbeFailure(lc.pathID, now)
		}
		if act.Reason == "pong_timeout_retry" || act.Reason == "pong_timeout_tcp_progress_soft_replace" {
			w := &s.client.warm
			if w.checking == lc {
				w.checking = nil
			}
			if w.forced == lc {
				w.forced = nil
			}
		}
	}
	if s.client != nil && s.client.warm.review == lc && (act.Reason == "pong_timeout_retry" || act.Reason == "pong_timeout_tcp_progress_soft_replace") {
		// Ping #2 may succeed before the next controller tick. The review
		// already timed out, so request the fallback while owning pathMu.
		s.client.warm.review = nil
		s.client.requestColdLocked(false)
	}
	if act.SendPing {
		s.probe(lc, act.PingSeq)
	}
	return lc, act
}

func (s *laneSlot) isHealthyForSend() bool {
	lc := s.active.Load()
	return lc != nil && !lc.closed.Load() && lc.canSend() && !lc.draining.Load() && s.health.State() != LaneBlackholed
}

func (s *laneSlot) notifyReady() {
	select {
	case s.readyCh <- struct{}{}:
	default:
	}
}

// selectTxConnForBlock chooses the exact laneConn for an emitted TFC block while
// keeping multi-block AGGFRAG fragment chains pinned to their starting connection.
// If a fragment chain's starting connection failed or was absent, orphaned
// continuation/end blocks are cleanly discarded (drop=true) rather than poisoning
// a freshly rolled replacement connection's FragReassembler.
func (s *laneSlot) selectTxConnForBlock(block []byte) (lc *laneConn, drop bool) {
	startsCont, endsOpen := inspectBlockFragState(block)

	s.txFragMu.Lock()
	defer s.txFragMu.Unlock()

	if startsCont {
		if s.txFragBroken || s.txFragConn == nil {
			if !endsOpen {
				s.txFragBroken = false
				s.txFragConn = nil
			} else {
				// Any new SubIPFragStart appended after a discarded SubIPFragEnd was
				// also not sent, so keep broken=true until its end block is discarded.
				s.txFragBroken = true
				s.txFragConn = nil
			}
			return nil, true
		}
		return s.txFragConn, false
	}

	// Fresh block (not continuing an open fragment chain).
	s.txFragBroken = false
	s.txFragConn = nil
	cur := s.active.Load()
	if cur == nil {
		if endsOpen {
			s.txFragBroken = true
		}
		return nil, true
	}
	return cur, false
}

func (s *laneSlot) onTxBlockWritten(lc *laneConn, block []byte) {
	_, endsOpen := inspectBlockFragState(block)
	s.txFragMu.Lock()
	if endsOpen {
		s.txFragConn = lc
		s.txFragBroken = false
	} else {
		s.txFragConn = nil
		s.txFragBroken = false
	}
	s.txFragMu.Unlock()
}

func (s *laneSlot) onTxBlockWriteFailed(block []byte) {
	_, endsOpen := inspectBlockFragState(block)
	s.txFragMu.Lock()
	s.txFragConn = nil
	s.txFragBroken = endsOpen
	s.txFragMu.Unlock()
}

func (s *laneSlot) snapshot(now time.Time) LaneStatsSnapshot {
	h := s.health.Snapshot()
	var lastRxAgeMs int64 = -1
	if !h.LastRxValidAt.IsZero() {
		age := now.Sub(h.LastRxValidAt).Milliseconds()
		if age < 0 {
			age = 0
		}
		lastRxAgeMs = age
	}
	writeBlockedNs := s.writeBlocked.Load()
	lc := s.active.Load()
	if inFlight, age := lc.currentWriteAge(now); inFlight && int64(age) > writeBlockedNs {
		writeBlockedNs = int64(age)
	}
	sn := LaneStatsSnapshot{
		LaneID:              s.id,
		LatePongs:           h.LatePongs,
		WriteBlockedMs:      float64(writeBlockedNs) / float64(time.Millisecond),
		PendingPayloadBytes: s.queue.Load().pending.Load(),
		State:               h.StateName,
		RTTMs:               h.RTTMs,
		LastRxAgeMs:         lastRxAgeMs,
		TxBytes:             s.txBytes.Load(),
		RxBytes:             s.rxBytes.Load(),
		SojournP95Ms:        h.SojournP95Ms,
		MissedPongs:         h.MissedPongs,
		PingsSent:           h.PingsSent,
		PongsReceived:       h.PongsReceived,
		BlackholeCount:      h.BlackholeCount,
	}
	if lc != nil {
		PopulateLaneMetrics(&sn, lc.connInstanceID, lc.latestMetrics(), lc.actualCCName())
	}
	return sn
}

// EngineDeps injects decoupled transport and multi-peer auth dependencies into Engine.
type EngineDeps struct {
	ClientTransport TransportClient
	ServerTransport TransportServer
	PeerStore       *PeerStore
	// ReadTCPSample optionally overrides kernel TCP_INFO sampling (defaults to ReadTCPSample).
	ReadTCPSample func(conn net.Conn) (TCPSample, error)
}

// Engine runs either a DirectL3 v1.0 Client (with EntryManager, DormantController,
// LaneLifecycle, TFCShaper, LaneHealth) or Multi-Peer Exit Server (with PeerTable
// and multi-listener support) completely decoupled from concrete wire transports.
type Engine struct {
	warm          warmupState
	sampled       bool
	waking        bool
	pathMu        sync.Mutex
	path          PathState
	sendPath      atomic.Uint32
	previousPath  drainingPath
	pathWake      chan struct{}
	restarting    bool
	legacy        atomic.Bool
	held          [][]byte
	heldRetry     []outboundPacket
	lastHandshake atomic.Int64
	cfg           Config
	tun           TunDevice
	stats         *Stats

	clientTransport TransportClient
	serverTransport TransportServer
	peerStore       *PeerStore
	peerTable       *PeerTable
	readTCPSample   func(net.Conn) (TCPSample, error)

	// Client-side state.
	clientToken [32]byte
	sessionID   uint64
	dedup       *SessionDedup
	dedupSeq    atomic.Uint32
	lanes       []*laneSlot
	datagramRoutes
	flowPin               *FlowCoherencyTable
	flowSched             *FlowMigrationEvaluator
	dupTracker            *DupACKTracker
	pathQuality           *PathQualityTracker
	budgetMu              sync.Mutex
	blockBudgets          map[uint8]*PathBlockBudget
	softReplacing         [5]atomic.Bool
	softReplaceLast       [5]atomic.Int64
	lastPathQualitySample atomic.Int64
	negotiatedFeatures    atomic.Uint32
	lastTelemetrySeq      [MaxPathsV13 + 1]uint32
	probeMu               sync.Mutex
	nextProbeID           atomic.Uint32
	activeProbe           *clientCapacityProbe
	probeHistory          [MaxPathsV13 + 1]capacityProbeOutcome
	entryMgr              *EntryManager
	lifecycle             *LaneLifecycle
	dormant               *DormantController

	wakeMu     sync.Mutex
	wakeCondCh chan struct{}

	migrateMu    sync.Mutex
	migrating    atomic.Bool
	runCtxMu     sync.RWMutex
	runCtx       context.Context
	throughputMu sync.Mutex
	lastSampleAt time.Time
	lastSampleB  uint64
	lastKBps     float64

	connsMu     sync.Mutex
	trackedConn map[*laneConn]struct{}
}

// NewEngine constructs a validated DirectL3 v1.0 Engine using decoupled EngineDeps.
func NewEngine(cfg Config, tun TunDevice, deps EngineDeps) (*Engine, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}

	readSampleFn := deps.ReadTCPSample
	if readSampleFn == nil {
		readSampleFn = ReadTCPSample
	}

	e := &Engine{
		cfg:             cfg,
		tun:             tun,
		stats:           NewStats(),
		clientTransport: deps.ClientTransport,
		serverTransport: deps.ServerTransport,
		peerStore:       deps.PeerStore,
		readTCPSample:   readSampleFn,
		trackedConn:     make(map[*laneConn]struct{}),
		wakeCondCh:      make(chan struct{}),
		pathWake:        make(chan struct{}, 1),
		lastSampleAt:    time.Now(),
	}

	if cfg.Mode == ModeServer {
		if deps.ServerTransport == nil {
			return nil, errors.New("server Engine requires EngineDeps.ServerTransport")
		}
		store := deps.PeerStore
		if store == nil {
			var err error
			store, err = NewPeerStore(cfg.Peers)
			if err != nil {
				return nil, err
			}
			e.peerStore = store
		}
		e.peerTable = NewPeerTable(e, store)
		return e, nil
	}

	// Client mode setup.
	if deps.ClientTransport == nil {
		return nil, errors.New("client Engine requires EngineDeps.ClientTransport")
	}
	tok, err := ParseTokenHex(cfg.TokenHex)
	if err != nil {
		return nil, err
	}
	e.clientToken = tok
	e.sessionID = randomNonZeroSessionID()
	e.dedup = NewSessionDedup(cfg.PeerID, e.sessionID)
	e.dedupSeq.Store(uint32(NewInitialDedupSeq(cfg.DeterministicDedupZero)))

	entryMgr, err := NewEntryManager(cfg.Entries, cfg.EntryFailover)
	if err != nil {
		return nil, err
	}
	lifecycle, err := NewLaneLifecycle(cfg.Lifecycle)
	if err != nil {
		return nil, err
	}
	dormant, err := NewDormantController(cfg.Lifecycle, time.Now())
	if err != nil {
		return nil, err
	}
	e.entryMgr = entryMgr
	e.lifecycle = lifecycle
	e.dormant = dormant
	e.flowPin = NewFlowCoherencyTable(cfg.HandshakeCoherentBytes, cfg.HandshakeCoherentTTL.Duration())
	e.flowSched = NewFlowMigrationEvaluator(cfg.FlowSchedule.ToFlowScheduleConfig())
	e.dupTracker = NewDupACKTracker(DefaultDupACKTrackerCapacity)
	e.pathQuality = NewPathQualityTracker(pathQualityConfigFromFailover(cfg.EntryFailover))
	e.blockBudgets = make(map[uint8]*PathBlockBudget)

	isConnectIP := e.isConnectIP()
	e.lanes = make([]*laneSlot, cfg.Lanes)
	for i := 0; i < cfg.Lanes; i++ {
		slot, err := newLaneSlot(i, cfg, isConnectIP, func(s *laneSlot) func(shapedBlock) error {
			return func(block shapedBlock) error {
				return e.emitClientShapedBlock(s, block)
			}
		})
		if err != nil {
			return nil, fmt.Errorf("init client lane %d: %w", i, err)
		}
		slot.queue.Store(&payloadQueue{sessionID: e.sessionID})
		slot.mu = &e.pathMu
		slot.sendPath = &e.sendPath
		slot.client = e
		e.lanes[i] = slot
	}

	return e, nil
}

func (e *Engine) isConnectIP() bool {
	return e.cfg.Transport == TransportConnectIP
}

// Config returns the normalized Engine configuration.
func (e *Engine) Config() Config {
	return e.cfg
}

// Stats returns the live atomic Stats struct.
func (e *Engine) Stats() *Stats {
	return e.stats
}

// SessionID returns the client's active sessionID (0 on server).
func (e *Engine) SessionID() uint64 {
	return atomic.LoadUint64(&e.sessionID)
}

// PeerStore returns the server's PeerStore (nil on client).
func (e *Engine) PeerStore() *PeerStore {
	return e.peerStore
}

// PeerTable returns the server's PeerTable (nil on client).
func (e *Engine) PeerTable() *PeerTable {
	return e.peerTable
}

// EntryManager returns the client's EntryManager (nil on server).
func (e *Engine) EntryManager() *EntryManager {
	return e.entryMgr
}

// DormantController returns the client's DormantController (nil on server).
func (e *Engine) DormantController() *DormantController {
	return e.dormant
}

// ActiveEntry returns the client's currently active EntryConfig.
func (e *Engine) ActiveEntry() EntryConfig {
	if e.entryMgr == nil {
		return EntryConfig{}
	}
	return e.entryMgr.ActiveEntry()
}

// ActiveLaneCount returns the total number of active lanes.
func (e *Engine) ActiveLaneCount() int64 {
	return e.stats.ActiveLanes.Load()
}

// ForceFailover forces an immediate MBB entry switch on a running client engine,
// preserving the same peerID and sessionID.
func (e *Engine) ForceFailover(ctx context.Context) (EntryConfig, bool) {
	if e.entryMgr == nil {
		return EntryConfig{}, false
	}
	if e.layered() {
		return e.forcePath()
	}
	newEntry, switched := e.entryMgr.ForceFailover()
	if !switched {
		return newEntry, false
	}
	if ctx == nil {
		e.runCtxMu.RLock()
		ctx = e.runCtx
		e.runCtxMu.RUnlock()
	}
	if ctx != nil {
		e.migrateLanesToEntry(ctx, newEntry, true)
	}
	return newEntry, true
}

// TriggerPlannedRoll forces a Make-Before-Break roll on laneID (client mode).
func (e *Engine) TriggerPlannedRoll(ctx context.Context, laneID int) bool {
	if e.cfg.Mode != ModeClient || laneID < 0 || laneID >= len(e.lanes) {
		return false
	}
	slot := e.lanes[laneID]
	lc := slot.active.Load()
	if lc == nil {
		return false
	}
	if ctx == nil {
		e.runCtxMu.RLock()
		ctx = e.runCtx
		e.runCtxMu.RUnlock()
	}
	if ctx == nil {
		return false
	}
	return e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
}

// ReloadPeers atomically updates server peers (SIGHUP online revocation & addition).
func (e *Engine) ReloadPeers(peers []PeerConfig) ([]string, error) {
	if e.peerTable == nil {
		return nil, errors.New("ReloadPeers is only valid in server mode")
	}
	return e.peerTable.ReloadPeers(peers)
}

// RevokePeer immediately revokes peerID online on the server.
func (e *Engine) RevokePeer(peerID string) bool {
	if e.peerStore == nil {
		return false
	}
	return e.peerStore.Revoke(peerID)
}

// Snapshot returns a full JSON-serializable StatsSnapshot.
func (e *Engine) Snapshot() StatsSnapshot {
	now := time.Now()
	sn := e.stats.BaseSnapshot(e.cfg.Mode, e.cfg.Transport, e.cfg.Lanes)

	if e.cfg.Mode == ModeServer && e.peerTable != nil {
		if e.cfg.layout != nil {
			sn.ActiveLayoutVersion = e.cfg.layout.Version
		}
		peers, maxP95, pay, chaff, ctrl, hdr := e.peerTable.Snapshots(now)
		sn.Peers = peers
		for _, p := range peers {
			sn.NegotiatedFeatures |= p.NegotiatedFeatures
			for _, l := range p.Lanes {
				sn.LatePongs += l.LatePongs
			}
			sn.AlignedBlocks += p.AlignedBlocks
			sn.OversizePreservedBlocks += p.OversizePreservedBlocks
			sn.FragmentedIPPackets += p.FragmentedIPPackets
			sn.PaddingBytes += p.PaddingBytes
			sn.GapChaffBytes += p.GapChaffBytes
			sn.GapSuppressedCongestion += p.GapSuppressedCongestion
			sn.GapSuppressedLoss += p.GapSuppressedLoss
			sn.GapSuppressedBudget += p.GapSuppressedBudget
		}
		sn.QueueSojournP95Ms = maxP95
		sn.TFCPayloadBytes = pay
		sn.TFCChaffBytes = chaff
		sn.TFCControlBytes = ctrl
		sn.TFCHeaderBytes = hdr
		if pay > 0 {
			sn.TFCExpansionRatio = float64(pay+chaff+ctrl+hdr) / float64(pay)
		}
		if fmp, ok := e.serverTransport.(FallbackMetricsProvider); ok {
			fm := fmp.FallbackMetricsSnapshot()
			sn.FallbackMetrics = &fm
		}
		return sn
	}

	// Client snapshot.
	sn.NegotiatedFeatures = e.negotiatedFeatures.Load()
	if e.layered() && e.cfg.layout != nil {
		sn.ActiveLayoutVersion = e.cfg.layout.Version
		e.pathMu.Lock()
		if e.useLanePlan() {
			plan := e.currentLanePlanLocked()
			sn.SteadyLaneTarget = plan.TotalSteadyDesired
			sn.HotPathID = plan.HotPathID
		} else {
			sn.HotPathID = e.warm.hotPathID
			if sn.HotPathID == 0 && e.entryMgr != nil {
				for _, entry := range e.entryMgr.Entries() {
					if entry.StandbyMode == StandbyHot && entry.PathID != e.path.ActivePathID {
						sn.HotPathID = entry.PathID
						break
					}
				}
			}
		}
		e.pathMu.Unlock()
	}
	if e.dormant != nil {
		sn.DormantActive = e.dormant.IsDormant()
	}
	if e.entryMgr != nil {
		sn.CurrentEntry = e.entryMgr.ActiveEntry().Name
		sn.EntrySwitches = e.entryMgr.Switches()
	}
	sn.Lanes = make([]LaneStatsSnapshot, len(e.lanes))
	var maxP95 float64
	var pay, chaff, ctrl, hdr uint64
	for i, s := range e.lanes {
		sn.Lanes[i] = s.snapshot(now)
		sn.LatePongs += sn.Lanes[i].LatePongs
		if p95 := s.health.SojournP95Ms(); p95 > maxP95 {
			maxP95 = p95
		}
		if s.shaper != nil {
			ts := s.shaper.StatsSnapshot()
			pay += ts.PayloadBytes
			chaff += ts.ChaffBytes
			ctrl += ts.ControlBytes
			hdr += ts.HeaderBytes
			sn.AlignedBlocks += ts.AlignedBlocks
			sn.OversizePreservedBlocks += ts.OversizePreservedBlocks
			sn.FragmentedIPPackets += ts.FragmentedIPPackets
			sn.PaddingBytes += ts.PaddingBytes
			sn.GapChaffBytes += ts.GapChaffBytes
			sn.GapSuppressedCongestion += ts.GapSuppressedCongestion
			sn.GapSuppressedLoss += ts.GapSuppressedLoss
			sn.GapSuppressedBudget += ts.GapSuppressedBudget
		}
	}
	sn.QueueSojournP95Ms = maxP95
	sn.TFCPayloadBytes = pay
	sn.TFCChaffBytes = chaff
	sn.TFCControlBytes = ctrl
	sn.TFCHeaderBytes = hdr
	if pay > 0 {
		sn.TFCExpansionRatio = float64(pay+chaff+ctrl+hdr) / float64(pay)
	}
	return sn
}

func (e *Engine) trackConn(lc *laneConn) {
	e.connsMu.Lock()
	e.trackedConn[lc] = struct{}{}
	e.connsMu.Unlock()
}

func (e *Engine) untrackConn(lc *laneConn) {
	e.connsMu.Lock()
	delete(e.trackedConn, lc)
	e.connsMu.Unlock()
}

func (e *Engine) closeAllClientConns() {
	e.connsMu.Lock()
	list := make([]*laneConn, 0, len(e.trackedConn))
	for lc := range e.trackedConn {
		list = append(list, lc)
	}
	e.trackedConn = make(map[*laneConn]struct{})
	e.connsMu.Unlock()
	for _, lc := range list {
		lc.Close()
	}
}

func (e *Engine) refreshClientActiveLaneCount() {
	e.connsMu.Lock()
	defer e.connsMu.Unlock()
	var n int64
	for _, slot := range e.lanes {
		if slot.active.Load() != nil {
			n++
		}
	}
	e.stats.ActiveLanes.Store(n)
}

func (e *Engine) refreshServerTotalActiveLanes() {
	if e.peerTable != nil {
		e.connsMu.Lock()
		defer e.connsMu.Unlock()
		e.stats.ActiveLanes.Store(e.peerTable.TotalActiveLanes())
	}
}

// Run starts the engine (client or multi-listener server) until ctx is canceled.
func (e *Engine) Run(ctx context.Context) error {
	if e.cfg.Mode == ModeClient {
		return e.runClient(ctx)
	}

	listeners := make([]net.Listener, 0, len(e.cfg.ListenAddrs))
	for _, addr := range e.cfg.ListenAddrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		listeners = append(listeners, ln)
	}
	return e.ServeListeners(ctx, listeners)
}

// ServeListener runs the server engine on a single pre-opened net.Listener.
func (e *Engine) ServeListener(ctx context.Context, ln net.Listener) error {
	return e.ServeListeners(ctx, []net.Listener{ln})
}

// ServeListeners runs the server engine across one or more listeners sharing
// a single PeerTable and TUN device (Generic Multi-Entry -> Single-Exit).
func (e *Engine) ServeListeners(ctx context.Context, listeners []net.Listener) error {
	if e.cfg.Mode != ModeServer {
		return errors.New("ServeListeners requires server mode")
	}
	if len(listeners) == 0 {
		return errors.New("ServeListeners requires at least one listener")
	}

	e.runCtxMu.Lock()
	e.runCtx = ctx
	e.runCtxMu.Unlock()

	if err := e.peerTable.Start(ctx); err != nil {
		return err
	}

	var wg sync.WaitGroup

	// Shutdown watcher.
	go func() {
		<-ctx.Done()
		for _, ln := range listeners {
			_ = ln.Close()
		}
		_ = e.serverTransport.Close()
		e.peerTable.CloseAll()
		if e.tun != nil {
			_ = e.tun.Close()
		}
	}()

	if e.cfg.StatsInterval.Duration() > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.statsLogLoop(ctx)
		}()
	}

	// Single server TUN read loop routing outbound packets O(1) via PeerTable.LookupByIP.
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.serverTunReadLoop(ctx)
	}()

	// Accept loops for all listeners.
	for _, ln := range listeners {
		wg.Add(1)
		go func(l net.Listener) {
			defer wg.Done()
			for {
				conn, err := l.Accept()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					return
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					e.handleServerConn(ctx, c)
				}(conn)
			}
		}(ln)
	}

	wg.Wait()
	e.peerTable.CloseAll()
	return nil
}

func (e *Engine) handleServerConn(ctx context.Context, rawConn net.Conn) {
	addr := rawConn.LocalAddr().String()
	tConn, err := e.serverTransport.Handshake(ctx, rawConn)
	stage := ""
	if err != nil {
		stage = errorStage(err, StagePeerAuth)
	}
	e.stats.recordStage(addr, stage, true)
	if err != nil {
		// Unauthenticated probes / fallback mirrors are handled inside ServerTransport.
		return
	}

	stage = StagePeerAuth
	defer func() {
		if stage != "" {
			e.stats.recordStage(addr, stage, false)
		}
	}()
	peerID := tConn.PeerID()
	pc := e.peerTable.ActiveByID(peerID)
	if pc == nil {
		_ = tConn.Close()
		return
	}

	stage = StageLaneValidate
	isConnectIP := tConn.TransportName() == TransportConnectIP || e.isConnectIP()

	var (
		laneID    int
		sessionID uint64
		total     uint8
		reasm     *FragReassembler
	)

	if isConnectIP {
		if e.cfg.layout != nil {
			tConn.Close()
			return
		}
		laneID, sessionID = pc.PickConnectIPLane()
	} else {
		// Read encrypted initial CtrlLaneInit block (packed via TFC).
		_ = tConn.SetReadDeadline(time.Now().Add(e.cfg.HandshakeTimeout.Duration()))
		firstBlk, err := tConn.ReadBlock()
		if err != nil {
			if errors.Is(err, io.EOF) {
				e.stats.ProbeEOF.Add(1)
				stage = ""
			} else {
				_, fReason := classifyConnError(err, false)
				e.stats.FramingErrors.Add(1)
				e.stats.RecordFramingErrorReason(fReason)
			}
			_ = tConn.Close()
			return
		}
		_ = tConn.SetReadDeadline(time.Time{})

		reasm = NewFragReassembler(MaxPayloadSize)
		items, _, err := reasm.UnpackBlock(firstBlk)
		if err != nil || len(items) == 0 || items[0].SubType != SubControl {
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonDecode)
			_ = tConn.Close()
			return
		}
		// Never discard a CAP packed after LaneInit and then classify
		// the next Ping as a legacy installation.
		if e.cfg.layout != nil && (len(items) != 1 || reasm.InProgress()) {
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonDecode)
			tConn.Close()
			return
		}
		initMsg, err := DecodeCtrlLaneInit(items[0].Data)
		if err != nil {
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonDecode)
			_ = tConn.Close()
			return
		}
		if initMsg.PeerID != peerID {
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonAuth)
			_ = tConn.Close()
			return
		}
		if _, ok := VerifyLaneInitMAC(e.peerStore, initMsg); !ok {
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonAuth)
			_ = tConn.Close()
			return
		}
		laneID = int(initMsg.LaneID)
		sessionID = initMsg.SessionID
		total = initMsg.TotalLanes
	}

	if laneID >= 0 && laneID < len(pc.lanes) {
		TuneTCPConn(tConn.RawConn(), e.cfg.tuneFor(laneID, e.cfg.layout != nil, false))
	}
	if e.cfg.layout != nil {
		if laneID >= len(pc.lanes) || sessionID == 0 {
			tConn.Close()
			return
		}
		stage = StagePathCommit
		port := listenPort(addr)
		e.stageServer(pc, tConn, reasm, laneID, sessionID, total, e.cfg.ListenPaths[port], &stage)
		return
	}
	stage = StagePathCommit
	lc, slot, err := pc.AttachLane(laneID, sessionID, tConn)
	if err != nil {
		_ = tConn.Close()
		return
	}
	stage = ""
	defer pc.DetachLane(slot, lc)

	e.serverReadLoop(pc, lc, slot, reasm)
}

func (e *Engine) serverReadLoop(pc *PeerContext, lc *laneConn, slot *laneSlot, reasm *FragReassembler) {
	if !lc.connectIPMode && reasm == nil {
		reasm = NewFragReassembler(MaxPayloadSize)
	}
	for {
		block, err := lc.conn.ReadBlock()
		if err != nil {
			rReason, fReason := classifyConnError(err, false)
			lc.setCloseReason(rReason)
			if pc.ctx.Err() == nil && !lc.draining.Load() && !pc.IsRevoked() &&
				!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				e.stats.FramingErrors.Add(1)
				e.stats.RecordFramingErrorReason(fReason)
			}
			return
		}
		if pc.IsRevoked() {
			return
		}

		now := time.Now()
		lc.rxBytes.Add(int64(len(block)))
		lc.touch()
		slot.rxBytes.Add(int64(len(block)))

		// Pure RFC 9484 connect-ip mode: block is strictly an unmodified raw IP packet.
		if lc.connectIPMode {
			slot.received(lc, now)
			pc.ValidateAndDeliverInbound(lc, DecodedItem{
				SubType: SubIPComplete,
				Data:    block,
			})
			continue
		}

		items, _, err := reasm.UnpackBlock(block)
		if err != nil {
			lc.setCloseReason(ReconnectReasonProtocolDecode)
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonDecode)
			return
		}

		e.serverItems(pc, lc, slot, items, now)
	}
}

func (e *Engine) serverItems(pc *PeerContext, lc *laneConn, slot *laneSlot, items []DecodedItem, now time.Time) {
	// Record valid peer liveness ONLY after successful unpack AND at least one
	// non-chaff sub-entry (pure TFC chaff blocks [0x00]... must NEVER refresh
	// lastRxValidAt, or CBR chaff would mask active-TX 1-way blackholes).
	sawNonPongItem := false
	for _, item := range items {
		if item.SubType == SubControl {
			if len(item.Data) > 0 && isLivenessControlType(item.Data[0]) {
				sawNonPongItem = true
			}
			e.handleServerControl(pc, lc, slot, item.Data, now)
			continue
		}
		sawNonPongItem = true
		pc.ValidateAndDeliverInbound(lc, item)
	}
	if sawNonPongItem {
		slot.received(lc, now)
	}
}

func isLivenessControlType(op uint8) bool {
	switch op {
	case CtrlPong, CtrlPathState, CtrlFeatures, CtrlPathTelemetry,
		CtrlPathProbeReq, CtrlPathProbeData, CtrlPathProbeRes, CtrlLaneAdvisory:
		return false
	default:
		return true
	}
}

func (e *Engine) handleServerControl(pc *PeerContext, lc *laneConn, slot *laneSlot, payload []byte, now time.Time) {
	if len(payload) == 0 {
		return
	}
	switch payload[0] {
	case CtrlFeatures:
		e.handleServerFeatures(pc, lc, slot, payload)
		return
	case CtrlPathProbeReq:
		e.handleServerProbeReq(pc, lc, slot, payload, now)
		return
	case CtrlPathProbeData:
		e.handleServerProbeData(pc, lc, payload, now)
		return
	}
	if payload[0] == CtrlPathState {
		m, err := DecodeCtrlPathState(payload, true)
		if err != nil || m.Flags != PathSet || lc.connectIPMode {
			e.stats.InvalidPathFrames.Add(1)
			return
		}
		if ack, ok := pc.acceptSet(lc, m); ok {
			_ = lc.sendPath(ack.Flags, ack.PathID, ack.Value)
		} else {
			e.stats.recordStage(lc.conn.LocalAddr().String(), StagePathCommit, false)
		}
		return
	}
	if payload[0] == CtrlPing {
		if seq, mono, err := DecodeCtrlPing(payload); err == nil {
			_ = lc.sendControlNow(EncodeCtrlPong(seq, mono))
		}
		return
	}
	pc.sessionMu.Lock()
	if lc.laneID != slot.id || slot.id < 0 || slot.id >= len(pc.lanes) || pc.lanes[slot.id] != slot || !pc.dedup.AcceptsSession(lc.sessionID) || !slot.current(lc) {
		pc.sessionMu.Unlock()
		return
	}
	switch payload[0] {
	case CtrlPong:
		seq, echoMonoNs, err := DecodeCtrlPong(payload)
		if err == nil {
			if _, ok := slot.health.OnPong(seq, echoMonoNs, now); ok && !lc.Verified() {
				lc.ready.Store(uint32(Verified))
				slot.refreshLocked(now)
			}
		}
	case CtrlKeepalive:
		// Liveness already refreshed via lc.touch() + OnRxValid.
	case CtrlDrain:
		if id, err := DecodeCtrlDrain(payload); err == nil && int(id) == slot.id {
			lc.draining.Store(true)
			slot.disconnectLocked(lc)
			pc.sessionMu.Unlock()
			lc.limitDrain(e.cfg.DrainMax.Duration())
			pc.refreshActiveLaneCount()
			return
		}
	case CtrlDormant:
		dormant, _, err := DecodeCtrlDormant(payload)
		if err == nil && lc.canSend() {
			pc.setDormantLocked(dormant, now)
		}
	}
	pc.sessionMu.Unlock()
}

func (e *Engine) serverTunReadLoop(ctx context.Context) {
	bufSize := e.tun.MTU() + 128
	if bufSize < 2048 {
		bufSize = 2048
	}
	readBuf := make([]byte, bufSize)

	for {
		n, err := e.tun.ReadPacket(readBuf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("server tun read error: %v", err)
			continue
		}
		if n <= 0 {
			continue
		}

		pkt := make([]byte, n)
		copy(pkt, readBuf[:n])

		_, dstIP, ok := ExtractIPv4SrcDst(pkt)
		if !ok {
			e.stats.UnknownDstDrops.Add(1)
			continue
		}
		pc := e.peerTable.LookupByIP(dstIP)
		if pc == nil {
			e.stats.UnknownDstDrops.Add(1)
			continue
		}
		pc.RouteOutboundPacket(pkt)
	}
}

// --- Client Engine ---

func (e *Engine) runClient(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.runCtxMu.Lock()
	e.runCtx = ctx
	e.runCtxMu.Unlock()

	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		_ = e.clientTransport.Close()
		e.closeAllClientConns()
		e.broadcastWake()
		if e.tun != nil {
			_ = e.tun.Close()
		}
	}()

	if e.layered() {
		if err := e.bootstrap(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if e.layered() {
			wg.Add(1)
			go func() { defer wg.Done(); e.pathLoop(ctx) }()
		}
	}
	if e.cfg.StatsInterval.Duration() > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.statsLogLoop(ctx)
		}()
	}

	// Start per-lane TFC shaper, staggered dial maintainer, and outbound writer.
	staggeredDelays := e.lifecycle.StaggeredDialDelays(len(e.lanes))
	for i, slot := range e.lanes {
		if slot.shaper != nil {
			if slot.active.Load() == nil {
				slot.shaper.SetDormant(true)
			}
			wg.Add(1)
			go func(s *laneSlot) {
				defer wg.Done()
				_ = s.shaper.Run(ctx)
			}(slot)
		}
		initialDelay := time.Duration(0)
		if i < len(staggeredDelays) {
			initialDelay = staggeredDelays[i]
		}
		if e.layered() {
			spec := e.cfg.layout.Lanes[i]
			mode := e.entryFor(spec.PathID).StandbyMode
			if mode == StandbyCold || mode != StandbyPrimary && slot.isBulk {
				initialDelay = 0
			}
		}
		wg.Add(2)
		go func(s *laneSlot, delay time.Duration) {
			defer wg.Done()
			e.clientLaneMaintainLoop(ctx, s, delay)
		}(slot, initialDelay)
		go func(s *laneSlot) {
			defer wg.Done()
			e.clientLaneWriteLoop(ctx, s)
		}(slot)
	}

	wg.Add(1)
	go func() { defer wg.Done(); e.clientHealthLoop(ctx) }()
	if e.cfg.TCPMetrics.Enabled || e.cfg.EntryFailover.AdaptivePrimary {
		wg.Add(1)
		go func() { defer wg.Done(); e.clientMetricsLoop(ctx) }()
	}
	// Dormant evaluation loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.clientDormantLoop(ctx)
	}()

	// Multi-entry standby probe & idle-aware failback loop.
	if !e.layered() && len(e.entryMgr.Entries()) > 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.entryMgr.StandbyProbeLoop(
				ctx,
				func() bool { return e.dormant.StandbyProbesAllowed() },
				func(pCtx context.Context, entry EntryConfig) bool {
					return e.probeStandbyEntry(pCtx, entry)
				},
				func() float64 { return e.currentThroughputKBps() },
				func(newEntry EntryConfig) {
					e.migrateLanesToEntry(ctx, newEntry, true)
				},
			)
		}()
	}

	// Client TUN reader loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.clientTunReadLoop(ctx)
	}()

	wg.Wait()
	e.pathMu.Lock()
	e.clearHeldLocked()
	e.pathMu.Unlock()
	for _, slot := range e.lanes {
		slot.discardQueued()
	}
	return nil
}

func (e *Engine) wakeChannel() <-chan struct{} {
	e.wakeMu.Lock()
	ch := e.wakeCondCh
	e.wakeMu.Unlock()
	return ch
}

func (e *Engine) broadcastWake() {
	e.wakeMu.Lock()
	close(e.wakeCondCh)
	e.wakeCondCh = make(chan struct{})
	e.wakeMu.Unlock()
}

var reconnectBackoffs = []time.Duration{
	150 * time.Millisecond,
	400 * time.Millisecond,
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
}

func (e *Engine) clientLaneShouldBeOpen(slot *laneSlot) bool {
	if e.legacy.Load() && slot.id != 0 {
		return false
	}
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	if e.dormant.IsDormant() {
		return e.dormantAllows(slot)
	}
	if !e.layered() {
		return true
	}
	spec := e.cfg.layout.Lanes[slot.id]
	state := e.path
	if state.CommittedGen == 0 && state.Pending != nil {
		return false
	}
	if e.useLanePlan() {
		if state.ActivePathID == 0 {
			if spec.Role != RoleExpress {
				return false
			}
			if e.entryFor(spec.PathID).StandbyMode != StandbyCold {
				return true
			}
			return e.warm.requested[spec.PathID] && (!e.stats.CommonFailure.Load() || e.sendPath.Load() == 0)
		}
		plan := e.currentLanePlanLocked()
		if e.waking {
			return spec.PathID == state.ActivePathID && plan.IsSteadyDesired(slot.id)
		}
		return plan.ShouldBeOpen(slot.id)
	}
	if spec.PathID == state.ActivePathID {
		return true
	}
	if e.waking {
		return false
	}
	if spec.Role != RoleExpress {
		return false
	}
	if e.entryFor(spec.PathID).StandbyMode != StandbyCold {
		return true
	}
	return e.warm.requested[spec.PathID] && (!e.stats.CommonFailure.Load() || e.sendPath.Load() == 0)
}

// Caller holds pathMu. A surviving Bulk is retained, never redialed.
func (e *Engine) dormantAllows(slot *laneSlot) bool {
	if !e.dormant.IsDormant() {
		return true
	}
	if !e.dormant.Lane0Active() {
		return false
	}
	if !e.layered() {
		return !slot.bulkRole(0)
	}
	spec := e.cfg.layout.Lanes[slot.id]
	return spec.PathID == e.path.ActivePathID && spec.Role == RoleExpress
}

func (e *Engine) clientLaneMaintainLoop(ctx context.Context, slot *laneSlot, initialDelay time.Duration) {
	if initialDelay > 0 {
		timer := time.NewTimer(initialDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	backoffIdx := 0

	for {
		if ctx.Err() != nil {
			return
		}

		wCh := e.wakeChannel()
		if !e.clientLaneShouldBeOpen(slot) {
			select {
			case <-ctx.Done():
				return
			case <-slot.reconnectCh:
				backoffIdx = 0
			case <-wCh:
				// Fast wakeup redial for bulk lanes after dormancy (0..50ms default).
				if slot.isBulk && !e.layered() {
					delay := e.lifecycle.NextWakeDialDelay(slot.id)
					if delay > 0 {
						t := time.NewTimer(delay)
						select {
						case <-ctx.Done():
							t.Stop()
							return
						case <-t.C:
						}
					}
				}
				backoffIdx = 0
			}
			continue
		}

		if slot.active.Load() == nil {
			entry := e.entryMgr.ActiveEntry()
			var lc *laneConn
			var err error
			if e.layered() {
				entry = e.entryFor(e.cfg.layout.Lanes[slot.id].PathID)
				err = e.negotiate(ctx, slot, entry, nil, false)
				if err == nil {
					backoffIdx = 0
					continue
				}
				var hotChanged bool
				e.pathMu.Lock()
				if !slot.isBulk && !errors.Is(err, errValidation) {
					if e.useLanePlan() && entry.PathID != e.path.ActivePathID {
						prevHot := e.warm.hotPathID
						e.warm.failed[entry.PathID] = true
						e.warm.requested[entry.PathID] = false
						e.recomputeLanePlanLocked()
						hotChanged = e.warm.hotPathID != prevHot && e.warm.hotPathID != 0
						if e.sendPath.Load() == 0 {
							e.requestColdLocked(true)
						}
					} else if entry.StandbyMode == StandbyCold {
						e.warm.failed[entry.PathID] = true
						if e.warm.requested[entry.PathID] || e.sendPath.Load() == 0 {
							e.requestColdLocked(e.sendPath.Load() == 0)
						}
					}
				}
				if e.waking && entry.PathID == e.path.ActivePathID {
					e.waking = false
					e.broadcastWake()
				}
				e.pathMu.Unlock()
				if hotChanged {
					e.broadcastWake()
				}
				if errors.Is(err, ErrTopologyMismatch) {
					log.Printf("%v on %s", err, entry.Name)
				}
			} else {
				lc, err = e.dialClientLane(ctx, slot, entry)
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				// On dial failure, check if enough lanes are unhealthy to fail over immediately!
				e.evaluateClientEntryFailover(ctx, entry.Name, !slot.isBulk)

				delay := reconnectBackoffs[backoffIdx]
				if backoffIdx < len(reconnectBackoffs)-1 {
					backoffIdx++
				}
				wCh := e.wakeChannel()
				// A different path's SET or cold request must not restart a failed
				// dial's backoff. A targeted repair still wakes this slot immediately.
				if e.layered() {
					wCh = nil
				}
				select {
				case <-ctx.Done():
					return
				case <-wCh:
					backoffIdx = 0
				case <-slot.reconnectCh:
					backoffIdx = 0
				case <-time.After(delay):
				}
				continue
			}

			// Re-check dormancy or entry change in case state changed while dialing.
			if !e.clientLaneShouldBeOpen(slot) || entry.Name != e.entryMgr.ActiveEntry().Name {
				lc.Close()
				e.untrackConn(lc)
				continue
			}

			backoffIdx = 0
			e.installClientLaneConn(ctx, slot, lc, false)
		}

		wCh = e.wakeChannel()
		select {
		case <-ctx.Done():
			return
		case <-slot.reconnectCh:
		case <-wCh:
		case <-time.After(1 * time.Second):
		}
	}
}

func (e *Engine) installClientLaneConn(ctx context.Context, slot *laneSlot, lc *laneConn, planned bool) {
	slot.mu.Lock()
	lc.onWriteError = func() { e.detachClientConnOnError(ctx, slot, lc) }
	old := slot.installLocked(lc, e.dormant.IsDormant())
	e.syncSlotBlockBudget(slot, lc.pathID)
	slot.mu.Unlock()
	e.startClientReader(ctx, slot, lc, old, planned, nil)
}

func (e *Engine) startClientReader(ctx context.Context, slot *laneSlot, lc, old *laneConn, planned bool, r *FragReassembler) {
	e.refreshClientActiveLaneCount()
	slot.notifyReady()
	go func() {
		e.clientReadLoop(ctx, lc, slot, r)
		e.detachClientConnOnError(ctx, slot, lc)
		e.untrackConn(lc)
	}()
	// Post-publish v1.3 CtrlFeatures (0x08) negotiation: strictly AFTER path
	// verification and reader startup, never during candidate handshake, and
	// never on connect-ip or legacy peers.
	if !lc.connectIPMode && !e.legacy.Load() {
		go e.sendFeaturesOffer(ctx, lc)
	}
	if e.dormant.IsDormant() && lc.canSend() {
		e.syncDormant(time.Now())
	}
	if old != nil && old != lc {
		if planned {
			_ = old.sendControlNow(EncodeCtrlDrain(uint8(slot.id)))
			go e.drainAndClose(ctx, old)
		} else {
			old.Close()
		}
	}
}

func (e *Engine) dialClientLane(ctx context.Context, slot *laneSlot, entry EntryConfig) (*laneConn, error) {
	tConn, err := e.clientTransport.Dial(ctx, entry)
	if err != nil {
		if ctx.Err() == nil {
			e.dialFailure(entry.PathID, errorStage(err, StageTCPDial))
		}
		return nil, err
	}

	tune := e.cfg.tuneFor(slot.id, e.layered(), false)
	TuneTCPConn(tConn.RawConn(), tune)

	isConnectIP := tConn.TransportName() == TransportConnectIP || e.isConnectIP()
	rollTarget := e.lifecycle.NewRollTarget()
	session := e.SessionID()
	total := uint8(e.cfg.Lanes)
	if e.legacy.Load() {
		total = 1
	}
	lc := newLaneConn(slot, e.cfg.PeerID, session, entry.Name, tConn, isConnectIP, rollTarget)
	lc.syncSocketTelemetry(tune)

	// Send authenticated CtrlLaneInit carrying peerID + HMAC + laneID + totalLanes + sessionID
	// (strictly skipped in pure RFC 9484 connect-ip mode!).
	if !isConnectIP {
		mac := ComputeLaneInitMAC(e.clientToken, e.cfg.PeerID, uint8(slot.id), total, session)
		initBytes, err := EncodeCtrlLaneInit(CtrlLaneInitMsg{
			PeerID:     e.cfg.PeerID,
			TokenHMAC:  mac,
			LaneID:     uint8(slot.id),
			TotalLanes: total,
			SessionID:  session,
		})
		if err != nil {
			lc.Close()
			return nil, err
		}
		if err := lc.sendControlNow(initBytes); err != nil {
			if ctx.Err() == nil {
				e.dialFailure(entry.PathID, StageLaneWrite)
			}
			lc.Close()
			return nil, &StageError{Stage: StageLaneWrite, Err: fmt.Errorf("send CtrlLaneInit: %w", err)}
		}
	}

	e.trackConn(lc)
	return lc, nil
}

const maxShaperBulkDepth = 4

func (s *laneSlot) shaperBulkSaturated() bool {
	if s.shaper == nil {
		return false
	}
	limit := min(cap(s.shaper.inCh), maxShaperBulkDepth)
	if limit <= 0 {
		limit = 1
	}
	return len(s.shaper.inCh) >= limit
}

// enqueueBulkWithACKPreemption forwards bulkItem to slot.shaper.inCh without
// head-of-line blocking slot.ackCh: any arriving priority ACK immediately
// preempts and forwards to slot.shaper.ackInCh.
func (s *laneSlot) enqueueBulkWithACKPreemption(
	ctx context.Context,
	bulkItem queuedItem,
	dispatchACK func(outboundPacket) bool,
) error {
	select {
	case s.shaper.inCh <- bulkItem:
		s.shaper.enqueuedDemandBytes.Add(uint64(itemWireApprox(bulkItem.TFCItem)))
		return nil
	default:
	}
	for {
		if s.ackCh != nil {
			select {
			case ackPkt := <-s.ackCh:
				if !dispatchACK(ackPkt) {
					return ctx.Err()
				}
				continue
			default:
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ackPkt := <-s.ackCh:
			if !dispatchACK(ackPkt) {
				return ctx.Err()
			}
		case s.shaper.inCh <- bulkItem:
			s.shaper.enqueuedDemandBytes.Add(uint64(itemWireApprox(bulkItem.TFCItem)))
			return nil
		}
	}
}

func (e *Engine) clientLaneWriteLoop(ctx context.Context, slot *laneSlot) {
	slot.writeLoopRunning.Store(true)
	defer slot.writeLoopRunning.Store(false)

	rollCheckPeriod := 2 * time.Second
	if minAge := e.cfg.Lifecycle.RollAgeMin; minAge > 0 && minAge/4 < rollCheckPeriod {
		rollCheckPeriod = minAge / 4
		if rollCheckPeriod < 25*time.Millisecond {
			rollCheckPeriod = 25 * time.Millisecond
		}
	}
	rollTicker := time.NewTicker(rollCheckPeriod)
	defer rollTicker.Stop()

	dispatchClientPkt := func(pkt outboundPacket) bool {
		lc := slot.active.Load()
		if lc == nil || !slot.isHealthyForSend() {
			// If waking from close_all dormancy on Lane 0, briefly wait for cold dial.
			if !slot.isBulk && e.dormant.Mode() == DormantModeCloseAll && e.dormant.Lane0Active() {
				lc = e.waitForColdWakeLane0(ctx, slot)
			}
		}
		if lc == nil || !slot.accepts(pkt) {
			if !failoverPacketAcrossLanes(e.lanes, slot, pkt, e.enqueueClientOnSlot) {
				e.stats.NoHealthyConnDrops.Add(1)
				recordPacketDrop(e.stats, nil, pkt)
			}
			return true
		}

		if e.isConnectIP() {
			lc, n, err := lc.writeOnSlot(shapedBlock{data: pkt.data, owner: pkt.owner, epoch: pkt.epoch, items: []queuedItem{pkt.queued()}, starts: []time.Time{pkt.enqueuedAt}})
			pkt.release()
			if err != nil {
				_, fReason := classifyConnError(err, true)
				e.stats.FramingErrors.Add(1)
				e.stats.RecordFramingErrorReason(fReason)
				return true
			}
			slot.txBytes.Add(int64(n))
			if shouldRoll, _ := e.lifecycle.ShouldRoll(lc.rollTarget, lc.createdAt, time.Now(), lc.txBytes.Load(), lc.rxBytes.Load()); shouldRoll {
				e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
			}
			return true
		}

		item := pkt.queued()
		if pkt.isACK {
			if err := slot.shaper.enqueueACK(ctx, item); err != nil {
				pkt.release()
				return false
			}
			return true
		}
		return true
	}

	dispatchACKOnly := func(ackPkt outboundPacket) bool {
		ackPkt.isACK = true
		return dispatchClientPkt(ackPkt)
	}

	ackBurst := 0
	for {
		// Keep TFCShaper's bulk FIFO shallow (<= maxShaperBulkDepth) so live
		// Bulk backlog stays in slot.fairQ under ComputeQueueBudgets + DRR, and
		// never block slot.ackCh while waiting for shaper bulk capacity.
		if !e.isConnectIP() && slot.shaperBulkSaturated() {
			if slot.ackCh != nil {
				select {
				case ackPkt := <-slot.ackCh:
					ackBurst++
					if !dispatchACKOnly(ackPkt) {
						return
					}
					continue
				default:
				}
			}
			select {
			case <-ctx.Done():
				return
			case ackPkt := <-slot.ackCh:
				ackBurst++
				if !dispatchACKOnly(ackPkt) {
					return
				}
			case <-slot.shaper.bulkDrainCh:
			case now := <-rollTicker.C:
				lc := slot.active.Load()
				if lc != nil && !e.dormant.IsDormant() {
					if shouldRoll, _ := e.lifecycle.ShouldRoll(lc.rollTarget, lc.createdAt, now, lc.txBytes.Load(), lc.rxBytes.Load()); shouldRoll {
						e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
					}
				}
			}
			continue
		}

		var pkt outboundPacket
		var ok bool
		pkt, ok = slot.popNextOutboundNonBlocking(&ackBurst)
		if !ok {
			select {
			case <-ctx.Done():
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
			case now := <-rollTicker.C:
				lc := slot.active.Load()
				if lc == nil || e.dormant.IsDormant() {
					continue
				}
				if shouldRoll, _ := e.lifecycle.ShouldRoll(lc.rollTarget, lc.createdAt, now, lc.txBytes.Load(), lc.rxBytes.Load()); shouldRoll {
					e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
				}
				continue
			}
		}

		if e.isConnectIP() || pkt.isACK {
			if !dispatchClientPkt(pkt) {
				return
			}
			continue
		}

		lc := slot.active.Load()
		if lc == nil || !slot.isHealthyForSend() {
			if !slot.isBulk && e.dormant.Mode() == DormantModeCloseAll && e.dormant.Lane0Active() {
				lc = e.waitForColdWakeLane0(ctx, slot)
			}
		}
		if lc == nil || !slot.accepts(pkt) {
			if !failoverPacketAcrossLanes(e.lanes, slot, pkt, e.enqueueClientOnSlot) {
				e.stats.NoHealthyConnDrops.Add(1)
				recordPacketDrop(e.stats, nil, pkt)
			}
			continue
		}

		item := pkt.queued()
		if err := slot.enqueueBulkWithACKPreemption(ctx, item, dispatchACKOnly); err != nil {
			pkt.release()
			return
		}
	}
}

func (e *Engine) waitForColdWakeLane0(ctx context.Context, slot *laneSlot) *laneConn {
	timeout := e.cfg.DialTimeout.Duration()
	if timeout <= 0 || timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		if lc := slot.active.Load(); lc != nil && slot.isHealthyForSend() {
			return lc
		}
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			return slot.active.Load()
		case <-slot.readyCh:
			if lc := slot.active.Load(); lc != nil && slot.isHealthyForSend() {
				return lc
			}
		}
	}
}

func (e *Engine) emitClientShapedBlock(slot *laneSlot, b shapedBlock) error {
	lc, n, err := slot.emitBlock(b, e.lanes, e.enqueueClientOnSlot, e.stats)
	if err != nil {
		e.runCtxMu.RLock()
		ctx := e.runCtx
		e.runCtxMu.RUnlock()
		if ctx != nil && ctx.Err() == nil && !lc.draining.Load() {
			_, fReason := classifyConnError(err, true)
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(fReason)
		}
		return nil
	}
	if n == 0 {
		return nil
	}
	slot.txBytes.Add(int64(n))
	now := time.Now()
	if !e.dormant.IsDormant() && slot.active.Load() == lc {
		if shouldRoll, _ := e.lifecycle.ShouldRoll(lc.rollTarget, lc.createdAt, now, lc.txBytes.Load(), lc.rxBytes.Load()); shouldRoll {
			e.runCtxMu.RLock()
			ctx := e.runCtx
			e.runCtxMu.RUnlock()
			if ctx != nil {
				e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
			}
		}
	}
	return nil
}

func (e *Engine) detachClientConnOnError(ctx context.Context, slot *laneSlot, lc *laneConn) {
	if slot.disconnect(lc) {
		e.refreshClientActiveLaneCount()
		if ctx.Err() == nil && !lc.draining.Load() && e.clientLaneShouldBeOpen(slot) {
			e.stats.LaneReconnects.Add(1)
			e.stats.RecordReconnectReason(lc.takeCloseReason(ReconnectReasonOther))
			if e.pathQuality != nil && lc.pathID != 0 {
				e.pathQuality.RecordReconnect(lc.pathID, time.Now())
			}
			e.evaluateClientEntryFailover(ctx, lc.entryName, !slot.isBulk)
			select {
			case slot.reconnectCh <- struct{}{}:
			default:
			}
		}
	}
	lc.Close()
}

func (e *Engine) clientHealthLoop(ctx context.Context) {
	tick := healthEvalInterval(e.cfg.Health)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			var missedPath uint8
			anyBlackholed := false
			lane0Blackholed := false

			var blackholedSlots []*laneSlot
			var blackholedEntry string
			for _, slot := range e.lanes {
				lc, act := slot.evaluate(now)
				if lc != nil && (act.Reason == "pong_timeout_retry" || act.Reason == "pong_timeout_blackholed" || act.Reason == "pong_timeout_tcp_progress_soft_replace") && uint32(lc.pathID) == e.sendPath.Load() {
					missedPath = lc.pathID
				}
				if lc != nil && act.SoftReplace {
					e.triggerLaneReplacement(ctx, slot, lc, ReplaceLatePong)
				}
				if act.State == LaneBlackholed && act.StateChanged && slot.disconnect(lc) {
					anyBlackholed = true
					blackholedEntry = lc.entryName
					if !slot.isBulk {
						lane0Blackholed = true
					}
					lc.setCloseReason(ReconnectReasonBlackhole)
					e.stats.BlackholeDetections.Add(1)
					if e.pathQuality != nil && lc.pathID != 0 {
						e.pathQuality.RecordBlackhole(lc.pathID, now)
					}
					lc.draining.Store(true)
					e.refreshClientActiveLaneCount()
					go lc.Close()
					blackholedSlots = append(blackholedSlots, slot)
				}
			}

			e.evaluateClientSoftReplace(ctx, now)

			if e.layered() {
				e.warmupTick(now, missedPath)
			}
			if anyBlackholed {
				// Switch active entry FIRST if threshold met, so redials target the new healthy entry.
				e.evaluateClientEntryFailover(ctx, blackholedEntry, lane0Blackholed)
				for _, slot := range blackholedSlots {
					if e.clientLaneShouldBeOpen(slot) {
						e.stats.LaneReconnects.Add(1)
						e.stats.RecordReconnectReason(ReconnectReasonBlackhole)
						select {
						case slot.reconnectCh <- struct{}{}:
						default:
						}
					}
				}
			}
		}
	}
}

func (e *Engine) evaluateClientEntryFailover(ctx context.Context, failedEntryName string, lane0Down bool) {
	if e.layered() || e.entryMgr == nil || len(e.entryMgr.Entries()) <= 1 || e.dormant.IsDormant() {
		return
	}
	if failedEntryName != "" && e.entryMgr.ActiveEntry().Name != failedEntryName {
		// Stale failure from an entry we have already failed over away from.
		return
	}
	expected := 0
	unhealthy := 0
	lane0Blackholed := lane0Down
	for _, slot := range e.lanes {
		if !e.clientLaneShouldBeOpen(slot) {
			continue
		}
		expected++
		st := slot.health.State()
		if slot.active.Load() == nil || st == LaneBlackholed {
			unhealthy++
			if !slot.isBulk && st == LaneBlackholed {
				lane0Blackholed = true
			}
		}
	}
	if !e.entryMgr.ShouldFailover(lane0Blackholed, unhealthy, expected) {
		return
	}
	newEntry, switched := e.entryMgr.TriggerFailover(failedEntryName, time.Now())
	if !switched {
		return
	}
	go e.migrateLanesToEntry(ctx, newEntry, false)
}

// migrateLanesToEntry migrates all active lanes (Lane 0 first!) to newEntry
// while keeping the EXACT SAME peerID and sessionID so the single exit server
// preserves inner TCP sessions without NAT or dedup disruption.
func (e *Engine) migrateLanesToEntry(ctx context.Context, newEntry EntryConfig, planned bool) {
	if !e.migrating.CompareAndSwap(false, true) {
		return
	}
	defer e.migrating.Store(false)

	e.migrateMu.Lock()
	defer e.migrateMu.Unlock()

	// Migrate Lane 0 first so inner TCP ACKs & control packets recover immediately.
	for _, slot := range e.lanes {
		if ctx.Err() != nil {
			return
		}
		if !e.clientLaneShouldBeOpen(slot) {
			continue
		}
		if cur := slot.active.Load(); cur != nil && cur.entryName == newEntry.Name && slot.isHealthyForSend() {
			continue
		}
		replacement, err := e.dialClientLane(ctx, slot, newEntry)
		if err != nil {
			// Signal maintainer loop to retry on the newly selected active entry.
			select {
			case slot.reconnectCh <- struct{}{}:
			default:
			}
			continue
		}
		e.installClientLaneConn(ctx, slot, replacement, planned)
	}
}

func (e *Engine) probeStandbyEntry(ctx context.Context, entry EntryConfig) bool {
	probeCtx, cancel := context.WithTimeout(ctx, e.cfg.DialTimeout.Duration())
	defer cancel()
	tConn, err := e.clientTransport.Dial(probeCtx, entry)
	if err != nil {
		return false
	}
	_ = tConn.Close()
	return true
}

func (e *Engine) currentThroughputKBps() float64 {
	now := time.Now()
	totalBytes := e.stats.TxBytes.Load() + e.stats.RxBytes.Load()

	e.throughputMu.Lock()
	defer e.throughputMu.Unlock()

	elapsed := now.Sub(e.lastSampleAt).Seconds()
	if elapsed >= 0.25 {
		delta := uint64(0)
		if totalBytes >= e.lastSampleB {
			delta = totalBytes - e.lastSampleB
		}
		e.sampled = true
		e.lastKBps = (float64(delta) / 1024.0) / elapsed
		e.lastSampleAt = now
		e.lastSampleB = totalBytes
	}
	return e.lastKBps
}

func (e *Engine) clientDormantLoop(ctx context.Context) {
	interval := 500 * time.Millisecond
	if da := e.cfg.Lifecycle.DormantAfter; da > 0 && da/4 < interval {
		interval = da / 4
		if interval < 20*time.Millisecond {
			interval = 20 * time.Millisecond
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			tr := e.dormant.Evaluate(now)
			if tr.Changed {
				e.applyDormantTransition(ctx, tr, now)
			}
		}
	}
}

// On wake the active path gets the first dial attempts. A failed
// attempt also releases standby maintenance so recovery cannot stall.
func (e *Engine) activeRestoredLocked() bool {
	if e.useLanePlan() {
		plan := e.currentLanePlanLocked()
		for _, id := range e.cfg.layout.ByPath[e.path.ActivePathID] {
			if plan.IsSteadyDesired(int(id)) && e.lanes[id].usable() == nil {
				return false
			}
		}
		return true
	}
	for _, id := range e.cfg.layout.ByPath[e.path.ActivePathID] {
		if e.lanes[id].usable() == nil {
			return false
		}
	}
	return true
}

func (e *Engine) applyDormantTransition(ctx context.Context, tr DormantTransition, now time.Time) {
	if !tr.Changed {
		return
	}

	e.pathMu.Lock()
	if tr.Dormant != e.dormant.IsDormant() {
		e.pathMu.Unlock()
		return
	}
	e.waking = !tr.Dormant && e.layered() && !e.activeRestoredLocked()
	e.pathMu.Unlock()
	e.syncDormant(now)
}

// Re-evaluate the survivor after a dormant Express has been restored.
func (e *Engine) syncDormant(now time.Time) {
	e.pathMu.Lock()
	dormant := e.dormant.IsDormant()
	mode := e.dormant.Mode()
	v := e.viewLocked()
	keep := v.express(0)
	// Until ACK there is no send view. Keep existing connections so the
	// controller can finish the switch, then trim using the committed path.
	if dormant && mode == DormantModeKeepLane0 && e.layered() && e.sendPath.Load() == 0 {
		e.refreshLocked(now)
		e.pathMu.Unlock()
		return
	}
	if dormant && mode == DormantModeCloseAll {
		keep = nil
	}
	var notify *laneConn
	if keep != nil {
		notify = keep.active.Load()
	}
	var closeList []*laneConn
	if dormant {
		for _, s := range e.lanes {
			if s == keep {
				continue
			}
			if old := s.active.Load(); old != nil && s.disconnectLocked(old) {
				old.draining.Store(true)
				closeList = append(closeList, old)
			}
		}
	}
	e.refreshLocked(now)
	e.pathMu.Unlock()
	for _, old := range closeList {
		_ = old.sendControlNow(EncodeCtrlDrain(uint8(old.laneID)))
		old.Close()
	}
	if notify != nil {
		_ = notify.sendControlNow(EncodeCtrlDormant(dormant, mode))
	}
	e.refreshClientActiveLaneCount()
	e.broadcastWake()
}

func (e *Engine) triggerMakeBeforeBreakRoll(ctx context.Context, slot *laneSlot, target *laneConn) bool {
	return e.triggerLaneReplacement(ctx, slot, target, ReplaceLifecycle)
}

func (e *Engine) softReplaceCooldown() time.Duration {
	cd := 5 * e.cfg.Health.EffectiveSoftReplaceAfter()
	if cd < 2*time.Second {
		cd = 2 * time.Second
	}
	if cd > 10*time.Second {
		cd = 10 * time.Second
	}
	return cd
}

func (e *Engine) triggerLaneReplacement(ctx context.Context, slot *laneSlot, target *laneConn, reason ReplaceReason) bool {
	if target == nil || ctx == nil || ctx.Err() != nil || slot.active.Load() != target || !e.clientLaneShouldBeOpen(slot) {
		return false
	}
	if e.layered() && (e.stats.CommonFailure.Load() || time.Since(time.Unix(0, e.lastHandshake.Load())) < e.cfg.EntryFailover.HandshakeQuietWindow.Duration()) {
		return false
	}
	pathIdx := target.pathID
	if int(pathIdx) >= len(e.softReplacing) {
		pathIdx = 0
	}
	var prevSoftLast int64
	if reason.isSoft() {
		nowNs := time.Now().UnixNano()
		prevSoftLast = e.softReplaceLast[pathIdx].Load()
		if prevSoftLast != 0 && time.Duration(nowNs-prevSoftLast) < e.softReplaceCooldown() {
			return false
		}
		if !e.softReplacing[pathIdx].CompareAndSwap(false, true) {
			return false
		}
		e.softReplaceLast[pathIdx].Store(nowNs)
	}
	if !slot.rolling.CompareAndSwap(false, true) {
		if reason.isSoft() {
			e.softReplaceLast[pathIdx].Store(prevSoftLast)
			e.softReplacing[pathIdx].Store(false)
		}
		return false
	}
	go func() {
		defer func() {
			slot.rolling.Store(false)
			if reason.isSoft() {
				e.softReplacing[pathIdx].Store(false)
			}
			// A failure during MBB may already have consumed the reconnect
			// signal while this goroutine still owned the slot.
			if e.layered() && slot.active.Load() == nil {
				select {
				case slot.reconnectCh <- struct{}{}:
				default:
				}
			}
		}()
		if e.layered() {
			if err := e.negotiateOwned(ctx, slot, e.entryFor(target.pathID), target, false); err == nil {
				e.stats.LaneRolls.Add(1)
				if reason.isSoft() {
					e.stats.SoftReplacements.Add(1)
					e.stats.RecordReconnectReason(ReconnectReasonSoftReplace)
				} else {
					e.stats.RecordReconnectReason(ReconnectReasonLifecycleRoll)
				}
			} else if errors.Is(err, ErrTopologyMismatch) {
				log.Printf("%v on lane %d", err, slot.id)
			}
			return
		}
		replacement, err := e.dialClientLane(ctx, slot, e.entryMgr.ActiveEntry())
		if err != nil {
			if reason.isSoft() {
				e.stats.RecordReconnectReason(ReconnectReasonMBBFailure)
			}
			return
		}
		e.stats.LaneRolls.Add(1)
		if reason.isSoft() {
			e.stats.SoftReplacements.Add(1)
			e.stats.RecordReconnectReason(ReconnectReasonSoftReplace)
		} else {
			e.stats.RecordReconnectReason(ReconnectReasonLifecycleRoll)
		}
		e.installClientLaneConn(ctx, slot, replacement, true)
	}()
	return true
}

func (e *Engine) drainAndClose(ctx context.Context, old *laneConn) {
	e.drainAndCloseWithFloor(ctx, old, 0)
}

func (e *Engine) drainAndCloseWithFloor(ctx context.Context, old *laneConn, minIdleFloor time.Duration) {
	drainStart := time.Now()
	idleLimit := e.cfg.DrainIdle.Duration()
	if minIdleFloor > idleLimit {
		idleLimit = minIdleFloor
	}
	maxLimit := e.cfg.DrainMax.Duration()
	if maxLimit > 0 && idleLimit > maxLimit {
		idleLimit = maxLimit
	}
	poll := 200 * time.Millisecond
	if idleLimit > 0 && idleLimit/4 < poll {
		poll = idleLimit / 4
		if poll < 10*time.Millisecond {
			poll = 10 * time.Millisecond
		}
	}

	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			old.Close()
			return
		case <-ticker.C:
			if old.idleDuration() >= idleLimit || time.Since(drainStart) >= maxLimit {
				old.Close()
				return
			}
		}
	}
}

func (e *Engine) clientReadLoop(ctx context.Context, lc *laneConn, slot *laneSlot, reasm *FragReassembler) {
	if !lc.connectIPMode && reasm == nil {
		reasm = NewFragReassembler(MaxPayloadSize)
	}

	for {
		block, err := lc.conn.ReadBlock()
		if err != nil {
			rReason, fReason := classifyConnError(err, false)
			lc.setCloseReason(rReason)
			if ctx.Err() == nil && !lc.draining.Load() &&
				!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				e.stats.FramingErrors.Add(1)
				e.stats.RecordFramingErrorReason(fReason)
			}
			return
		}

		now := time.Now()
		lc.rxBytes.Add(int64(len(block)))
		lc.touch()
		slot.rxBytes.Add(int64(len(block)))

		if lc.connectIPMode {
			slot.received(lc, now)
			e.deliverClientInboundIP(ctx, lc, false, block, now)
			continue
		}

		items, _, err := reasm.UnpackBlock(block)
		if err != nil {
			lc.setCloseReason(ReconnectReasonProtocolDecode)
			e.stats.FramingErrors.Add(1)
			e.stats.RecordFramingErrorReason(FramingErrorReasonDecode)
			return
		}

		// Record valid peer liveness ONLY after successful unpack AND at least one
		// non-chaff sub-entry (pure TFC chaff blocks must NEVER refresh lastRxValidAt).
		sawNonPongItem := false
		for _, item := range items {
			switch item.SubType {
			case SubControl:
				if len(item.Data) > 0 && isLivenessControlType(item.Data[0]) {
					sawNonPongItem = true
				}
				e.handleClientControl(lc, slot, item.Data, now)
			case SubDualIP, SubIPComplete:
				sawNonPongItem = true
				e.clientData(ctx, lc, item, now)
			}
		}
		if sawNonPongItem {
			slot.received(lc, now)
		}
	}
}

func (e *Engine) clientData(ctx context.Context, lc *laneConn, item DecodedItem, now time.Time) {
	if lc.pathID != 0 {
		e.pathMu.Lock()
		ok := lc.sessionID == e.SessionID() && lc.canReceive(e.path, e.previousPath)
		e.pathMu.Unlock()
		if !ok {
			return
		}
	}
	dual := item.SubType == SubDualIP
	if dual && e.dedup.Check(lc.sessionID, item.DedupID) != DedupAccept {
		e.stats.DedupHits.Add(1)
		return
	}
	e.deliverClientInboundIP(ctx, lc, dual, item.Data, now)
}
func (e *Engine) deliverClientInboundIP(ctx context.Context, lc *laneConn, isDual bool, pkt []byte, now time.Time) {
	if len(pkt) == 0 {
		return
	}
	laneID := lc.laneID
	slot := e.lanes[laneID]
	var tr DormantTransition
	slot.mu.Lock()
	v := e.viewLocked()
	if slot.current(lc) && v.contains(slot) && lc.sessionID == v.SessionID {
		tr = e.dormant.RecordServerTraffic(now)
		meta := ParseAndClassify(pkt)
		if lc.pathID != 0 && (meta.IsTCPSYN || meta.IsTLSClientHello) {
			e.lastHandshake.Store(now.UnixNano())
		}
		v.learn(e.lanes, e.flowPin, &e.udp, lc, meta, len(pkt), isDual, now)
	}
	slot.mu.Unlock()
	if tr.Changed {
		e.applyDormantTransition(ctx, tr, now)
	}
	if _, err := e.tun.WritePacket(pkt); err != nil {
		return
	}
	e.stats.RxPackets.Add(1)
	e.stats.RxBytes.Add(uint64(len(pkt)))
}

func (e *Engine) handleClientControl(lc *laneConn, slot *laneSlot, payload []byte, now time.Time) {
	if len(payload) == 0 {
		return
	}
	switch payload[0] {
	case CtrlPathState:
		m, err := DecodeCtrlPathState(payload, false)
		if err != nil || m.Flags != PathAck || lc.pathID == 0 {
			e.stats.InvalidPathFrames.Add(1)
			return
		}
		e.acceptAck(lc, m)
	case CtrlPing:
		seq, txMonoNs, err := DecodeCtrlPing(payload)
		if err == nil {
			// Reply CtrlPong on THIS EXACT laneConn!
			_ = lc.sendControlNow(EncodeCtrlPong(seq, txMonoNs))
		}
	case CtrlPong:
		seq, echoMonoNs, err := DecodeCtrlPong(payload)
		slot.mu.Lock()
		defer slot.mu.Unlock()
		if err == nil && slot.current(lc) && lc.sessionID == e.SessionID() {
			beforeLate := slot.health.Snapshot().LatePongs
			if _, ok := slot.health.OnPong(seq, echoMonoNs, now); ok {
				if e.pathQuality != nil && lc.pathID != 0 {
					e.pathQuality.RecordProbeSuccess(lc.pathID, now)
				}
				if !lc.Verified() {
					lc.ready.Store(uint32(Verified))
					slot.refreshLocked(now)
				}
				if e.layered() {
					if e.warm.forced == lc && e.path.Pending == nil && !e.restarting {
						e.issueLocked(lc)
					}
					if e.warm.review == lc {
						e.warm.review = nil
					}
					e.notifyPath()
				}
			} else if slot.health.Snapshot().LatePongs > beforeLate && e.pathQuality != nil && lc.pathID != 0 {
				e.pathQuality.RecordLatePong(lc.pathID, now)
			}
		}
	case CtrlKeepalive:
		// Already refreshed via OnRxValid.
	case CtrlFeatures:
		e.handleClientFeatures(lc, slot, payload)
	case CtrlPathTelemetry:
		e.handleClientPathTelemetry(lc, payload, now)
	case CtrlPathProbeData:
		e.handleClientProbeData(lc, payload, now)
	case CtrlPathProbeRes:
		e.handleClientProbeRes(lc, payload)
	case CtrlLaneAdvisory:
		e.handleClientLaneAdvisory(lc, payload)
	case CtrlDrain:
		if id, err := DecodeCtrlDrain(payload); err == nil && int(id) == slot.id {
			slot.mu.Lock()
			if !slot.current(lc) || lc.sessionID != e.SessionID() {
				slot.mu.Unlock()
				return
			}
			lc.draining.Store(true)
			slot.disconnectLocked(lc)
			slot.mu.Unlock()
			lc.limitDrain(e.cfg.DrainMax.Duration())
			e.refreshClientActiveLaneCount()
			select {
			case slot.reconnectCh <- struct{}{}:
			default:
			}
		}
	}
}

func (e *Engine) clientTunReadLoop(ctx context.Context) {
	bufSize := e.tun.MTU() + 128
	if bufSize < 2048 {
		bufSize = 2048
	}
	readBuf := make([]byte, bufSize)

	for {
		n, err := e.tun.ReadPacket(readBuf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("client tun read error: %v", err)
			continue
		}
		if n <= 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, readBuf[:n])
		e.RouteOutboundPacket(pkt)
	}
}

// RouteOutboundPacket classifies and dispatches a local client TUN IP packet
// onto the active Express, Dual-Send, or Flow-Pinned Bulk Lanes with ECN CE marking.
func (e *Engine) RouteOutboundPacket(pkt []byte) {
	now := time.Now()
	if e.dormant != nil {
		if tr := e.dormant.RecordClientTraffic(now); tr.Changed {
			e.runCtxMu.RLock()
			ctx := e.runCtx
			e.runCtxMu.RUnlock()
			e.applyDormantTransition(ctx, tr, now)
		}
	}

	meta := ParseAndClassify(pkt)
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	if e.layered() {
		if meta.IsTCPSYN || meta.IsTLSClientHello {
			e.lastHandshake.Store(now.UnixNano())
		}
		if e.sendPath.Load() == 0 {
			if len(e.held)+len(e.heldRetry) < e.cfg.ExpressQueueCap {
				e.held = append(e.held, append([]byte(nil), pkt...))
			} else {
				e.stats.NoHealthyConnDrops.Add(1)
			}
			return
		}
	}
	if HasECT(pkt) {
		e.stats.ECTPacketsSeen.Add(1)
	}

	e.stats.TxPackets.Add(1)
	e.stats.TxBytes.Add(uint64(len(pkt)))

	var dupRes DupACKResult
	if e.dupTracker != nil {
		dupRes = e.dupTracker.Observe(meta)
	}
	isPriorityACK := meta.IsPureACK || (meta.ValidTCPHeader && meta.HasSACK && meta.PayloadLen == 0) || dupRes.IsDupACK || dupRes.WindowReopen
	flowKey, _ := FlowKeyFromMeta(meta)

	v := e.viewLocked()
	if e.cfg.FlowSchedule.Migration && e.cfg.FlowSchedule.Mode != "static" && e.flowSched != nil && e.flowPin != nil {
		maybeMigrateGraduatedFlow(v, e.lanes, e.flowPin, e.flowSched, meta, flowKey, len(pkt), now, e.stats, nil)
	}
	slot, immediate := v.choose(e.lanes, e.flowPin, &e.datagramRoutes, meta, len(pkt), now)
	if slot == nil && !e.layered() && e.dormant != nil && e.dormant.Mode() == DormantModeCloseAll && e.dormant.Lane0Active() {
		for _, s := range e.lanes {
			if !s.bulkRole(0) {
				slot = s
				break
			}
		}
	}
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
	if slot != nil && meta.IsDual && !e.isConnectIP() && slotCanDualSend(slot, e.cfg, len(pkt)) {
		item.subType = SubDualIP
		item.dedupID = uint16(e.dedupSeq.Add(1))
		sent := enqueueDual(v, slot, meta.SymFlowHash, item, e.enqueueClientOnSlot, e.stats, nil)
		e.stats.DualCandidates.Add(1)
		e.stats.DualCopiesSent.Add(sent)
		return
	}
	e.enqueueClientOnSlot(slot, item)
}

func enqueueDual(v RouteView, first *laneSlot, hash uint32, p outboundPacket, enqueue func(*laneSlot, outboundPacket) bool, stats *Stats, peerStats *PeerStats) uint64 {
	alt := scoredChoice(v.Eligible, first, hash^0x9e3779b9)
	if alt != nil && alt.shaper != nil && !alt.shaper.CanDualSend(len(p.data)) {
		alt = nil
	}
	p.suppressUniqueDrop = true
	var other outboundPacket
	if alt != nil {
		// Each bulk lane may independently mark ECN before enqueue.
		p.dual = &dualRoute{epoch: p.epoch}
		other = p
		other.copyIndex = 1
		other.data = append([]byte(nil), p.data...)
	}
	var sent uint64
	if enqueue(first, p) {
		if p.dual != nil {
			p.dual.lanes[0] = first
		}
		sent++
	}
	if alt != nil && enqueue(alt, other) {
		p.dual.lanes[1] = alt
		sent++
	}
	if sent == 0 {
		addUniqueDrop(stats, peerStats)
		if alt != nil {
			addDupCopyDrop(stats, peerStats)
		}
	} else if alt != nil && sent == 1 {
		addDupCopyDrop(stats, peerStats)
	}
	return sent
}

func (e *Engine) enqueueClientOnSlot(slot *laneSlot, item outboundPacket) bool {
	if slot == nil {
		e.stats.NoHealthyConnDrops.Add(1)
		if !item.suppressUniqueDrop {
			recordPacketDrop(e.stats, nil, item)
		}
		return false
	}
	marked := false
	if slot.bulkRole(item.epoch.PathID) && slot.congested(e.cfg) {
		marked = MarkECNCE(item.data)
	}
	if ok, usedACK := slot.enqueueWithBackpressure(item, e.cfg, e.stats, nil); ok {
		if marked {
			e.stats.ECNMarked.Add(1)
		}
		if usedACK {
			e.stats.ACKPriorityPackets.Add(1)
		}
		if slot.bulkRole(item.epoch.PathID) {
			e.stats.BulkTxPackets.Add(1)
		} else {
			e.stats.Lane0TxPackets.Add(1)
		}
		return true
	}
	if slot.bulkRole(item.epoch.PathID) {
		e.stats.BulkDrops.Add(1)
	} else {
		e.stats.Lane0Drops.Add(1)
	}
	if !item.suppressUniqueDrop {
		recordPacketDrop(e.stats, nil, item)
	}
	return false
}

func (s *laneSlot) congested(cfg Config) bool {
	count := len(s.sendCh) + len(s.ackCh) + s.fairQLen()
	if s.shaper != nil {
		count += len(s.shaper.inCh) + len(s.shaper.ackInCh)
	}
	pending := s.queue.Load().pending.Load()
	if count >= cfg.BulkECNThreshold || pending >= int64(cfg.BulkECNThreshold*cfg.TunMTU) {
		return true
	}
	if lc := s.active.Load(); lc != nil {
		if m := lc.latestMetrics(); m != nil && m.Sample.Valid && m.EffectiveRateBps > 0 {
			targetBytes, _ := ComputeQueueBudgets(m.EffectiveRateBps)
			if pending >= int64(targetBytes) {
				return true
			}
			if s.queue.Load().oldestWaitMs(time.Now()) >= 25.0 {
				return true
			}
		}
	}
	return false
}

func (p outboundPacket) release() {
	if p.owner != nil {
		p.owner.finish(p.ticket, len(p.data))
	}
}

// Called after producers stop, or under the server session lock before publishing a new owner.
func (s *laneSlot) discardQueued() {
	if s.ackCh != nil {
		for {
			select {
			case pkt := <-s.ackCh:
				pkt.release()
			default:
				goto drainSend
			}
		}
	}
drainSend:
	for {
		select {
		case pkt := <-s.sendCh:
			pkt.release()
		default:
			if s.fairQ != nil {
				for _, item := range s.fairQ.Drain() {
					if pkt, ok := item.Meta.(outboundPacket); ok {
						pkt.release()
					}
				}
			}
			if s.shaper != nil {
				s.shaper.discardQueued()
			}
			return
		}
	}
}

func (s *laneSlot) enqueue(p outboundPacket) bool {
	ok, _ := s.enqueueWithBackpressure(p, Config{}, nil, nil)
	return ok
}

func (s *laneSlot) enqueueWithBackpressure(p outboundPacket, cfg Config, stats *Stats, peerStats *PeerStats) (accepted bool, usedACK bool) {
	// Controls bypass the payload queues. Invalid input must not stop the lane's shaper.
	if (p.subType != SubIPComplete && p.subType != SubDualIP) || len(p.data) == 0 || len(p.data) > MaxPayloadSize {
		return false, false
	}
	owner := s.queue.Load()
	if p.owner != nil && p.owner.sessionID != owner.sessionID {
		return false, false
	}
	p.owner = owner
	if p.enqueuedAt.IsZero() {
		p.enqueuedAt = time.Now()
	}
	p.ticket = owner.add(p.enqueuedAt, len(p.data))

	// Priority ACK/SACK/DupACK path: dedicated ackCh (cap 32) bypassing bulk backlog.
	if p.isACK && s.ackCh != nil {
		select {
		case s.ackCh <- p:
			return true, true
		default:
		}
	}

	// Non-blocking 64-bucket DRR fairness queue for live Bulk data lanes.
	if s.writeLoopRunning.Load() && s.bulkRole(p.epoch.PathID) && s.fairQ != nil && !p.isControl && !p.isACK {
		if lc := s.active.Load(); lc != nil {
			if m := lc.latestMetrics(); m != nil && m.Sample.Valid && m.EffectiveRateBps > 0 {
				_, hardBytes := ComputeQueueBudgets(m.EffectiveRateBps)
				hardPkts := cfg.BulkQueueCap
				if hardPkts <= 0 {
					hardPkts = DefaultBulkQueueCap
				}
				s.fairQ.UpdateCaps(hardBytes, hardPkts)
			}
		}
		ok, evicted := s.fairQ.Enqueue(FairQueueItem{
			Key:        p.flowKey,
			FlowHash:   p.flowHash,
			Data:       p.data,
			Size:       len(p.data),
			EnqueuedAt: p.enqueuedAt,
			Meta:       p,
		})
		for _, ev := range evicted {
			if evPkt, isPkt := ev.Meta.(outboundPacket); isPkt {
				evPkt.release()
				if stats != nil {
					stats.BulkDrops.Add(1)
				}
				if peerStats != nil {
					peerStats.BulkDrops.Add(1)
				}
				recordPacketDrop(stats, peerStats, evPkt)
			}
		}
		if !ok {
			p.release()
			return false, false
		}
		select {
		case s.fairNotifyCh <- struct{}{}:
		default:
		}
		return true, false
	}

	select {
	case s.sendCh <- p:
		return true, false
	default:
		p.release()
		return false, false
	}
}

func (s *laneSlot) popNextOutboundNonBlocking(ackBurst *int) (outboundPacket, bool) {
	if *ackBurst >= DefaultTFCMaxACKBurst {
		select {
		case pkt := <-s.sendCh:
			*ackBurst = 0
			return pkt, true
		default:
		}
		if pkt, ok := s.popFair(); ok {
			*ackBurst = 0
			return pkt, true
		}
		if s.ackCh != nil {
			select {
			case pkt := <-s.ackCh:
				*ackBurst = 1
				return pkt, true
			default:
			}
		}
		return outboundPacket{}, false
	}
	if s.ackCh != nil {
		select {
		case pkt := <-s.ackCh:
			*ackBurst++
			return pkt, true
		default:
		}
	}
	select {
	case pkt := <-s.sendCh:
		*ackBurst = 0
		return pkt, true
	default:
	}
	if pkt, ok := s.popFair(); ok {
		*ackBurst = 0
		return pkt, true
	}
	return outboundPacket{}, false
}

func healthEvalInterval(cfg HealthConfig) time.Duration {
	tick := 250 * time.Millisecond
	if cfg.PongTimeout > 0 && cfg.PongTimeout/5 < tick {
		tick = cfg.PongTimeout / 5
	}
	if cfg.TxSilenceProbe > 0 && cfg.TxSilenceProbe/5 < tick {
		tick = cfg.TxSilenceProbe / 5
	}
	if tick < 20*time.Millisecond {
		tick = 20 * time.Millisecond
	}
	return tick
}

func (e *Engine) statsLogLoop(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.StatsInterval.Duration())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			log.Print(e.Snapshot().FormatLine())
		}
	}
}

// The wait list follows a packet through both channels and the shaper.
// Retries retain their original timestamp and may precede the current head.
func (q *payloadQueue) add(at time.Time, n int) *list.Element {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending.Add(int64(n))
	for e := q.waiting.Back(); e != nil; e = e.Prev() {
		if !at.Before(e.Value.(time.Time)) {
			return q.waiting.InsertAfter(at, e)
		}
	}
	return q.waiting.PushFront(at)
}
func (q *payloadQueue) started(ticket *list.Element) {
	if ticket == nil {
		return
	}
	q.mu.Lock()
	q.waiting.Remove(ticket)
	q.mu.Unlock()
}
func (q *payloadQueue) finish(ticket *list.Element, n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if ticket != nil {
		if ticket.Value == nil {
			return
		}
		q.waiting.Remove(ticket)
		ticket.Value = nil
	}
	q.pending.Add(-int64(n))
}
func (q *payloadQueue) oldestWaitMs(now time.Time) float64 {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if first := q.waiting.Front(); first != nil {
		return max(0, float64(now.Sub(first.Value.(time.Time)))/float64(time.Millisecond))
	}
	return 0
}

func (lc *laneConn) canDrainLocked(epoch PacketEpoch) bool {
	s := lc.slot
	if lc.closed.Load() || lc.sessionID != epoch.SessionID || lc.pathID != epoch.PathID {
		return false
	}
	if !s.current(lc) && !lc.draining.Load() {
		return false
	}
	if lc.pathID == 0 {
		return true
	}
	if e := s.client; e != nil {
		return lc.canReceive(e.path, e.previousPath)
	}
	if pc := s.peer; pc != nil {
		return lc.canReceive(pc.path, pc.previousPath)
	}
	return false
}

// MBB can replace the connection while waiting for writeMu. Only a
// rejected, untouched block may follow the slot to its new connection.
func (lc *laneConn) writeOnSlot(b shapedBlock) (*laneConn, int, error) {
	n, err := lc.writeBlock(b)
	if n == 0 && err == nil && !b.continuation {
		if next := lc.slot.active.Load(); next != nil && next != lc {
			lc = next
			n, err = next.writeBlock(b)
		}
	}
	return lc, n, err
}

// One shaper serializes all blocks for this slot. Only an untouched
// logical packet can be resubmitted. A transport error is never replayed.
func (s *laneSlot) emitBlock(b shapedBlock, lanes []*laneSlot, enqueue func(*laneSlot, outboundPacket) bool, stats *Stats) (*laneConn, int, error) {
	if b.owner == nil && blockContainsDataSubEntry(b.data) {
		stats.NoHealthyConnDrops.Add(1)
		return nil, 0, nil
	}
	b.continuation, _ = inspectBlockFragState(b.data)
	lc, drop := s.selectTxConnForBlock(b.data)
	if drop && b.continuation {
		// The failed block already dropped or transferred the whole packet.
		// Its ticket may still belong to heldRetry until the next ACK.
		return nil, 0, nil
	}
	var n int
	var err error
	if lc != nil {
		lc, n, err = lc.writeOnSlot(b)
	}
	if n > 0 && err == nil {
		s.onTxBlockWritten(lc, b.data)
		b.release()
		return lc, n, nil
	}
	s.onTxBlockWriteFailed(b.data)
	if b.continuation {
		stats.FragmentChainDrops.Add(1)
		lc.Close()
	}
	for _, item := range b.items {
		if err != nil || b.continuation || item.original.owner == nil {
			item.release()
		} else if !failoverPacketAcrossLanes(lanes, s, item.original, enqueue) {
			stats.NoHealthyConnDrops.Add(1)
			recordPacketDrop(stats, nil, item.original)
		}
	}
	return lc, 0, err
}

// --- DirectL3 v1.3 Phase 1 Engine Integration Helpers ---

func addUniqueDrop(stats *Stats, peerStats *PeerStats) {
	if stats != nil {
		stats.UniqueIPDrops.Add(1)
	}
	if peerStats != nil {
		peerStats.UniqueIPDrops.Add(1)
	}
}

func addDupCopyDrop(stats *Stats, peerStats *PeerStats) {
	if stats != nil {
		stats.DupCopyDrops.Add(1)
	}
	if peerStats != nil {
		peerStats.DupCopyDrops.Add(1)
	}
}

func recordPacketDrop(stats *Stats, peerStats *PeerStats, p outboundPacket) {
	if p.subType == SubDualIP && p.copyIndex == 1 {
		addDupCopyDrop(stats, peerStats)
		return
	}
	addUniqueDrop(stats, peerStats)
}

func slotCanDualSend(slot *laneSlot, cfg Config, pktLen int) bool {
	if slot != nil && slot.shaper != nil {
		return slot.shaper.CanDualSend(pktLen)
	}
	return canDualSend(cfg.TFC.Profile, cfg.TFC.packCap(), pktLen)
}

func isSlotStalled(s *laneSlot) bool {
	if s == nil {
		return true
	}
	lc := s.active.Load()
	if lc == nil || lc.draining.Load() || lc.closed.Load() {
		return true
	}
	if m := lc.latestMetrics(); m != nil && m.Sample.Valid && m.Stalled {
		return true
	}
	if inFlight, age := lc.currentWriteAge(time.Now()); inFlight {
		thresh := 200 * time.Millisecond
		if s.health != nil {
			if rtt2 := 2 * s.health.RTT(); rtt2 > thresh {
				thresh = rtt2
			}
		}
		if age >= thresh {
			return true
		}
	}
	return false
}

func slotScheduleSample(s *laneSlot, v RouteView, now time.Time) LaneScheduleSample {
	h := s.health
	snap := h.Snapshot()
	srtt := snap.RTT
	h.mu.Lock()
	rttVar := h.rttVar
	h.mu.Unlock()

	lc := s.active.Load()
	var (
		notsent     uint64
		effRate     float64
		retrans     float64
		ackStallAge time.Duration
		stalled     bool
		congested   bool
		hasInflight bool
		writeAge    time.Duration
	)
	if lc != nil {
		if inFlight, age := lc.currentWriteAge(now); inFlight {
			writeAge = age
			hasInflight = true
		}
		if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
			if m.Sample.SRTT() > 0 && (srtt == 0 || m.Sample.SRTT() > srtt) {
				srtt = m.Sample.SRTT()
			}
			if m.Sample.RTTVar() > rttVar {
				rttVar = m.Sample.RTTVar()
			}
			notsent = uint64(m.Sample.NotsentBytes)
			effRate = m.EffectiveRateBps
			if effRate <= 0 {
				effRate = m.DeliveryRateBps
			}
			retrans = m.RetransRatio
			ackStallAge = m.AckStallAge
			stalled = m.Stalled
			congested = m.Congested
			hasInflight = hasInflight || m.TxOutstanding
		}
	}
	pendingBytes := uint64(max(int64(0), s.queue.Load().pending.Load()))
	if pendingBytes > 0 {
		hasInflight = true
	}
	oldestWait := time.Duration(s.queue.Load().oldestWaitMs(now) * float64(time.Millisecond))
	healthy := lc != nil && !lc.draining.Load() && !lc.closed.Load() && snap.State == LaneHealthy && !stalled

	return LaneScheduleSample{
		LaneID:              s.id,
		PathID:              v.PathID,
		Generation:          v.Generation,
		SRTT:                srtt,
		RTTVar:              rttVar,
		OldestQueueWait:     oldestWait,
		WriteAge:            writeAge,
		PendingPayloadBytes: pendingBytes,
		NotsentBytes:        notsent,
		EffectiveRateBps:    effRate,
		RetransRatio:        retrans,
		AckStallAge:         ackStallAge,
		Stalled:             stalled,
		Congested:           congested,
		Healthy:             healthy,
		HasInflightOrQueued: hasInflight,
	}
}

func maybeMigrateGraduatedFlow(
	v RouteView,
	lanes []*laneSlot,
	flowPin *FlowCoherencyTable,
	flowSched *FlowMigrationEvaluator,
	meta PacketMeta,
	key FlowKey,
	pktLen int,
	now time.Time,
	stats *Stats,
	peerStats *PeerStats,
) {
	if meta.Proto != ProtoTCP || meta.Fragmented || meta.IsExpress || meta.IsControl || key.IsZero() || len(v.Bulk) < 2 {
		return
	}
	curLaneID, prevDataTx, lastMig, isGrad := flowPin.LookupGraduated(key, meta.SymFlowHash, now)
	if !isGrad || curLaneID < 0 || curLaneID >= len(lanes) {
		return
	}
	curSlot := v.lane(curLaneID)
	if curSlot == nil || !curSlot.bulkRole(v.PathID) {
		return
	}

	var sampleBuf [MaxLayoutLanesV13]LaneScheduleSample
	samples := sampleBuf[:0]
	for _, bs := range v.Bulk {
		samples = append(samples, slotScheduleSample(bs, v, now))
	}

	appDrained := curSlot.queue.Load().pending.Load() == 0
	oldProgress := false
	if lc := curSlot.active.Load(); lc != nil {
		if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
			oldProgress = m.TxProgress || (!m.LastAckProgress.IsZero() && now.Sub(m.LastAckProgress) < 250*time.Millisecond)
		}
	}

	dec := flowSched.Evaluate(FlowMigrationInput{
		Key:             key,
		PathID:          v.PathID,
		Generation:      v.Generation,
		Graduated:       true,
		CurrentLaneID:   curLaneID,
		LastDataTx:      prevDataTx,
		LastMigration:   lastMig,
		PacketBytes:     pktLen,
		FragInProgress:  curSlot.hasOpenTxFrag(),
		AppQueueDrained: appDrained,
		OldLaneProgress: oldProgress,
	}, samples, now)

	if !dec.ShouldMigrate || dec.ToLaneID == curLaneID {
		return
	}
	targetSlot := v.lane(dec.ToLaneID)
	if targetSlot == nil || !targetSlot.bulkRole(v.PathID) {
		return
	}
	if flowPin.MigrateBulk(key, meta.SymFlowHash, curLaneID, dec.ToLaneID, now) {
		if stats != nil {
			stats.FlowMigrations.Add(1)
			if dec.Reason != MigrationFlowletETA {
				stats.EmergencyMigrations.Add(1)
			}
		}
		if peerStats != nil {
			peerStats.FlowMigrations.Add(1)
			if dec.Reason != MigrationFlowletETA {
				peerStats.EmergencyMigrations.Add(1)
			}
		}
	}
}

func pathQualityConfigFromFailover(f EntryFailoverConfig) PathQualityConfig {
	cfg := DefaultPathQualityConfig()
	if d := f.SoftDegradeWindow.Duration(); d > 0 {
		cfg.SoftDegradedHoldDuration = d
		if d < cfg.SuspectHoldDuration {
			cfg.SuspectHoldDuration = max(time.Millisecond, d/2)
		}
	}
	if d := f.QualityWindow.Duration(); d > 0 {
		cfg.ShortWindow = d
	}
	if d := f.SoftSwitchHold.Duration(); d > 0 {
		cfg.SoftSwitchHold = d
	}
	if d := f.StandbyFreshness.Duration(); d > 0 {
		cfg.StandbyFreshness = d
	}
	if d := f.RecoveryStableWindow.Duration(); d > 0 {
		cfg.RecoveryStableWindow = d
	}
	if r := f.PromotionGainRatio; r > 0 {
		if r < 1.0 {
			cfg.PromoteCostRatio = r
		} else if r > 1.0 {
			cfg.PromoteCostRatio = 1.0 / r
		}
	}
	if ms := f.PromotionGainMs; ms > 0 {
		cfg.PromoteMinCostDelta = ms
	}
	return cfg
}

func (s TCPMetricsSettings) intervalFor(active, suspect, hotStandby bool) time.Duration {
	if suspect && s.SuspectInterval > 0 {
		return s.SuspectInterval.Duration()
	}
	if active && s.ActiveInterval > 0 {
		return s.ActiveInterval.Duration()
	}
	if hotStandby && s.HotStandbyInterval > 0 {
		return s.HotStandbyInterval.Duration()
	}
	if s.IdleInterval > 0 {
		return s.IdleInterval.Duration()
	}
	return TCPMetricsSamplingInterval(active, suspect, hotStandby)
}

func metricsBaseTick(s TCPMetricsSettings) time.Duration {
	tick := TCPMetricsIntervalSuspect
	for _, d := range []time.Duration{
		s.SuspectInterval.Duration(),
		s.ActiveInterval.Duration(),
		s.IdleInterval.Duration(),
	} {
		if d > 0 && d < tick {
			tick = d
		}
	}
	if tick < 20*time.Millisecond {
		tick = 20 * time.Millisecond
	}
	return tick
}

func (e *Engine) transportForPath(pathID uint8) string {
	if pathID != 0 && e.entryMgr != nil {
		if entry := e.entryFor(pathID); entry.Transport != "" {
			return entry.Transport
		}
	}
	return e.cfg.Transport
}

func (e *Engine) getOrCreateBlockBudget(pathID uint8) *PathBlockBudget {
	e.budgetMu.Lock()
	defer e.budgetMu.Unlock()
	if e.blockBudgets == nil {
		e.blockBudgets = make(map[uint8]*PathBlockBudget)
	}
	pbb, ok := e.blockBudgets[pathID]
	if !ok {
		pbb = NewPathBlockBudget(pathID, e.transportForPath(pathID), e.cfg.TFC.MSSAlignment, e.cfg.TFC.packCap(), e.cfg.TFC.Buckets)
		e.blockBudgets[pathID] = pbb
	}
	return pbb
}

func (e *Engine) syncSlotBlockBudget(slot *laneSlot, pathID uint8) {
	if slot == nil || slot.shaper == nil || e.cfg.TFC.MSSAlignment == MSSAlignmentOff {
		return
	}
	e.budgetMu.Lock()
	pbb := e.blockBudgets[pathID]
	e.budgetMu.Unlock()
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

func (e *Engine) removeLaneFromBlockBudget(pathID uint8, laneID int, now time.Time) {
	e.budgetMu.Lock()
	pbb := e.blockBudgets[pathID]
	e.budgetMu.Unlock()
	if pbb == nil {
		return
	}
	if b, changed := pbb.RemoveLane(laneID, now); changed {
		applyBudgetToPathLanes(e.lanes, e.cfg.layout, pathID, b)
	}
}

func (e *Engine) resetBlockBudgets() {
	e.budgetMu.Lock()
	for _, pbb := range e.blockBudgets {
		pbb.Reset()
	}
	e.budgetMu.Unlock()
	for _, s := range e.lanes {
		s.budgetRevision.Store(0)
	}
}

func applyBudgetToPathLanes(lanes []*laneSlot, layout *PathLayout, pathID uint8, b BlockBudget) {
	if b.Revision == 0 {
		return
	}
	for _, s := range lanes {
		if s == nil || s.shaper == nil {
			continue
		}
		matches := pathID == 0 && layout == nil
		if !matches && layout != nil && s.id >= 0 && s.id < len(layout.Lanes) {
			matches = layout.Lanes[s.id].PathID == pathID
		}
		if !matches {
			if lc := s.active.Load(); lc != nil && lc.pathID == pathID {
				matches = true
			}
		}
		if !matches || s.budgetRevision.Load() == b.Revision {
			continue
		}
		if err := s.shaper.SetDynamicBudget(b.AlignedCap, b.LegacyCap, b.Buckets); err == nil {
			s.budgetRevision.Store(b.Revision)
		}
	}
}

func sampleSlotTCPMetrics(
	slot *laneSlot,
	lc *laneConn,
	cfg Config,
	readFn func(net.Conn) (TCPSample, error),
	getBudget func(uint8) *PathBlockBudget,
	lanes []*laneSlot,
	layout *PathLayout,
	activePathID uint8,
	now time.Time,
) (LaneMetrics, bool) {
	if slot == nil || lc == nil || lc.closed.Load() || lc.draining.Load() || lc.conn == nil || lc.tcpTracker == nil || readFn == nil {
		return LaneMetrics{}, false
	}
	writeInFlight, writeAge := lc.currentWriteAge(now)
	prev := lc.latestMetrics()
	suspect := (writeInFlight && writeAge >= 100*time.Millisecond) ||
		slot.health.State() == LaneDegraded ||
		(prev != nil && (prev.Stalled || prev.Congested || prev.AckStallAge > 0))
	hotStandby := lc.pathID != 0 && activePathID != 0 && lc.pathID != activePathID
	active := writeInFlight ||
		slot.queue.Load().pending.Load() > 0 ||
		now.Sub(time.Unix(0, lc.lastActive.Load())) < 2*time.Second
	cadence := cfg.TCPMetrics.intervalFor(active, suspect, hotStandby)
	if lastAt := lc.lastSampleAt.Load(); lastAt != 0 && now.Sub(time.Unix(0, lastAt)) < cadence {
		return LaneMetrics{}, false
	}
	lc.lastSampleAt.Store(now.UnixNano())

	sample, err := readFn(lc.conn.RawConn())
	if err != nil || !sample.Valid {
		return LaneMetrics{}, false
	}
	if sample.At.IsZero() {
		sample.At = now
	}
	m := lc.tcpTracker.Update(sample, writeInFlight, writeAge)
	mc := m
	lc.metrics.Store(&mc)

	// Feed TCP forward-progress hints into LaneHealth without holding locks over syscalls.
	slot.mu.Lock()
	if slot.current(lc) {
		slot.health.UpdateTCPHint(TCPProgressHint{
			Valid:           m.Sample.Valid,
			SRTT:            m.Sample.SRTT(),
			RTTVar:          m.Sample.RTTVar(),
			RTO:             m.Sample.RTO(),
			QueueDelay:      m.KernelQueueDelay,
			TxOutstanding:   m.TxOutstanding,
			LastAckProgress: m.LastAckProgress,
			RxProgress:      m.RxProgress,
			RetransRatio:    m.RetransRatio,
		})
	}
	slot.mu.Unlock()

	// Dynamic outer MSS block budget alignment (between batches, no open fragment chain).
	if !lc.connectIPMode && m.Sample.MSS > 0 && cfg.TFC.MSSAlignment != MSSAlignmentOff && getBudget != nil {
		if pbb := getBudget(lc.pathID); pbb != nil {
			budget, changed := pbb.ObserveLaneMSS(slot.id, int(m.Sample.MSS), now)
			if changed || (budget.Revision > 0 && slot.budgetRevision.Load() != budget.Revision) {
				applyBudgetToPathLanes(lanes, layout, lc.pathID, budget)
			}
		}
	}

	// Rate-limited dynamic TCP_NOTSENT_LOWAT (<= 1/s, >25% delta, Bulk lanes only).
	if cfg.DynamicNotsentLowat && slot.bulkRole(lc.pathID) && m.EffectiveRateBps > 0 {
		lastLowatAt := lc.lastLowatAt.Load()
		if lastLowatAt == 0 || now.Sub(time.Unix(0, lastLowatAt)) >= time.Second {
			cur := int(lc.currentLowat.Load())
			if newLowat, changed := DynamicNotsentLowat(m.EffectiveRateBps, cur); changed {
				if err := UpdateNotsentLowat(lc.conn.RawConn(), newLowat); err == nil {
					lc.currentLowat.Store(int64(newLowat))
					lc.lastLowatAt.Store(now.UnixNano())
				}
			}
		}
	}

	// Keep dynamic non-ECT DRR byte caps aligned with effective rate.
	if slot.bulkRole(lc.pathID) && slot.fairQ != nil && m.EffectiveRateBps > 0 {
		_, hardBytes := ComputeQueueBudgets(m.EffectiveRateBps)
		slot.fairQ.UpdateCaps(hardBytes, cfg.BulkQueueCap)
	}

	return m, true
}

func (e *Engine) clientMetricsLoop(ctx context.Context) {
	tick := metricsBaseTick(e.cfg.TCPMetrics)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if e.cfg.TCPMetrics.Enabled {
				activePath := uint8(e.sendPath.Load())
				for _, slot := range e.lanes {
					lc := slot.active.Load()
					if lc == nil {
						continue
					}
					sampleSlotTCPMetrics(slot, lc, e.cfg, e.readTCPSample, e.getOrCreateBlockBudget, e.lanes, e.cfg.layout, activePath, now)
				}
			}
			if e.layered() && e.pathQuality != nil {
				e.maybeRecordPathQualitySamples(now)
			}
		}
	}
}

func (e *Engine) maybeRecordPathQualitySamples(now time.Time) {
	if !e.layered() || e.pathQuality == nil || e.cfg.layout == nil {
		return
	}
	period := time.Second
	if qw := e.cfg.EntryFailover.QualityWindow.Duration(); qw > 0 && qw/4 < period {
		period = qw / 4
		if period < 50*time.Millisecond {
			period = 50 * time.Millisecond
		}
	}
	last := e.lastPathQualitySample.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < period {
		return
	}
	if !e.lastPathQualitySample.CompareAndSwap(last, now.UnixNano()) {
		return
	}

	e.pathMu.Lock()
	activePathID := e.path.ActivePathID
	warmFailed := e.warm.failed
	e.pathMu.Unlock()

	for pathID, slotIDs := range e.cfg.layout.ByPath {
		var (
			srttSum, minRTT, rttVarSum time.Duration
			rttCnt                     int
			queueP95Max                time.Duration
			dRetrans, dSegs            uint64
			retransHintSum             float64
			retransHintCnt             int
			delivBps, goodputBps       float64
			stalledLanes               int
			healthyBulk, totalBulk     int
			anyActiveDemand            bool
			anyNonAppLimited           bool
			anyValidTCP                bool
			anyVerified                bool
		)
		for _, id := range slotIDs {
			s := e.lanes[id]
			if s.isBulk {
				totalBulk++
			}
			lc := s.active.Load()
			if lc == nil || lc.draining.Load() || lc.closed.Load() {
				continue
			}
			hSnap := s.health.Snapshot()
			if lc.Verified() && hSnap.State != LaneBlackholed {
				anyVerified = true
			}
			if q := time.Duration(hSnap.SojournP95Ms * float64(time.Millisecond)); q > queueP95Max {
				queueP95Max = q
			}
			s.health.mu.Lock()
			hVar := s.health.rttVar
			s.health.mu.Unlock()

			laneSRTT := hSnap.RTT
			laneRTTVar := hVar
			laneStalled := false
			if inFlight, age := lc.currentWriteAge(now); inFlight {
				anyActiveDemand = true
				if age >= max(200*time.Millisecond, 2*laneSRTT) {
					laneStalled = true
				}
			}
			if s.queue.Load().pending.Load() > 0 {
				anyActiveDemand = true
			}

			if m := lc.latestMetrics(); m != nil && m.Sample.Valid {
				anyValidTCP = true
				if m.Sample.SRTT() > 0 {
					laneSRTT = m.Sample.SRTT()
				}
				if m.Sample.RTTVar() > laneRTTVar {
					laneRTTVar = m.Sample.RTTVar()
				}
				if m.Sample.MinRTT() > 0 && (minRTT == 0 || m.Sample.MinRTT() < minRTT) {
					minRTT = m.Sample.MinRTT()
				}
				if m.KernelQueueDelay > queueP95Max {
					queueP95Max = m.KernelQueueDelay
				}
				segs, ret := lc.consumePathRetransDelta(m.Sample)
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
				if m.Stalled {
					laneStalled = true
				}
				if m.TxOutstanding || m.AckRateBps > 0 || !m.AppLimited {
					anyActiveDemand = true
				}
				if !m.AppLimited {
					anyNonAppLimited = true
				}
			}

			if laneSRTT > 0 {
				srttSum += laneSRTT
				rttVarSum += laneRTTVar
				rttCnt++
				if minRTT == 0 || laneSRTT < minRTT {
					minRTT = laneSRTT
				}
			}
			if laneStalled {
				stalledLanes++
			}
			if s.isBulk && hSnap.State == LaneHealthy && !laneStalled && lc.Verified() {
				healthyBulk++
			}
		}

		// Do not mark intentionally idle or first-dialing standbys as Unavailable;
		// only record Unavailable when activePath lost all verified lanes, an
		// actual dial/probe failed, or a previously verified standby went down.
		if !anyVerified && pathID != activePathID && !warmFailed[pathID] {
			prevQ, hasPrev := e.pathQuality.Snapshot(pathID)
			if !hasPrev || prevQ.State == PathUnknown {
				continue
			}
			isIdleCold := e.entryFor(pathID).StandbyMode == StandbyCold
			if e.useLanePlan() {
				e.pathMu.Lock()
				isIdleCold = pathID != activePathID && pathID != e.warm.hotPathID
				e.pathMu.Unlock()
			}
			if isIdleCold {
				continue
			}
		}

		sample := PathTelemetrySample{
			At:            now,
			PathID:        pathID,
			MinRTT:        minRTT,
			QueueP95:      queueP95Max,
			DeltaRetrans:  dRetrans,
			DeltaDataSegs: dSegs,
			DeliveryBps:   delivBps,
			GoodputBps:    goodputBps,
			StalledLanes:  stalledLanes,
			HealthyBulk:   healthyBulk,
			TotalBulk:     totalBulk,
			ActiveDemand:  anyActiveDemand,
			AppLimited:    !anyValidTCP || !anyNonAppLimited,
			Verified:      anyVerified,
			Unavailable:   !anyVerified,
		}
		if rttCnt > 0 {
			sample.SRTT = srttSum / time.Duration(rttCnt)
			sample.RTTVar = rttVarSum / time.Duration(rttCnt)
		}
		if dSegs == 0 && retransHintCnt > 0 {
			sample.RetransRatioHint = retransHintSum / float64(retransHintCnt)
		}
		e.pathQuality.RecordSample(sample)
	}
}

func (e *Engine) evaluateClientSoftReplace(ctx context.Context, now time.Time) {
	if e.dormant != nil && e.dormant.IsDormant() {
		return
	}
	softAfter := e.cfg.Health.EffectiveSoftReplaceAfter()

	// Compute best healthy peer Bulk effective rate per pathID (for <40% comparison).
	var peerBulkRate [5]float64
	var healthyBulkCount [5]int
	for _, s := range e.lanes {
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

	for _, s := range e.lanes {
		lc := s.active.Load()
		if lc == nil || lc.draining.Load() || lc.closed.Load() || s.rolling.Load() {
			continue
		}
		m := lc.latestMetrics()
		if m == nil || !m.Sample.Valid {
			continue
		}
		// Condition 1: Unacknowledged/queued data with >= SoftReplaceAfter (2s) ACK stall.
		if m.TxOutstanding && m.AckStallAge >= softAfter {
			e.triggerLaneReplacement(ctx, s, lc, ReplaceWriteStall)
			continue
		}
		// Condition 2: Bulk lane retrans > 2% for 10s with < 40% delivery vs healthy peer bulk.
		pid := lc.pathID
		if int(pid) >= len(peerBulkRate) {
			pid = 0
		}
		rate := m.EffectiveRateBps
		if rate <= 0 {
			rate = m.DeliveryRateBps
		}
		if s.bulkRole(lc.pathID) && healthyBulkCount[pid] >= 1 && peerBulkRate[pid] > 0 &&
			!m.AppLimited && m.RetransRatio > 0.02 && rate < 0.40*peerBulkRate[pid] {
			since := lc.highLossSince.Load()
			if since == 0 {
				lc.highLossSince.Store(now.UnixNano())
			} else if now.Sub(time.Unix(0, since)) >= 10*time.Second {
				e.triggerLaneReplacement(ctx, s, lc, ReplaceHighLoss)
			}
		} else {
			lc.highLossSince.Store(0)
		}
	}
}
