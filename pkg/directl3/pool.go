package directl3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type outboundPacket struct {
	subType    uint8
	dedupID    uint16
	data       []byte
	enqueuedAt time.Time
	retried    bool
	immediate  bool
}

type laneConn struct {
	laneID        int
	peerID        string
	sessionID     uint64
	entryName     string
	connectIPMode bool
	conn          TransportConn
	ctrlPacker    *TFCPacker
	createdAt     time.Time
	rollTarget    RollTarget

	txBytes    atomic.Int64
	rxBytes    atomic.Int64
	lastActive atomic.Int64 // unix nanos
	draining   atomic.Bool

	writeMu   sync.Mutex
	closeOnce sync.Once
}

func newLaneConn(
	laneID int,
	peerID string,
	sessionID uint64,
	entryName string,
	conn TransportConn,
	ctrlPacker *TFCPacker,
	connectIPMode bool,
	rollTarget RollTarget,
) *laneConn {
	lc := &laneConn{
		laneID:        laneID,
		peerID:        peerID,
		sessionID:     sessionID,
		entryName:     entryName,
		connectIPMode: connectIPMode,
		conn:          conn,
		ctrlPacker:    ctrlPacker,
		createdAt:     time.Now(),
		rollTarget:    rollTarget,
	}
	lc.touch()
	return lc
}

func (lc *laneConn) touch() {
	lc.lastActive.Store(time.Now().UnixNano())
}

func (lc *laneConn) idleDuration() time.Duration {
	return time.Since(time.Unix(0, lc.lastActive.Load()))
}

func (lc *laneConn) writeBlock(block []byte) (int, error) {
	lc.writeMu.Lock()
	defer lc.writeMu.Unlock()
	n, err := lc.conn.WriteBlock(block)
	if err != nil {
		return 0, err
	}
	lc.txBytes.Add(int64(n))
	lc.touch()
	return n, nil
}

// sendControlNow packs and transmits a single control payload immediately over
// this exact laneConn (bypassing bulk data queues so CtrlPing/CtrlPong replies
// never starve behind full data queues, while still obeying TFC block sizing).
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
		if _, err := lc.writeBlock(blk); err != nil {
			return err
		}
	}
	return nil
}

func (lc *laneConn) Close() {
	lc.closeOnce.Do(func() {
		_ = lc.conn.Close()
	})
}

type laneSlot struct {
	id          int
	isBulk      bool
	sendCh      chan outboundPacket
	active      atomic.Pointer[laneConn]
	rolling     atomic.Bool
	reconnectCh chan struct{}
	readyCh     chan struct{}
	health      *LaneHealth
	shaper      *TFCShaper
	ctrlPacker  *TFCPacker
	txBytes     atomic.Int64
	rxBytes     atomic.Int64

	// Fragment-chain affinity: pins multi-block AGGFRAG packets (e.g. 1380B MTU
	// split across 1360B TFC blocks) onto the originating laneConn across MBB rolls
	// and discards orphaned trailing fragments if the originating socket fails.
	txFragMu     sync.Mutex
	txFragConn   *laneConn
	txFragBroken bool
}

func newLaneSlot(
	id int,
	cfg Config,
	connectIPMode bool,
	emitBuilder func(*laneSlot) func([]byte) error,
) (*laneSlot, error) {
	isBulk := id > 0
	qCap := cfg.ExpressQueueCap
	if isBulk {
		qCap = cfg.BulkQueueCap
	}
	health, err := NewLaneHealth(id, cfg.Health)
	if err != nil {
		return nil, err
	}
	slot := &laneSlot{
		id:          id,
		isBulk:      isBulk,
		sendCh:      make(chan outboundPacket, qCap),
		reconnectCh: make(chan struct{}, 1),
		readyCh:     make(chan struct{}, 1),
		health:      health,
	}
	if !connectIPMode {
		shaper, err := NewTFCShaper(cfg.TFC, emitBuilder(slot))
		if err != nil {
			return nil, err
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

func (s *laneSlot) isHealthyForSend() bool {
	lc := s.active.Load()
	return lc != nil && !lc.draining.Load() && s.health.State() != LaneBlackholed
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
	return LaneStatsSnapshot{
		LaneID:         s.id,
		State:          h.StateName,
		RTTMs:          h.RTTMs,
		LastRxAgeMs:    lastRxAgeMs,
		TxBytes:        s.txBytes.Load(),
		RxBytes:        s.rxBytes.Load(),
		SojournP95Ms:   h.SojournP95Ms,
		MissedPongs:    h.MissedPongs,
		PingsSent:      h.PingsSent,
		PongsReceived:  h.PongsReceived,
		BlackholeCount: h.BlackholeCount,
	}
}

// EngineDeps injects decoupled transport and multi-peer auth dependencies into Engine.
type EngineDeps struct {
	ClientTransport TransportClient
	ServerTransport TransportServer
	PeerStore       *PeerStore
}

// Engine runs either a DirectL3 v1.0 Client (with EntryManager, DormantController,
// LaneLifecycle, TFCShaper, LaneHealth) or Multi-Peer Exit Server (with PeerTable
// and multi-listener support) completely decoupled from concrete wire transports.
type Engine struct {
	cfg   Config
	tun   TunDevice
	stats *Stats

	clientTransport TransportClient
	serverTransport TransportServer
	peerStore       *PeerStore
	peerTable       *PeerTable

	// Client-side state.
	clientToken [32]byte
	sessionID   uint64
	dedup       *SessionDedup
	dedupSeq    atomic.Uint32
	lanes       []*laneSlot
	flowPin     *FlowCoherencyTable
	entryMgr    *EntryManager
	lifecycle   *LaneLifecycle
	dormant     *DormantController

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

	e := &Engine{
		cfg:             cfg,
		tun:             tun,
		stats:           NewStats(),
		clientTransport: deps.ClientTransport,
		serverTransport: deps.ServerTransport,
		peerStore:       deps.PeerStore,
		trackedConn:     make(map[*laneConn]struct{}),
		wakeCondCh:      make(chan struct{}),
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

	isConnectIP := e.isConnectIP()
	e.lanes = make([]*laneSlot, cfg.Lanes)
	for i := 0; i < cfg.Lanes; i++ {
		slot, err := newLaneSlot(i, cfg, isConnectIP, func(s *laneSlot) func([]byte) error {
			return func(block []byte) error {
				return e.emitClientShapedBlock(s, block)
			}
		})
		if err != nil {
			return nil, fmt.Errorf("init client lane %d: %w", i, err)
		}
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
	return e.sessionID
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
	e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
	return true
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
		peers, maxP95, pay, chaff, ctrl, hdr := e.peerTable.Snapshots(now)
		sn.Peers = peers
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
		if p95 := s.health.SojournP95Ms(); p95 > maxP95 {
			maxP95 = p95
		}
		if s.shaper != nil {
			ts := s.shaper.StatsSnapshot()
			pay += ts.PayloadBytes
			chaff += ts.ChaffBytes
			ctrl += ts.ControlBytes
			hdr += ts.HeaderBytes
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
	tConn, err := e.serverTransport.Handshake(ctx, rawConn)
	if err != nil {
		// Unauthenticated probes / fallback mirrors are handled inside ServerTransport.
		return
	}

	peerID := tConn.PeerID()
	pc := e.peerTable.ActiveByID(peerID)
	if pc == nil {
		_ = tConn.Close()
		return
	}

	isConnectIP := tConn.TransportName() == TransportConnectIP || e.isConnectIP()

	var (
		laneID    int
		sessionID uint64
		reasm     *FragReassembler
	)

	if isConnectIP {
		laneID, sessionID = pc.PickConnectIPLane()
	} else {
		// Read encrypted initial CtrlLaneInit block (packed via TFC).
		_ = tConn.SetReadDeadline(time.Now().Add(e.cfg.HandshakeTimeout.Duration()))
		firstBlk, err := tConn.ReadBlock()
		if err != nil {
			e.stats.FramingErrors.Add(1)
			_ = tConn.Close()
			return
		}
		_ = tConn.SetReadDeadline(time.Time{})

		reasm = NewFragReassembler(MaxPayloadSize)
		items, _, err := reasm.UnpackBlock(firstBlk)
		if err != nil || len(items) == 0 || items[0].SubType != SubControl {
			e.stats.FramingErrors.Add(1)
			_ = tConn.Close()
			return
		}
		initMsg, err := DecodeCtrlLaneInit(items[0].Data)
		if err != nil {
			e.stats.FramingErrors.Add(1)
			_ = tConn.Close()
			return
		}
		if initMsg.PeerID != peerID {
			e.stats.FramingErrors.Add(1)
			_ = tConn.Close()
			return
		}
		if _, ok := VerifyLaneInitMAC(e.peerStore, initMsg); !ok {
			e.stats.FramingErrors.Add(1)
			_ = tConn.Close()
			return
		}
		laneID = int(initMsg.LaneID)
		sessionID = initMsg.SessionID
	}

	// Apply OS TCP socket tuning with corrected TotalLanes and UserTimeoutMs.
	if raw := tConn.RawConn(); raw != nil {
		TuneTCPConn(raw, SocketTuneConfig{
			LaneID:         laneID,
			TotalLanes:     e.cfg.Lanes,
			CongestionCtrl: e.cfg.BulkCC,
			BrutalMbps:     e.cfg.BrutalMbps,
			BrutalCwndGain: e.cfg.BrutalCwndGain,
			NotsentLowat:   e.cfg.NotsentLowat,
			UserTimeoutMs:  e.cfg.UserTimeoutMs,
		})
	}

	lc, slot, err := pc.AttachLane(laneID, sessionID, tConn)
	if err != nil {
		_ = tConn.Close()
		return
	}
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
			if pc.ctx.Err() == nil && !lc.draining.Load() && !pc.IsRevoked() &&
				!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				e.stats.FramingErrors.Add(1)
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
			if slot.active.Load() == lc {
				slot.health.OnRxValid(now)
			}
			pc.ValidateAndDeliverInbound(lc, DecodedItem{
				SubType: SubIPComplete,
				Data:    block,
			})
			continue
		}

		items, _, err := reasm.UnpackBlock(block)
		if err != nil {
			e.stats.FramingErrors.Add(1)
			return
		}

		// Record valid peer liveness ONLY after successful unpack AND at least one
		// non-chaff sub-entry (pure TFC chaff blocks [0x00]... must NEVER refresh
		// lastRxValidAt, or CBR chaff would mask active-TX 1-way blackholes).
		sawNonPongItem := false
		for _, item := range items {
			if item.SubType == SubControl {
				if len(item.Data) > 0 && item.Data[0] != CtrlPong {
					sawNonPongItem = true
				}
				e.handleServerControl(pc, lc, slot, item.Data, now)
				continue
			}
			sawNonPongItem = true
			pc.ValidateAndDeliverInbound(lc, item)
		}
		if sawNonPongItem && slot.active.Load() == lc && pc.dedup.AcceptsSession(lc.sessionID) {
			slot.health.OnRxValid(now)
		}
	}
}

func (e *Engine) handleServerControl(pc *PeerContext, lc *laneConn, slot *laneSlot, payload []byte, now time.Time) {
	if len(payload) == 0 {
		return
	}
	switch payload[0] {
	case CtrlPing:
		seq, txMonoNs, err := DecodeCtrlPing(payload)
		if err == nil {
			// Reply CtrlPong IMMEDIATELY on THIS EXACT laneConn!
			_ = lc.sendControlNow(EncodeCtrlPong(seq, txMonoNs))
		}
	case CtrlPong:
		seq, echoMonoNs, err := DecodeCtrlPong(payload)
		if err == nil && slot.active.Load() == lc {
			slot.health.OnPong(seq, echoMonoNs, now)
		}
	case CtrlKeepalive:
		// Liveness already refreshed via lc.touch() + OnRxValid.
	case CtrlDrain:
		lc.draining.Store(true)
		if slot.active.CompareAndSwap(lc, nil) {
			slot.health.OnDisconnected()
			if slot.shaper != nil {
				slot.shaper.SetDormant(true)
			}
			pc.refreshActiveLaneCount()
		}
	case CtrlDormant:
		dormant, _, err := DecodeCtrlDormant(payload)
		if err == nil {
			pc.SetDormant(dormant, now)
		}
	}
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
			slot.shaper.SetDormant(true) // stay silent until connected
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

	// Health evaluation & active-TX blackhole detection loop (non-connect-ip).
	if !e.isConnectIP() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.clientHealthLoop(ctx)
		}()
	}

	// Dormant evaluation loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.clientDormantLoop(ctx)
	}()

	// Multi-entry standby probe & idle-aware failback loop.
	if len(e.entryMgr.Entries()) > 1 {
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
	if slot.id == 0 {
		return e.dormant.Lane0Active()
	}
	return e.dormant.BulkLanesActive()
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

		if !e.clientLaneShouldBeOpen(slot) {
			wCh := e.wakeChannel()
			select {
			case <-ctx.Done():
				return
			case <-wCh:
				// Fast wakeup redial for bulk lanes after dormancy (0..50ms default).
				if slot.isBulk {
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
			lc, err := e.dialClientLane(ctx, slot, entry)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				// On dial failure, check if enough lanes are unhealthy to fail over immediately!
				e.evaluateClientEntryFailover(ctx, entry.Name, slot.id == 0)

				delay := reconnectBackoffs[backoffIdx]
				if backoffIdx < len(reconnectBackoffs)-1 {
					backoffIdx++
				}
				wCh := e.wakeChannel()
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

		wCh := e.wakeChannel()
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
	// Start reader BEFORE swapping active so return frames are never missed.
	go func(c *laneConn) {
		e.clientReadLoop(ctx, c, slot)
		c.Close()
		e.untrackConn(c)
		if slot.active.CompareAndSwap(c, nil) {
			slot.health.OnDisconnected()
			if slot.shaper != nil {
				slot.shaper.SetDormant(true)
			}
			e.refreshClientActiveLaneCount()
			if !c.draining.Load() && e.clientLaneShouldBeOpen(slot) && ctx.Err() == nil {
				e.stats.LaneReconnects.Add(1)
				e.evaluateClientEntryFailover(ctx, c.entryName, slot.id == 0)
				select {
				case slot.reconnectCh <- struct{}{}:
				default:
				}
			}
		}
	}(lc)

	old := slot.active.Swap(lc)
	now := time.Now()
	slot.health.OnConnected(now)
	slot.health.SetDormant(e.dormant.IsDormant(), now)
	if slot.shaper != nil {
		slot.shaper.SetDormant(e.dormant.IsDormant())
	}
	e.refreshClientActiveLaneCount()
	slot.notifyReady()

	// Immediately measure lane RTT via 1 directed CtrlPing so RTT-aware coherent
	// lane selection has real measured ewmaRTT within ~1 RTT of dial/roll.
	if !lc.connectIPMode && !e.dormant.IsDormant() {
		if seq, monoNs, ok := slot.health.TriggerProbe(now); ok {
			if err := lc.sendControlNow(EncodeCtrlPing(seq, monoNs)); err != nil {
				e.detachClientConnOnError(ctx, slot, lc)
			}
		}
	}

	if old != nil && old != lc {
		old.draining.Store(true)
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
		return nil, err
	}

	if raw := tConn.RawConn(); raw != nil {
		TuneTCPConn(raw, SocketTuneConfig{
			LaneID:         slot.id,
			TotalLanes:     e.cfg.Lanes,
			CongestionCtrl: e.cfg.BulkCC,
			BrutalMbps:     e.cfg.BrutalMbps,
			BrutalCwndGain: e.cfg.BrutalCwndGain,
			NotsentLowat:   e.cfg.NotsentLowat,
			UserTimeoutMs:  e.cfg.UserTimeoutMs,
		})
	}

	isConnectIP := tConn.TransportName() == TransportConnectIP || e.isConnectIP()
	rollTarget := e.lifecycle.NewRollTarget()
	lc := newLaneConn(slot.id, e.cfg.PeerID, e.sessionID, entry.Name, tConn, slot.ctrlPacker, isConnectIP, rollTarget)

	// Send authenticated CtrlLaneInit carrying peerID + HMAC + laneID + totalLanes + sessionID
	// (strictly skipped in pure RFC 9484 connect-ip mode!).
	if !isConnectIP {
		mac := ComputeLaneInitMAC(e.clientToken, e.cfg.PeerID, uint8(slot.id), uint8(e.cfg.Lanes), e.sessionID)
		initBytes, err := EncodeCtrlLaneInit(CtrlLaneInitMsg{
			PeerID:     e.cfg.PeerID,
			TokenHMAC:  mac,
			LaneID:     uint8(slot.id),
			TotalLanes: uint8(e.cfg.Lanes),
			SessionID:  e.sessionID,
		})
		if err != nil {
			lc.Close()
			return nil, err
		}
		if err := lc.sendControlNow(initBytes); err != nil {
			lc.Close()
			return nil, fmt.Errorf("send CtrlLaneInit: %w", err)
		}
	}

	e.trackConn(lc)
	return lc, nil
}

func (e *Engine) clientLaneWriteLoop(ctx context.Context, slot *laneSlot) {
	rollCheckPeriod := 2 * time.Second
	if minAge := e.cfg.Lifecycle.RollAgeMin; minAge > 0 && minAge/4 < rollCheckPeriod {
		rollCheckPeriod = minAge / 4
		if rollCheckPeriod < 25*time.Millisecond {
			rollCheckPeriod = 25 * time.Millisecond
		}
	}
	rollTicker := time.NewTicker(rollCheckPeriod)
	defer rollTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case pkt := <-slot.sendCh:
			slot.health.RecordSojourn(time.Since(pkt.enqueuedAt))

			lc := slot.active.Load()
			if lc == nil || !slot.isHealthyForSend() {
				// If waking from close_all dormancy on Lane 0, briefly wait for cold dial.
				if slot.id == 0 && e.dormant.Mode() == DormantModeCloseAll && e.dormant.Lane0Active() {
					lc = e.waitForColdWakeLane0(ctx, slot)
				}
			}
			if lc == nil || !slot.isHealthyForSend() {
				if !failoverPacketAcrossLanes(e.lanes, slot, pkt) {
					e.stats.NoHealthyConnDrops.Add(1)
				}
				continue
			}

			if e.isConnectIP() {
				n, err := lc.writeBlock(pkt.data)
				if err != nil {
					e.stats.FramingErrors.Add(1)
					e.detachClientConnOnError(ctx, slot, lc)
					if !failoverPacketAcrossLanes(e.lanes, slot, pkt) {
						e.stats.NoHealthyConnDrops.Add(1)
					}
					continue
				}
				slot.txBytes.Add(int64(n))
				slot.health.OnTx(time.Now())
				if shouldRoll, _ := e.lifecycle.ShouldRoll(lc.rollTarget, lc.createdAt, time.Now(), lc.txBytes.Load(), lc.rxBytes.Load()); shouldRoll {
					e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
				}
				continue
			}

			item := TFCItem{
				SubType:   pkt.subType,
				DedupID:   pkt.dedupID,
				Data:      pkt.data,
				Immediate: pkt.immediate,
			}
			if err := slot.shaper.EnqueueBlocking(ctx, item); err != nil {
				return
			}

		case now := <-rollTicker.C:
			lc := slot.active.Load()
			if lc == nil || e.dormant.IsDormant() {
				continue
			}
			if shouldRoll, _ := e.lifecycle.ShouldRoll(lc.rollTarget, lc.createdAt, now, lc.txBytes.Load(), lc.rxBytes.Load()); shouldRoll {
				e.triggerMakeBeforeBreakRoll(ctx, slot, lc)
			}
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

func (e *Engine) emitClientShapedBlock(slot *laneSlot, block []byte) error {
	lc, drop := slot.selectTxConnForBlock(block)
	if drop || lc == nil {
		return nil
	}
	n, err := lc.writeBlock(block)
	if err != nil {
		slot.onTxBlockWriteFailed(block)
		e.runCtxMu.RLock()
		ctx := e.runCtx
		e.runCtxMu.RUnlock()
		if ctx != nil && ctx.Err() == nil && !lc.draining.Load() {
			e.stats.FramingErrors.Add(1)
			e.detachClientConnOnError(ctx, slot, lc)
		}
		return nil
	}
	slot.onTxBlockWritten(lc, block)
	slot.txBytes.Add(int64(n))
	now := time.Now()
	if blockContainsDataSubEntry(block) {
		slot.health.OnTx(now)
	}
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
	if slot.active.CompareAndSwap(lc, nil) {
		slot.health.OnDisconnected()
		if slot.shaper != nil {
			slot.shaper.SetDormant(true)
		}
		e.refreshClientActiveLaneCount()
		if !lc.draining.Load() && e.clientLaneShouldBeOpen(slot) {
			e.stats.LaneReconnects.Add(1)
			e.evaluateClientEntryFailover(ctx, lc.entryName, slot.id == 0)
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
			anyBlackholed := false
			lane0Blackholed := false

			var blackholedSlots []*laneSlot
			var blackholedEntry string
			for _, slot := range e.lanes {
				lc := slot.active.Load()
				if lc == nil {
					continue
				}
				act := slot.health.Evaluate(now)
				if act.SendPing {
					if err := lc.sendControlNow(EncodeCtrlPing(act.PingSeq, act.PingMonoNs)); err != nil {
						e.detachClientConnOnError(ctx, slot, lc)
						continue
					}
				}
				if act.State == LaneBlackholed && act.StateChanged {
					anyBlackholed = true
					blackholedEntry = lc.entryName
					if slot.id == 0 {
						lane0Blackholed = true
					}
					e.stats.BlackholeDetections.Add(1)
					if slot.active.CompareAndSwap(lc, nil) {
						lc.draining.Store(true)
						if slot.shaper != nil {
							slot.shaper.SetDormant(true)
						}
						e.refreshClientActiveLaneCount()
					}
					lc.Close()
					blackholedSlots = append(blackholedSlots, slot)
				}
			}

			if anyBlackholed {
				// Switch active entry FIRST if threshold met, so redials target the new healthy entry.
				e.evaluateClientEntryFailover(ctx, blackholedEntry, lane0Blackholed)
				for _, slot := range blackholedSlots {
					if e.clientLaneShouldBeOpen(slot) {
						e.stats.LaneReconnects.Add(1)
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
	if e.entryMgr == nil || len(e.entryMgr.Entries()) <= 1 || e.dormant.IsDormant() {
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
			if slot.id == 0 && st == LaneBlackholed {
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

func (e *Engine) applyDormantTransition(ctx context.Context, tr DormantTransition, now time.Time) {
	if !tr.Changed {
		return
	}

	if tr.Dormant {
		// Suppress all TFC chaff immediately.
		for _, slot := range e.lanes {
			if slot.shaper != nil {
				slot.shaper.SetDormant(true)
			}
			slot.health.SetDormant(true, now)
		}

		// Close bulk lanes 1..N gracefully.
		if tr.CloseBulkLanes {
			for i := 1; i < len(e.lanes); i++ {
				slot := e.lanes[i]
				if old := slot.active.Swap(nil); old != nil {
					old.draining.Store(true)
					_ = old.sendControlNow(EncodeCtrlDrain(uint8(slot.id)))
					old.Close()
				}
				slot.health.OnDisconnected()
			}
		}

		// Close Lane 0 ONLY in "close_all" mode; in "keep_lane0" notify server to enter dormant keepalive!
		if tr.CloseLane0 {
			slot0 := e.lanes[0]
			if old := slot0.active.Swap(nil); old != nil {
				old.draining.Store(true)
				_ = old.sendControlNow(EncodeCtrlDrain(0))
				old.Close()
			}
			slot0.health.OnDisconnected()
		} else if lc0 := e.lanes[0].active.Load(); lc0 != nil {
			_ = lc0.sendControlNow(EncodeCtrlDormant(true, tr.Mode))
		}
		e.refreshClientActiveLaneCount()
		return
	}

	// Waking from dormant!
	for _, slot := range e.lanes {
		slot.health.SetDormant(false, now)
		if slot.shaper != nil && slot.active.Load() != nil {
			slot.shaper.SetDormant(false)
		}
	}
	if lc0 := e.lanes[0].active.Load(); lc0 != nil {
		_ = lc0.sendControlNow(EncodeCtrlDormant(false, tr.Mode))
	}
	e.broadcastWake()
}

func (e *Engine) triggerMakeBeforeBreakRoll(ctx context.Context, slot *laneSlot, target *laneConn) {
	if !slot.rolling.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer slot.rolling.Store(false)

		if ctx.Err() != nil || slot.active.Load() != target || !e.clientLaneShouldBeOpen(slot) {
			return
		}

		replacement, err := e.dialClientLane(ctx, slot, e.entryMgr.ActiveEntry())
		if err != nil {
			return
		}
		e.stats.LaneRolls.Add(1)
		e.installClientLaneConn(ctx, slot, replacement, true)
	}()
}

func (e *Engine) drainAndClose(ctx context.Context, old *laneConn) {
	drainStart := time.Now()
	idleLimit := e.cfg.DrainIdle.Duration()
	maxLimit := e.cfg.DrainMax.Duration()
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

func (e *Engine) clientReadLoop(ctx context.Context, lc *laneConn, slot *laneSlot) {
	var reasm *FragReassembler
	if !lc.connectIPMode {
		reasm = NewFragReassembler(MaxPayloadSize)
	}

	for {
		block, err := lc.conn.ReadBlock()
		if err != nil {
			if ctx.Err() == nil && !lc.draining.Load() &&
				!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				e.stats.FramingErrors.Add(1)
			}
			return
		}

		now := time.Now()
		lc.rxBytes.Add(int64(len(block)))
		lc.touch()
		slot.rxBytes.Add(int64(len(block)))

		if lc.connectIPMode {
			if slot.active.Load() == lc {
				slot.health.OnRxValid(now)
			}
			e.deliverClientInboundIP(ctx, lc.laneID, false, block, now)
			continue
		}

		items, _, err := reasm.UnpackBlock(block)
		if err != nil {
			e.stats.FramingErrors.Add(1)
			return
		}

		// Record valid peer liveness ONLY after successful unpack AND at least one
		// non-chaff sub-entry (pure TFC chaff blocks must NEVER refresh lastRxValidAt).
		sawNonPongItem := false
		for _, item := range items {
			switch item.SubType {
			case SubControl:
				if len(item.Data) > 0 && item.Data[0] != CtrlPong {
					sawNonPongItem = true
				}
				e.handleClientControl(lc, slot, item.Data, now)
			case SubDualIP:
				sawNonPongItem = true
				if e.dedup.Check(e.sessionID, item.DedupID) != DedupAccept {
					e.stats.DedupHits.Add(1)
					continue
				}
				e.deliverClientInboundIP(ctx, lc.laneID, true, item.Data, now)
			case SubIPComplete:
				sawNonPongItem = true
				e.deliverClientInboundIP(ctx, lc.laneID, false, item.Data, now)
			}
		}
		if sawNonPongItem && slot.active.Load() == lc {
			slot.health.OnRxValid(now)
		}
	}
}

func (e *Engine) deliverClientInboundIP(ctx context.Context, laneID int, isDual bool, pkt []byte, now time.Time) {
	if len(pkt) == 0 {
		return
	}
	if tr := e.dormant.RecordServerTraffic(now); tr.Changed {
		e.applyDormantTransition(ctx, tr, now)
	}
	if len(e.lanes) > 1 && e.flowPin != nil {
		if meta := ParseAndClassify(pkt); meta.Proto == ProtoTCP {
			e.flowPin.ObserveInboundWithDual(meta.SymFlowHash, laneID, len(pkt), meta.IsTCPSYN, isDual, now, e.lanes)
		}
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
	case CtrlPing:
		seq, txMonoNs, err := DecodeCtrlPing(payload)
		if err == nil {
			// Reply CtrlPong on THIS EXACT laneConn!
			_ = lc.sendControlNow(EncodeCtrlPong(seq, txMonoNs))
		}
	case CtrlPong:
		seq, echoMonoNs, err := DecodeCtrlPong(payload)
		if err == nil && slot.active.Load() == lc {
			slot.health.OnPong(seq, echoMonoNs, now)
		}
	case CtrlKeepalive:
		// Already refreshed via OnRxValid.
	case CtrlDrain:
		lc.draining.Store(true)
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
// onto Lane 0 Express, Dual-Send, or Flow-Pinned Bulk Lanes with ECN CE marking.
func (e *Engine) RouteOutboundPacket(pkt []byte) {
	now := time.Now()
	if e.dormant != nil {
		if tr := e.dormant.RecordClientTraffic(now); tr.Changed {
			e.runCtxMu.RLock()
			ctx := e.runCtx
			e.runCtxMu.RUnlock()
			if ctx != nil {
				e.applyDormantTransition(ctx, tr, now)
			}
		}
	}

	if HasECT(pkt) {
		e.stats.ECTPacketsSeen.Add(1)
	}

	meta := ParseAndClassify(pkt)
	e.stats.TxPackets.Add(1)
	e.stats.TxBytes.Add(uint64(len(pkt)))

	isConnectIP := e.isConnectIP()

	// Bidirectional handshake-phase coherent lane pinning for multi-lane TCP flows:
	// keeps SYN, 2-seg ClientHello, ServerHello+Cert, Finished, and initial HTTP
	// request/response locked onto a single best-RTT lane with 0ms immediate flush.
	if meta.Proto == ProtoTCP && len(e.lanes) > 1 && e.flowPin != nil {
		if pinnedSlot, inHandshake := e.flowPin.PickOrPin(
			meta.SymFlowHash, len(pkt), meta.IsTCPSYN, meta.IsTCPFINRST, now, e.lanes,
		); inHandshake && pinnedSlot != nil {
			if meta.IsDual && !isConnectIP {
				dedupID := uint16(e.dedupSeq.Add(1))
				e.stats.DualCandidates.Add(1)

				if e.enqueueClientOnSlot(pinnedSlot, outboundPacket{
					subType:    SubDualIP,
					dedupID:    dedupID,
					data:       pkt,
					enqueuedAt: now,
					immediate:  true,
				}, false) {
					e.stats.DualCopiesSent.Add(1)
				}

				if altSlot := selectAltHealthyLane(e.lanes, pinnedSlot, meta.SymFlowHash); altSlot != nil {
					pktCopy := make([]byte, len(pkt))
					copy(pktCopy, pkt)
					if e.enqueueClientOnSlot(altSlot, outboundPacket{
						subType:    SubDualIP,
						dedupID:    dedupID,
						data:       pktCopy,
						enqueuedAt: now,
						immediate:  true,
					}, false) {
						e.stats.DualCopiesSent.Add(1)
					}
				}
				return
			}

			e.enqueueClientOnSlot(pinnedSlot, outboundPacket{
				subType:    SubIPComplete,
				data:       pkt,
				enqueuedAt: now,
				immediate:  true,
			}, pinnedSlot.isBulk)
			return
		}
	}

	// Pure RFC 9484 connect-ip bypass: strictly unmodified complete IP packets.
	if isConnectIP {
		if meta.IsExpress {
			e.enqueueClientExpress(outboundPacket{
				subType:    SubIPComplete,
				data:       pkt,
				enqueuedAt: now,
				immediate:  true,
			})
			return
		}
		var slot *laneSlot
		if meta.Proto == ProtoTCP && e.flowPin != nil {
			slot = e.flowPin.GraduatedBulkLane(meta.SymFlowHash, now, e.lanes)
		}
		if slot == nil {
			slot = pickBulkLaneForFlow(e.lanes, meta.FlowHash)
		}
		e.enqueueClientBulk(slot, pkt, now)
		return
	}

	if meta.IsDual {
		dedupID := uint16(e.dedupSeq.Add(1))
		e.stats.DualCandidates.Add(1)

		if e.enqueueClientExpress(outboundPacket{
			subType:    SubDualIP,
			dedupID:    dedupID,
			data:       pkt,
			enqueuedAt: now,
			immediate:  true,
		}) {
			e.stats.DualCopiesSent.Add(1)
		}

		if len(e.lanes) > 1 {
			if bulkSlot := pickHealthyBulkLane(e.lanes, meta.FlowHash); bulkSlot != nil {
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
					e.stats.DualCopiesSent.Add(1)
					e.stats.BulkTxPackets.Add(1)
				default:
				}
			}
		}
		return
	}

	if meta.IsExpress {
		e.enqueueClientExpress(outboundPacket{
			subType:    SubIPComplete,
			data:       pkt,
			enqueuedAt: now,
			immediate:  true,
		})
		return
	}

	var slot *laneSlot
	if meta.Proto == ProtoTCP && e.flowPin != nil {
		slot = e.flowPin.GraduatedBulkLane(meta.SymFlowHash, now, e.lanes)
	}
	if slot == nil {
		slot = pickBulkLaneForFlow(e.lanes, meta.FlowHash)
	}
	e.enqueueClientBulk(slot, pkt, now)
}

func (e *Engine) enqueueClientOnSlot(slot *laneSlot, item outboundPacket, allowECN bool) bool {
	if slot == nil {
		e.stats.NoHealthyConnDrops.Add(1)
		return false
	}
	marked := false
	if allowECN && slot.isBulk && len(slot.sendCh) >= e.cfg.BulkECNThreshold {
		marked = MarkECNCE(item.data)
	}
	select {
	case slot.sendCh <- item:
		if marked {
			e.stats.ECNMarked.Add(1)
		}
		if slot.isBulk {
			e.stats.BulkTxPackets.Add(1)
		} else {
			e.stats.Lane0TxPackets.Add(1)
		}
		return true
	default:
		if slot.isBulk {
			e.stats.BulkDrops.Add(1)
		} else {
			e.stats.Lane0Drops.Add(1)
		}
		return false
	}
}

func (e *Engine) enqueueClientExpress(item outboundPacket) bool {
	slot := pickExpressLane(e.lanes)
	if slot == nil {
		// In close_all cold wake, queue onto Lane 0 so clientLaneWriteLoop delivers once dialed.
		if e.dormant != nil && e.dormant.Mode() == DormantModeCloseAll && e.dormant.Lane0Active() {
			slot = e.lanes[0]
		} else {
			e.stats.NoHealthyConnDrops.Add(1)
			return false
		}
	}
	select {
	case slot.sendCh <- item:
		e.stats.Lane0TxPackets.Add(1)
		return true
	default:
		e.stats.Lane0Drops.Add(1)
		return false
	}
}

func (e *Engine) enqueueClientBulk(slot *laneSlot, pkt []byte, now time.Time) {
	if slot == nil || !slot.isHealthyForSend() {
		if fallback := pickAnyHealthyLane(e.lanes, 0); fallback != nil {
			slot = fallback
		} else if e.dormant != nil && e.dormant.Mode() == DormantModeCloseAll && e.dormant.Lane0Active() {
			slot = e.lanes[0]
		} else {
			e.stats.NoHealthyConnDrops.Add(1)
			return
		}
	}

	qLen := len(slot.sendCh)
	if qLen >= cap(slot.sendCh) {
		e.stats.BulkDrops.Add(1)
		return
	}
	marked := false
	if qLen >= e.cfg.BulkECNThreshold {
		marked = MarkECNCE(pkt)
	}
	select {
	case slot.sendCh <- outboundPacket{
		subType:    SubIPComplete,
		data:       pkt,
		enqueuedAt: now,
	}:
		if marked {
			e.stats.ECNMarked.Add(1)
		}
		e.stats.BulkTxPackets.Add(1)
	default:
		e.stats.BulkDrops.Add(1)
	}
}

// --- Shared Lane Selection Helpers ---

func pickExpressLane(lanes []*laneSlot) *laneSlot {
	if len(lanes) == 0 {
		return nil
	}
	if lanes[0].isHealthyForSend() {
		return lanes[0]
	}
	for i := 1; i < len(lanes); i++ {
		if lanes[i].isHealthyForSend() {
			return lanes[i]
		}
	}
	return nil
}

func pickBulkLaneForFlow(lanes []*laneSlot, flowHash uint32) *laneSlot {
	if len(lanes) == 0 {
		return nil
	}
	idx := SelectBulkLane(flowHash, len(lanes))
	slot := lanes[idx]
	if slot.isHealthyForSend() {
		return slot
	}
	if healthy := pickHealthyBulkLane(lanes, flowHash); healthy != nil {
		return healthy
	}
	if lanes[0].isHealthyForSend() {
		return lanes[0]
	}
	return slot
}

func pickHealthyBulkLane(lanes []*laneSlot, flowHash uint32) *laneSlot {
	if len(lanes) <= 1 {
		return nil
	}
	bulkCount := len(lanes) - 1
	start := int(flowHash % uint32(bulkCount))
	for i := 0; i < bulkCount; i++ {
		idx := 1 + ((start + i) % bulkCount)
		if lanes[idx].isHealthyForSend() {
			return lanes[idx]
		}
	}
	return nil
}

func pickAnyHealthyLane(lanes []*laneSlot, startIdx int) *laneSlot {
	n := len(lanes)
	for i := 0; i < n; i++ {
		cand := lanes[(startIdx+i)%n]
		if cand.isHealthyForSend() {
			return cand
		}
	}
	return nil
}

func failoverPacketAcrossLanes(lanes []*laneSlot, failed *laneSlot, pkt outboundPacket) bool {
	if pkt.retried || len(lanes) <= 1 {
		return false
	}
	pkt.retried = true
	for i := 0; i < len(lanes); i++ {
		cand := lanes[(failed.id+1+i)%len(lanes)]
		if cand == failed || !cand.isHealthyForSend() {
			continue
		}
		select {
		case cand.sendCh <- pkt:
			return true
		default:
		}
	}
	return false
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
