package directl3

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"
)

const (
	// Control message types for demand-driven bidirectional lane health probing.
	// framer.go reserves 0x01 (CtrlLaneInit), 0x02 (CtrlKeepalive), 0x03 (CtrlDrain).
	CtrlPing uint8 = 0x04 // [0x04][seq:4B][txMonoNs:8B] = 13 bytes
	CtrlPong uint8 = 0x05 // [0x05][seq:4B][echoMonoNs:8B] = 13 bytes

	ctrlPingPongWireLen = 13

	// Default mathematically consistent bidirectional health thresholds:
	// Active-TX blackhole detection = TxSilenceProbe (3.0s) + 2 * PongTimeout (2.5s) = 8.0s <= 10s.
	DefaultActiveTxWindow      = 2 * time.Second
	DefaultTxSilenceProbe      = 3 * time.Second
	DefaultPongTimeout         = 2500 * time.Millisecond
	DefaultMaxMissedPongs      = 2
	DefaultIdleKeepaliveMin    = 12 * time.Second
	DefaultIdleKeepaliveMax    = 25 * time.Second
	DefaultSojournDegradeMs    = 150.0
	DefaultSojournRecoverMs    = 100.0
	DefaultSojournWindowSize   = 128
	DefaultHealthRTTAlpha      = 0.25
	DefaultRTTProbeInterval    = 15 * time.Second
	DefaultPongTimeoutMin      = 1500 * time.Millisecond
	DefaultPongTimeoutMax      = 5 * time.Second
	DefaultDataWriteTimeout    = 8 * time.Second
	DefaultControlWriteTimeout = 5 * time.Second
	DefaultNoProgressTimeout   = 6 * time.Second
	DefaultSoftReplaceAfter    = 2 * time.Second
	maxAdaptiveQueueDelayBoost = 1500 * time.Millisecond
	pendingPingHistoryCapacity = 8
)

// EncodeCtrlPing encodes a directed CtrlPing control payload.
func EncodeCtrlPing(seq uint32, txMonoNs int64) []byte {
	var b [ctrlPingPongWireLen]byte
	b[0] = CtrlPing
	binary.BigEndian.PutUint32(b[1:5], seq)
	binary.BigEndian.PutUint64(b[5:13], uint64(txMonoNs))
	return b[:]
}

// DecodeCtrlPing parses a CtrlPing control payload.
func DecodeCtrlPing(p []byte) (seq uint32, txMonoNs int64, err error) {
	if len(p) != ctrlPingPongWireLen || p[0] != CtrlPing {
		return 0, 0, errors.New("invalid CtrlPing payload")
	}
	return binary.BigEndian.Uint32(p[1:5]), int64(binary.BigEndian.Uint64(p[5:13])), nil
}

// EncodeCtrlPong encodes a directed CtrlPong reply payload echoing seq and txMonoNs.
func EncodeCtrlPong(seq uint32, echoMonoNs int64) []byte {
	var b [ctrlPingPongWireLen]byte
	b[0] = CtrlPong
	binary.BigEndian.PutUint32(b[1:5], seq)
	binary.BigEndian.PutUint64(b[5:13], uint64(echoMonoNs))
	return b[:]
}

// DecodeCtrlPong parses a CtrlPong control payload.
func DecodeCtrlPong(p []byte) (seq uint32, echoMonoNs int64, err error) {
	if len(p) != ctrlPingPongWireLen || p[0] != CtrlPong {
		return 0, 0, errors.New("invalid CtrlPong payload")
	}
	return binary.BigEndian.Uint32(p[1:5]), int64(binary.BigEndian.Uint64(p[5:13])), nil
}

// LaneState represents the health state of a single tunnel lane.
type LaneState uint8

const (
	LaneConnecting LaneState = iota
	LaneHealthy
	LaneDegraded
	LaneBlackholed
)

func (s LaneState) String() string {
	switch s {
	case LaneConnecting:
		return "connecting"
	case LaneHealthy:
		return "healthy"
	case LaneDegraded:
		return "degraded"
	case LaneBlackholed:
		return "blackholed"
	default:
		return "unknown"
	}
}

// HealthConfig configures the demand-driven bidirectional lane health state machine.
type HealthConfig struct {
	ActiveTxWindow      time.Duration // Lane is actively sending if since(lastTxAt) < ActiveTxWindow (default 2s)
	TxSilenceProbe      time.Duration // RX silence duration during active TX before sending Ping #1 (default 3s)
	PongTimeout         time.Duration // Wait per Ping before missedPongs++ (default 2.5s)
	MaxMissedPongs      int           // Consecutive missed pongs to mark LaneBlackholed (default 2 -> ~8.0s total)
	IdleKeepaliveMin    time.Duration // Minimum idle keepalive interval (default 12s)
	IdleKeepaliveMax    time.Duration // Maximum idle keepalive interval (default 25s)
	DormantKeepaliveMin time.Duration // Minimum dormant keepalive interval (default 60s)
	DormantKeepaliveMax time.Duration // Maximum dormant keepalive interval (default 90s)
	SojournDegradeMs    float64       // p95 queue sojourn ms threshold to enter LaneDegraded (default 150ms)
	SojournRecoverMs    float64       // p95 queue sojourn ms recovery hysteresis (default 100ms)
	SojournWindowSize   int           // Ring capacity for sojourn samples (default 128)
	RTTAlpha            float64       // EWMA smoothing factor for LaneRTT (default 0.25)
	RTTProbeInterval    time.Duration // Optional active-lane RTT refresh interval (0 = disabled, default 15s)

	// v1.3 additive adaptive health & write/progress timeout controls.
	// Zero values preserve v1.2 static PongTimeout behavior unless enabled.
	AdaptivePongTimeout bool          // Enable RTT/RTO/queue-aware PongTimeout (default false for v1.2 compat)
	PongTimeoutMin      time.Duration // Adaptive PongTimeout lower bound (default 1.5s)
	PongTimeoutMax      time.Duration // Adaptive PongTimeout upper bound (default 5s)
	DataWriteTimeout    time.Duration // Write deadline for ordinary data blocks (default 8s)
	ControlWriteTimeout time.Duration // Write deadline for control/probe blocks (default 5s)
	NoProgressTimeout   time.Duration // Forward TCP ACK stall window to confirm blackhole (default 6s)
	SoftReplaceAfter    time.Duration // Stall threshold to trigger Soft-Replace MBB (default 2s)
}

// EffectiveDataWriteTimeout returns DataWriteTimeout or DefaultDataWriteTimeout if unset.
func (c HealthConfig) EffectiveDataWriteTimeout() time.Duration {
	if c.DataWriteTimeout > 0 {
		return c.DataWriteTimeout
	}
	return DefaultDataWriteTimeout
}

// EffectiveControlWriteTimeout returns ControlWriteTimeout or DefaultControlWriteTimeout if unset.
func (c HealthConfig) EffectiveControlWriteTimeout() time.Duration {
	if c.ControlWriteTimeout > 0 {
		return c.ControlWriteTimeout
	}
	return DefaultControlWriteTimeout
}

// EffectiveNoProgressTimeout returns NoProgressTimeout or DefaultNoProgressTimeout if unset.
func (c HealthConfig) EffectiveNoProgressTimeout() time.Duration {
	if c.NoProgressTimeout > 0 {
		return c.NoProgressTimeout
	}
	return DefaultNoProgressTimeout
}

// EffectiveSoftReplaceAfter returns SoftReplaceAfter or DefaultSoftReplaceAfter if unset.
func (c HealthConfig) EffectiveSoftReplaceAfter() time.Duration {
	if c.SoftReplaceAfter > 0 {
		return c.SoftReplaceAfter
	}
	return DefaultSoftReplaceAfter
}

func (c HealthConfig) effectivePongTimeoutBounds() (minTO, maxTO time.Duration) {
	minTO = c.PongTimeoutMin
	if minTO <= 0 {
		minTO = DefaultPongTimeoutMin
	}
	maxTO = c.PongTimeoutMax
	if maxTO <= 0 {
		maxTO = DefaultPongTimeoutMax
	}
	if minTO > maxTO {
		maxTO = minTO
	}
	return minTO, maxTO
}

// DefaultHealthConfig returns the Rev 2 default health configuration.
func DefaultHealthConfig() HealthConfig {
	return HealthConfig{
		ActiveTxWindow:      DefaultActiveTxWindow,
		TxSilenceProbe:      DefaultTxSilenceProbe,
		PongTimeout:         DefaultPongTimeout,
		MaxMissedPongs:      DefaultMaxMissedPongs,
		IdleKeepaliveMin:    DefaultIdleKeepaliveMin,
		IdleKeepaliveMax:    DefaultIdleKeepaliveMax,
		DormantKeepaliveMin: DefaultDormantKeepMin,
		DormantKeepaliveMax: DefaultDormantKeepMax,
		SojournDegradeMs:    DefaultSojournDegradeMs,
		SojournRecoverMs:    DefaultSojournRecoverMs,
		SojournWindowSize:   DefaultSojournWindowSize,
		RTTAlpha:            DefaultHealthRTTAlpha,
		RTTProbeInterval:    DefaultRTTProbeInterval,
		PongTimeoutMin:      DefaultPongTimeoutMin,
		PongTimeoutMax:      DefaultPongTimeoutMax,
		DataWriteTimeout:    DefaultDataWriteTimeout,
		ControlWriteTimeout: DefaultControlWriteTimeout,
		NoProgressTimeout:   DefaultNoProgressTimeout,
		SoftReplaceAfter:    DefaultSoftReplaceAfter,
	}
}

// NormalizeAndValidate fills default values and validates thresholds.
func (c *HealthConfig) NormalizeAndValidate() error {
	if c.ActiveTxWindow <= 0 {
		c.ActiveTxWindow = DefaultActiveTxWindow
	}
	if c.TxSilenceProbe <= 0 {
		c.TxSilenceProbe = DefaultTxSilenceProbe
	}
	if c.PongTimeout <= 0 {
		c.PongTimeout = DefaultPongTimeout
	}
	if c.MaxMissedPongs <= 0 {
		c.MaxMissedPongs = DefaultMaxMissedPongs
	}
	if c.IdleKeepaliveMin <= 0 {
		c.IdleKeepaliveMin = DefaultIdleKeepaliveMin
	}
	if c.IdleKeepaliveMax <= 0 {
		c.IdleKeepaliveMax = DefaultIdleKeepaliveMax
	}
	if c.IdleKeepaliveMin > c.IdleKeepaliveMax {
		return fmt.Errorf("health idle_keepalive_min %v > max %v", c.IdleKeepaliveMin, c.IdleKeepaliveMax)
	}
	if c.DormantKeepaliveMin <= 0 {
		c.DormantKeepaliveMin = DefaultDormantKeepMin
	}
	if c.DormantKeepaliveMax <= 0 {
		c.DormantKeepaliveMax = DefaultDormantKeepMax
	}
	if c.DormantKeepaliveMin > c.DormantKeepaliveMax {
		return fmt.Errorf("health dormant_keepalive_min %v > max %v", c.DormantKeepaliveMin, c.DormantKeepaliveMax)
	}
	if c.SojournDegradeMs <= 0 {
		c.SojournDegradeMs = DefaultSojournDegradeMs
	}
	if c.SojournRecoverMs <= 0 {
		c.SojournRecoverMs = c.SojournDegradeMs * (DefaultSojournRecoverMs / DefaultSojournDegradeMs)
	}
	if c.SojournRecoverMs > c.SojournDegradeMs {
		c.SojournRecoverMs = c.SojournDegradeMs
	}
	if c.SojournWindowSize <= 0 {
		c.SojournWindowSize = DefaultSojournWindowSize
	}
	if c.RTTAlpha <= 0 || c.RTTAlpha > 1 {
		c.RTTAlpha = DefaultHealthRTTAlpha
	}
	if c.RTTProbeInterval < 0 {
		c.RTTProbeInterval = 0
	}
	if c.PongTimeoutMin <= 0 {
		c.PongTimeoutMin = DefaultPongTimeoutMin
	}
	if c.PongTimeoutMax <= 0 {
		c.PongTimeoutMax = DefaultPongTimeoutMax
	}
	if c.PongTimeoutMin > c.PongTimeoutMax {
		return fmt.Errorf("health pong_timeout_min %v > max %v", c.PongTimeoutMin, c.PongTimeoutMax)
	}
	if c.DataWriteTimeout <= 0 {
		c.DataWriteTimeout = DefaultDataWriteTimeout
	}
	if c.ControlWriteTimeout <= 0 {
		c.ControlWriteTimeout = DefaultControlWriteTimeout
	}
	if c.NoProgressTimeout <= 0 {
		c.NoProgressTimeout = DefaultNoProgressTimeout
		maxProbeWindow := c.TxSilenceProbe + time.Duration(c.MaxMissedPongs)*c.PongTimeout
		if !c.AdaptivePongTimeout && maxProbeWindow > 0 && maxProbeWindow < c.NoProgressTimeout {
			c.NoProgressTimeout = c.TxSilenceProbe + time.Duration(max(1, c.MaxMissedPongs-1))*c.PongTimeout
		}
	}
	if c.SoftReplaceAfter <= 0 {
		c.SoftReplaceAfter = DefaultSoftReplaceAfter
	}
	return nil
}

// SojournTracker is a bounded ring buffer tracking outbound queue sojourn
// latencies and reporting p95 in milliseconds.
type SojournTracker struct {
	mu      sync.Mutex
	samples []float64
	scratch []float64
	dirty   bool
	head    int
	count   int
}

// NewSojournTracker creates a ring tracker with the given sample window size.
func NewSojournTracker(windowSize int) *SojournTracker {
	if windowSize <= 0 {
		windowSize = DefaultSojournWindowSize
	}
	return &SojournTracker{
		samples: make([]float64, windowSize),
		scratch: make([]float64, windowSize),
	}
}

// Record adds one queue sojourn duration sample to the ring.
func (st *SojournTracker) Record(d time.Duration) {
	if d < 0 {
		d = 0
	}
	ms := float64(d) / float64(time.Millisecond)
	st.mu.Lock()
	st.dirty = true
	st.samples[st.head] = ms
	st.head = (st.head + 1) % len(st.samples)
	if st.count < len(st.samples) {
		st.count++
	}
	st.mu.Unlock()
}

// P95Ms returns the 95th percentile queue sojourn latency in milliseconds.
func (st *SojournTracker) P95Ms() float64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.count == 0 {
		return 0
	}
	buf := st.scratch[:st.count]
	copy(buf, st.samples[:st.count])
	slices.Sort(buf)
	idx := int(math.Ceil(0.95*float64(st.count))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= st.count {
		idx = st.count - 1
	}
	return buf[idx]
}

// Count returns the number of recorded samples currently in the ring.
func (st *SojournTracker) Count() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.count
}

// End a burst after a full evaluation period with neither a new write
// nor pending bytes. A cached spike is not a second observation.
func (st *SojournTracker) endInterval(empty bool) {
	st.mu.Lock()
	if empty && !st.dirty {
		st.head, st.count = 0, 0
	}
	st.dirty = false
	st.mu.Unlock()
}

func (st *SojournTracker) Reset() {
	st.mu.Lock()
	defer st.mu.Unlock()
	clear(st.samples)
	st.dirty = false
	st.head = 0
	st.count = 0
}

// TCPProgressHint supplies outer TCP_INFO progress telemetry to LaneHealth
// without coupling health.go directly to OS-specific socket samplers.
type TCPProgressHint struct {
	Valid           bool
	SRTT            time.Duration
	RTTVar          time.Duration
	RTO             time.Duration
	QueueDelay      time.Duration
	TxOutstanding   bool
	LastAckProgress time.Time
	RxProgress      bool
	RetransRatio    float64
}

// HealthAction describes the action produced by evaluating LaneHealth at time now.
type HealthAction struct {
	SendPing     bool
	PingSeq      uint32
	PingMonoNs   int64
	State        LaneState
	PrevState    LaneState
	StateChanged bool
	SoftReplace  bool
	Reason       string
}

// HealthSnapshot is a point-in-time diagnostic view of a lane's health state.
type HealthSnapshot struct {
	LatePongs      uint64        `json:"late_pongs"`
	LaneID         int           `json:"lane_id"`
	State          LaneState     `json:"state"`
	StateName      string        `json:"state_name"`
	RTTMs          float64       `json:"rtt_ms"`
	MissedPongs    int           `json:"missed_pongs"`
	ProbeInFlight  bool          `json:"probe_in_flight"`
	Dormant        bool          `json:"dormant"`
	SojournP95Ms   float64       `json:"sojourn_p95_ms"`
	LastTxAt       time.Time     `json:"last_tx_at"`
	LastRxValidAt  time.Time     `json:"last_rx_valid_at"`
	PingsSent      uint64        `json:"pings_sent"`
	PongsReceived  uint64        `json:"pongs_received"`
	BlackholeCount uint64        `json:"blackhole_count"`
	RTT            time.Duration `json:"-"`
}

type pendingPing struct {
	seq      uint32
	txMonoNs int64
	sentAt   time.Time
	timeout  time.Duration
	deadline time.Time
}

// LaneHealth implements the demand-driven bidirectional health state machine
// for a single tunnel lane. It strictly separates lastTxAt from lastRxValidAt
// so sustained asymmetric downloads never trigger false blackhole kills.
type LaneHealth struct {
	mu        sync.Mutex
	laneID    int
	cfg       HealthConfig
	monoEpoch time.Time

	state           LaneState
	lastTxAt        time.Time // Updated ONLY on outbound data transmission (never on probe ping or RX)
	lastRxValidAt   time.Time // Updated ONLY on valid decrypted peer frame (data or CtrlPong)
	connectedAt     time.Time
	dormant         bool
	nextKeepaliveAt time.Time

	asyncProbe, noProbes          bool
	probeRequestedAt, probeWaitAt time.Time
	probeDeadline                 time.Time
	unackedTxSince, afterPingTx   time.Time
	latePongs                     uint64
	cachedP95                     float64
	probeInFlight                 bool
	probeSentAt                   time.Time
	missedPongs                   int
	pingSeq                       uint32
	pendingPings                  [pendingPingHistoryCapacity]pendingPing
	pendingHead                   int
	tcpHint                       TCPProgressHint

	rttVar    time.Duration
	samples   uint64
	hasRTT    bool
	ewmaRTT   time.Duration
	lastRTTAt time.Time

	sojourn         *SojournTracker
	sojournDegraded bool

	pingsSent      uint64
	pongsReceived  uint64
	blackholeCount uint64
}

// NewLaneHealth constructs a LaneHealth starting in LaneConnecting at time.Now().
func NewLaneHealth(laneID int, cfg HealthConfig) (*LaneHealth, error) {
	return NewLaneHealthAt(laneID, cfg, time.Now())
}

// NewLaneHealthAt constructs a LaneHealth with an explicit monotonic epoch (ideal for deterministic tests).
func NewLaneHealthAt(laneID int, cfg HealthConfig, epoch time.Time) (*LaneHealth, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &LaneHealth{
		laneID:    laneID,
		cfg:       cfg,
		monoEpoch: epoch,
		state:     LaneConnecting,
		sojourn:   NewSojournTracker(cfg.SojournWindowSize),
	}, nil
}

func (h *LaneHealth) monoNsLocked(now time.Time) int64 {
	return now.Sub(h.monoEpoch).Nanoseconds()
}

func (h *LaneHealth) nextKeepaliveDelayLocked() time.Duration {
	if h.dormant {
		return cryptoRandDuration(h.cfg.DormantKeepaliveMin, h.cfg.DormantKeepaliveMax)
	}
	return cryptoRandDuration(h.cfg.IdleKeepaliveMin, h.cfg.IdleKeepaliveMax)
}

// UpdateTCPHint updates the latest outer TCP progress telemetry for this lane.
func (h *LaneHealth) UpdateTCPHint(hint TCPProgressHint) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.tcpHint = hint
}

// EffectivePongTimeout returns the active Pong timeout at time now. When
// HealthConfig.AdaptivePongTimeout is enabled and RTT/RTO samples exist, it
// computes clamp(min, max, max(min, 3*BaseRTT + 4*BaseVar, 2*RTO) + min(1.5s, QueueDelay));
// otherwise it falls back to HealthConfig.PongTimeout.
func (h *LaneHealth) EffectivePongTimeout(now time.Time) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.effectivePongTimeoutLocked(now)
}

func (h *LaneHealth) effectivePongTimeoutLocked(_ time.Time) time.Duration {
	fallback := h.cfg.PongTimeout
	if fallback <= 0 {
		fallback = DefaultPongTimeout
	}
	if !h.cfg.AdaptivePongTimeout {
		return fallback
	}
	hasTCPSample := h.tcpHint.Valid && (h.tcpHint.SRTT > 0 || h.tcpHint.RTO > 0)
	if !h.hasRTT && !hasTCPSample {
		return fallback
	}

	minTO, maxTO := h.cfg.effectivePongTimeoutBounds()

	var baseRTT, baseVar, rto, qDelay time.Duration
	if h.hasRTT {
		if h.ewmaRTT > baseRTT {
			baseRTT = h.ewmaRTT
		}
		if h.rttVar > baseVar {
			baseVar = h.rttVar
		}
	}
	if h.tcpHint.Valid {
		if h.tcpHint.SRTT > baseRTT {
			baseRTT = h.tcpHint.SRTT
		}
		if h.tcpHint.RTTVar > baseVar {
			baseVar = h.tcpHint.RTTVar
		}
		if h.tcpHint.RTO > 0 {
			rto = h.tcpHint.RTO
		}
		if h.tcpHint.QueueDelay > 0 {
			qDelay = h.tcpHint.QueueDelay
			if qDelay > maxAdaptiveQueueDelayBoost {
				qDelay = maxAdaptiveQueueDelayBoost
			}
		}
	}

	cand := minTO
	if v := 3*baseRTT + 4*baseVar; v > cand {
		cand = v
	}
	if v := 2 * rto; v > cand {
		cand = v
	}
	cand += qDelay
	if cand < minTO {
		cand = minTO
	}
	if cand > maxTO {
		cand = maxTO
	}
	return cand
}

func (h *LaneHealth) issuePingLocked(now time.Time) (uint32, int64) {
	h.pingSeq++
	if h.pingSeq == 0 {
		h.pingSeq = 1
	}
	seq := h.pingSeq
	monoNs := h.monoNsLocked(now)
	timeout := h.effectivePongTimeoutLocked(now)
	h.probeInFlight = true
	h.probeRequestedAt = now
	h.afterPingTx = time.Time{}
	var sentAt, waitAt, deadline time.Time
	if h.asyncProbe {
		monoNs = 0
	} else {
		sentAt = now
		waitAt = now
		deadline = now.Add(timeout)
		h.pingsSent++
	}
	h.probeSentAt, h.probeWaitAt, h.probeDeadline = sentAt, waitAt, deadline
	h.pendingPings[h.pendingHead] = pendingPing{
		seq:      seq,
		txMonoNs: monoNs,
		sentAt:   sentAt,
		timeout:  timeout,
		deadline: deadline,
	}
	h.pendingHead = (h.pendingHead + 1) % pendingPingHistoryCapacity
	return seq, monoNs
}

// Called with the lane write lock held. A Pong can arrive before WriteBlock returns.
func (h *LaneHealth) startProbe(seq uint32, now time.Time) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	mono := h.monoNsLocked(now)
	timeout := h.effectivePongTimeoutLocked(now)
	h.probeSentAt = now
	h.probeDeadline = time.Time{}
	idx := (h.pendingHead + len(h.pendingPings) - 1) % len(h.pendingPings)
	for i := range h.pendingPings {
		if h.pendingPings[i].seq == seq {
			idx = i
			break
		}
	}
	h.pendingPings[idx] = pendingPing{
		seq:      seq,
		txMonoNs: mono,
		sentAt:   now,
		timeout:  timeout,
	}
	h.pingsSent++
	return mono
}

func (h *LaneHealth) waitForPong(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.probeWaitAt = now
	if !h.probeInFlight {
		return
	}
	for i := range h.pendingPings {
		if h.pendingPings[i].seq == h.pingSeq && h.pendingPings[i].seq != 0 {
			timeout := h.pendingPings[i].timeout
			if timeout <= 0 {
				timeout = h.effectivePongTimeoutLocked(now)
				h.pendingPings[i].timeout = timeout
			}
			deadline := now.Add(timeout)
			h.pendingPings[i].deadline = deadline
			h.probeDeadline = deadline
			return
		}
	}
}

func (h *LaneHealth) recomputeBaselineStateLocked() LaneState {
	if h.state == LaneConnecting || h.state == LaneBlackholed {
		return h.state
	}
	if h.missedPongs > 0 || h.sojournDegraded {
		return LaneDegraded
	}
	return LaneHealthy
}

// OnConnected marks the lane as established at time now, resetting probe state
// and transitioning into LaneHealthy.
func (h *LaneHealth) OnConnected(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.state = LaneHealthy
	h.connectedAt = now
	h.lastRxValidAt = now
	h.lastTxAt = time.Time{}
	h.samples, h.rttVar = 0, 0
	h.hasRTT = false
	h.ewmaRTT = 0
	h.lastRTTAt = time.Time{}
	h.probeInFlight = false
	h.probeSentAt, h.probeWaitAt, h.probeRequestedAt = time.Time{}, time.Time{}, time.Time{}
	h.probeDeadline = time.Time{}
	h.unackedTxSince, h.afterPingTx = time.Time{}, time.Time{}
	h.tcpHint = TCPProgressHint{}
	h.cachedP95 = 0
	h.missedPongs = 0
	h.sojournDegraded = false
	clear(h.pendingPings[:])
	h.pendingHead = 0
	h.sojourn.Reset()
	h.nextKeepaliveAt = now.Add(h.nextKeepaliveDelayLocked())
}

// OnDisconnected transitions the lane back to LaneConnecting (e.g. socket closed).
func (h *LaneHealth) OnDisconnected() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.state = LaneConnecting
	h.probeSentAt, h.probeWaitAt, h.probeRequestedAt = time.Time{}, time.Time{}, time.Time{}
	h.probeDeadline = time.Time{}
	h.probeInFlight = false
	h.unackedTxSince, h.afterPingTx = time.Time{}, time.Time{}
	h.tcpHint = TCPProgressHint{}
	h.cachedP95 = 0
	h.missedPongs = 0
	h.sojournDegraded = false
	clear(h.pendingPings[:])
}

// OnTx records an outbound data transmission on this lane.
// It NEVER modifies lastRxValidAt.
func (h *LaneHealth) OnTx(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastTxAt = now
	if h.unackedTxSince.IsZero() {
		h.unackedTxSince = now
	}
	if h.probeInFlight && !h.probeSentAt.IsZero() && h.afterPingTx.IsZero() {
		h.afterPingTx = now
	}
}

// OnRxValid records arrival of a valid, authenticated & decrypted peer frame on
// this exact lane. It NEVER modifies lastTxAt, and it intentionally does NOT
// clear an in-flight CtrlPing or missedPongs: unsolicited peer RX proves only
// reverse-path liveness, whereas clearing an in-flight probe requires a
// matching CtrlPong via OnPong to prove forward-path reachability.
func (h *LaneHealth) OnRxValid(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.lastRxValidAt = now
	h.nextKeepaliveAt = now.Add(h.nextKeepaliveDelayLocked())
}

// OnPong processes a directed CtrlPong reply received on this exact lane.
func (h *LaneHealth) OnPong(seq uint32, echoMonoNs int64, now time.Time) (rtt time.Duration, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	matchedIdx := -1
	for i := range h.pendingPings {
		if h.pendingPings[i].seq != 0 && h.pendingPings[i].seq == seq && h.pendingPings[i].txMonoNs == echoMonoNs && !h.pendingPings[i].sentAt.IsZero() {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		return 0, false
	}

	sent := h.pendingPings[matchedIdx]
	// Consume matched ping entry so replayed pongs cannot corrupt RTT.
	h.pendingPings[matchedIdx] = pendingPing{}

	expired := !sent.deadline.IsZero() && !now.Before(sent.deadline)
	if !h.probeInFlight || seq != h.pingSeq || expired {
		h.latePongs++
		return 0, false
	}
	h.unackedTxSince = h.afterPingTx
	rtt = now.Sub(sent.sentAt)
	if rtt < 0 {
		rtt = 0
	}

	if !h.hasRTT {
		h.ewmaRTT = rtt
		h.hasRTT = true
	} else {
		delta := (rtt - h.ewmaRTT).Abs()
		h.rttVar = time.Duration(.75*float64(h.rttVar) + .25*float64(delta))
		alpha := h.cfg.RTTAlpha
		h.ewmaRTT = time.Duration((1.0-alpha)*float64(h.ewmaRTT) + alpha*float64(rtt))
	}

	h.samples++
	h.pongsReceived++
	h.lastRxValidAt = now
	h.lastRTTAt = now
	h.missedPongs = 0
	h.probeInFlight = false
	h.probeDeadline = time.Time{}
	h.nextKeepaliveAt = now.Add(h.nextKeepaliveDelayLocked())
	if h.state != LaneConnecting && h.state != LaneBlackholed {
		h.state = h.recomputeBaselineStateLocked()
	}
	return rtt, true
}

// RecordSojourn only appends a sample. Evaluate refreshes the routing cache.
func (h *LaneHealth) RecordSojourn(d time.Duration) { h.sojourn.Record(d) }

// SetDormant switches idle keepalive pacing between active idle [12s..25s] and
// dormant [60s..90s], rescheduling the next keepalive deadline relative to now/lastRxValidAt.
func (h *LaneHealth) SetDormant(dormant bool, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.dormant == dormant {
		return
	}
	h.dormant = dormant
	base := h.lastRxValidAt
	if base.IsZero() {
		base = now
	}
	candidate := base.Add(h.nextKeepaliveDelayLocked())
	if candidate.Before(now) {
		candidate = now.Add(h.nextKeepaliveDelayLocked())
	}
	h.nextKeepaliveAt = candidate
}

// Evaluate advances the lane health state machine to time now and returns any
// probe action or state transition the caller must execute.
func (h *LaneHealth) Evaluate(now time.Time) HealthAction {
	h.mu.Lock()
	defer h.mu.Unlock()

	p95 := h.sojourn.P95Ms()
	h.cachedP95 = p95
	prev := h.state
	if h.state == LaneConnecting || h.state == LaneBlackholed {
		return HealthAction{
			State:     h.state,
			PrevState: prev,
		}
	}

	// Update sojourn degradation hysteresis.
	if !h.sojournDegraded && p95 > h.cfg.SojournDegradeMs {
		h.sojournDegraded = true
	} else if h.sojournDegraded && p95 <= h.cfg.SojournRecoverMs {
		h.sojournDegraded = false
	}

	// CONNECT-IP has no private control frames but still needs queue pressure updates.
	if h.noProbes {
		h.state = h.recomputeBaselineStateLocked()
		return HealthAction{State: h.state, PrevState: prev, StateChanged: prev != h.state}
	}

	// 1. Check in-flight directed CtrlPing timeout.
	//    Once probeInFlight is true, ONLY a matching OnPong(seq, ...) clears it;
	//    unsolicited peer RX (or TCP RxProgress alone) cannot prove forward-path
	//    reachability during a 1-way TX blackhole.
	if h.probeInFlight {
		if !h.probeDeadline.IsZero() && !now.Before(h.probeDeadline) {
			h.missedPongs++

			if h.tcpHint.Valid {
				noProgTO := h.cfg.EffectiveNoProgressTimeout()
				txAdvancing := !h.tcpHint.LastAckProgress.IsZero() && now.Sub(h.tcpHint.LastAckProgress) < noProgTO
				progRef := h.tcpHint.LastAckProgress
				if progRef.IsZero() {
					progRef = h.unackedTxSince
					if progRef.IsZero() {
						progRef = h.connectedAt
					}
				}
				txStalledHard := h.tcpHint.TxOutstanding && !progRef.IsZero() && now.Sub(progRef) >= noProgTO

				if txAdvancing {
					// Outer TCP forward ACK progress is advancing despite delayed Pong:
					// never false-kill LaneBlackholed; keep LaneDegraded and request
					// Soft-Replace MBB on repeated timeouts while continuing to probe.
					h.state = LaneDegraded
					seq, monoNs := h.issuePingLocked(now)
					softReplace := h.missedPongs >= h.cfg.MaxMissedPongs
					reason := "pong_timeout_retry"
					if softReplace {
						reason = "pong_timeout_tcp_progress_soft_replace"
					}
					return HealthAction{
						SendPing:     true,
						PingSeq:      seq,
						PingMonoNs:   monoNs,
						State:        LaneDegraded,
						PrevState:    prev,
						StateChanged: prev != LaneDegraded,
						SoftReplace:  softReplace,
						Reason:       reason,
					}
				}

				// No forward TCP ACK progress: confirm true blackhole if TxOutstanding
				// has stalled >= NoProgressTimeout OR MaxMissedPongs has been reached.
				if txStalledHard || h.missedPongs >= h.cfg.MaxMissedPongs {
					h.probeInFlight = false
					h.probeDeadline = time.Time{}
					h.state = LaneBlackholed
					h.blackholeCount++
					return HealthAction{
						State:        LaneBlackholed,
						PrevState:    prev,
						StateChanged: prev != LaneBlackholed,
						Reason:       "pong_timeout_blackholed",
					}
				}

				h.state = LaneDegraded
				seq, monoNs := h.issuePingLocked(now)
				return HealthAction{
					SendPing:     true,
					PingSeq:      seq,
					PingMonoNs:   monoNs,
					State:        LaneDegraded,
					PrevState:    prev,
					StateChanged: prev != LaneDegraded,
					Reason:       "pong_timeout_retry",
				}
			}

			if h.missedPongs >= h.cfg.MaxMissedPongs {
				h.probeInFlight = false
				h.probeDeadline = time.Time{}
				h.state = LaneBlackholed
				h.blackholeCount++
				return HealthAction{
					State:        LaneBlackholed,
					PrevState:    prev,
					StateChanged: prev != LaneBlackholed,
					Reason:       "pong_timeout_blackholed",
				}
			}

			// First missed pong -> LaneDegraded + immediately dispatch Ping #2!
			h.state = LaneDegraded
			seq, monoNs := h.issuePingLocked(now)
			return HealthAction{
				SendPing:     true,
				PingSeq:      seq,
				PingMonoNs:   monoNs,
				State:        LaneDegraded,
				PrevState:    prev,
				StateChanged: prev != LaneDegraded,
				Reason:       "pong_timeout_retry",
			}
		}

		// Still waiting for in-flight Pong within per-ping deadline.
		h.state = h.recomputeBaselineStateLocked()
		return HealthAction{
			State:        h.state,
			PrevState:    prev,
			StateChanged: h.state != prev,
		}
	}

	// 2. No probe currently in flight: refresh baseline state (sojourn recovery/degradation).
	h.state = h.recomputeBaselineStateLocked()

	// 3. Inbound traffic cannot acknowledge our writes. A single short
	// transmission can outlive ActiveTxWindow before it needs a probe.
	activeTx := !h.lastTxAt.IsZero() && now.Sub(h.lastTxAt) < h.cfg.ActiveTxWindow
	rxSilent := now.Sub(h.lastRxValidAt) >= h.cfg.TxSilenceProbe
	overdue := !h.unackedTxSince.IsZero() && now.Sub(h.unackedTxSince) >= h.cfg.TxSilenceProbe
	if !h.dormant && (activeTx && rxSilent || overdue) {
		seq, monoNs := h.issuePingLocked(now)
		return HealthAction{
			SendPing:     true,
			PingSeq:      seq,
			PingMonoNs:   monoNs,
			State:        h.state,
			PrevState:    prev,
			StateChanged: h.state != prev,
			Reason:       "active_tx_silence",
		}
	}

	// 4. Optional active-lane RTT freshness refresh during sustained bidirectional traffic
	//    (where active_tx_silence & idle_keepalive do not fire). Never fires while dormant
	//    or during idle periods so idle/dormant keepalive cadence is strictly preserved.
	if activeTx && !rxSilent && !h.dormant && h.cfg.RTTProbeInterval > 0 {
		ref := h.lastRTTAt
		if ref.IsZero() {
			ref = h.connectedAt
		}
		if !ref.IsZero() && now.Sub(ref) >= h.cfg.RTTProbeInterval {
			seq, monoNs := h.issuePingLocked(now)
			return HealthAction{
				SendPing:     true,
				PingSeq:      seq,
				PingMonoNs:   monoNs,
				State:        h.state,
				PrevState:    prev,
				StateChanged: h.state != prev,
				Reason:       "rtt_refresh",
			}
		}
	}

	// 5. Idle / Dormant lane keepalive rule: jittered [12s..25s] (or [60s..90s] when dormant).
	if !activeTx && !h.nextKeepaliveAt.IsZero() && !now.Before(h.nextKeepaliveAt) {
		seq, monoNs := h.issuePingLocked(now)
		reason := "idle_keepalive"
		if h.dormant {
			reason = "dormant_keepalive"
		}
		return HealthAction{
			SendPing:     true,
			PingSeq:      seq,
			PingMonoNs:   monoNs,
			State:        h.state,
			PrevState:    prev,
			StateChanged: h.state != prev,
			Reason:       reason,
		}
	}

	reason := ""
	if h.state != prev && h.sojournDegraded {
		reason = "sojourn_degraded"
	} else if h.state != prev && h.state == LaneHealthy {
		reason = "recovered_healthy"
	}
	return HealthAction{
		State:        h.state,
		PrevState:    prev,
		StateChanged: h.state != prev,
		Reason:       reason,
	}
}

// State returns the current LaneState.
func (h *LaneHealth) State() LaneState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

// HasRTT reports whether at least one valid CtrlPong RTT sample has been recorded
// on the current lane connection.
func (h *LaneHealth) HasRTT() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hasRTT
}

// RTT returns the current EWMA lane RTT.
func (h *LaneHealth) RTT() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ewmaRTT
}

// TriggerProbe immediately issues a directed CtrlPing if the lane is connected
// (LaneHealthy or LaneDegraded) and no probe is currently in flight.
func (h *LaneHealth) TriggerProbe(now time.Time) (seq uint32, monoNs int64, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state != LaneHealthy && h.state != LaneDegraded {
		return 0, 0, false
	}
	if h.probeInFlight {
		return 0, 0, false
	}
	seq, monoNs = h.issuePingLocked(now)
	return seq, monoNs, true
}

// SojournP95Ms returns the current p95 queue sojourn latency in milliseconds.
func (h *LaneHealth) SojournP95Ms() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cachedP95
}

// Snapshot returns a thread-safe HealthSnapshot for stats/logging.
func (h *LaneHealth) Snapshot() HealthSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	return HealthSnapshot{
		LaneID:         h.laneID,
		State:          h.state,
		StateName:      h.state.String(),
		RTT:            h.ewmaRTT,
		RTTMs:          float64(h.ewmaRTT) / float64(time.Millisecond),
		MissedPongs:    h.missedPongs,
		ProbeInFlight:  h.probeInFlight,
		Dormant:        h.dormant,
		SojournP95Ms:   h.cachedP95,
		LatePongs:      h.latePongs,
		LastTxAt:       h.lastTxAt,
		LastRxValidAt:  h.lastRxValidAt,
		PingsSent:      h.pingsSent,
		PongsReceived:  h.pongsReceived,
		BlackholeCount: h.blackholeCount,
	}
}

func (h *LaneHealth) networkScoreMs(fallback float64) float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.hasRTT {
		return fallback
	}
	weight := min(1., max(0., (float64(h.samples)-1)/4))
	return (float64(h.ewmaRTT) + 2*weight*float64(h.rttVar)) / float64(time.Millisecond)
}
