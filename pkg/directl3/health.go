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
	return nil
}

// SojournTracker is a bounded ring buffer tracking outbound queue sojourn
// latencies and reporting p95 in milliseconds.
type SojournTracker struct {
	mu      sync.Mutex
	samples []float64
	scratch []float64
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

// Reset clears all recorded sojourn samples.
func (st *SojournTracker) Reset() {
	st.mu.Lock()
	defer st.mu.Unlock()
	clear(st.samples)
	st.head = 0
	st.count = 0
}

// HealthAction describes the action produced by evaluating LaneHealth at time now.
type HealthAction struct {
	SendPing     bool
	PingSeq      uint32
	PingMonoNs   int64
	State        LaneState
	PrevState    LaneState
	StateChanged bool
	Reason       string
}

// HealthSnapshot is a point-in-time diagnostic view of a lane's health state.
type HealthSnapshot struct {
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

	probeInFlight bool
	probeSentAt   time.Time
	missedPongs   int
	pingSeq       uint32
	pendingPings  [pendingPingHistoryCapacity]pendingPing
	pendingHead   int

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

func (h *LaneHealth) issuePingLocked(now time.Time) (uint32, int64) {
	h.pingSeq++
	if h.pingSeq == 0 {
		h.pingSeq = 1
	}
	seq := h.pingSeq
	monoNs := h.monoNsLocked(now)
	h.probeInFlight = true
	h.probeSentAt = now
	h.pendingPings[h.pendingHead] = pendingPing{
		seq:      seq,
		txMonoNs: monoNs,
		sentAt:   now,
	}
	h.pendingHead = (h.pendingHead + 1) % pendingPingHistoryCapacity
	h.pingsSent++
	return seq, monoNs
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
	h.hasRTT = false
	h.ewmaRTT = 0
	h.lastRTTAt = time.Time{}
	h.probeInFlight = false
	h.probeSentAt = time.Time{}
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
	h.probeInFlight = false
	h.missedPongs = 0
	h.sojournDegraded = false
}

// OnTx records an outbound data transmission on this lane.
// It NEVER modifies lastRxValidAt.
func (h *LaneHealth) OnTx(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastTxAt = now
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
// It validates seq against recently sent pings, updates lastRxValidAt and EWMA
// LaneRTT, resets missedPongs=0, clears probeInFlight, and restores LaneHealthy
// (unless queue sojourn is currently degraded).
func (h *LaneHealth) OnPong(seq uint32, echoMonoNs int64, now time.Time) (rtt time.Duration, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	matchedIdx := -1
	for i := range h.pendingPings {
		if h.pendingPings[i].seq != 0 && h.pendingPings[i].seq == seq {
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

	// Prefer echoed monotonic timestamp if it matches what we sent; otherwise use sent.sentAt.
	if echoMonoNs == sent.txMonoNs {
		rtt = time.Duration(h.monoNsLocked(now) - echoMonoNs)
	} else {
		rtt = now.Sub(sent.sentAt)
	}
	if rtt < 0 {
		rtt = 0
	}

	if !h.hasRTT {
		h.ewmaRTT = rtt
		h.hasRTT = true
	} else {
		alpha := h.cfg.RTTAlpha
		h.ewmaRTT = time.Duration((1.0-alpha)*float64(h.ewmaRTT) + alpha*float64(rtt))
	}

	h.pongsReceived++
	h.lastRxValidAt = now
	h.lastRTTAt = now
	h.missedPongs = 0
	h.probeInFlight = false
	h.nextKeepaliveAt = now.Add(h.nextKeepaliveDelayLocked())
	if h.state != LaneConnecting && h.state != LaneBlackholed {
		h.state = h.recomputeBaselineStateLocked()
	}
	return rtt, true
}

// RecordSojourn records a packet's outbound queue sojourn latency and updates
// sojourn-based degradation state (> SojournDegradeMs -> LaneDegraded).
func (h *LaneHealth) RecordSojourn(d time.Duration) {
	h.sojourn.Record(d)
	p95 := h.sojourn.P95Ms()

	h.mu.Lock()
	defer h.mu.Unlock()

	if !h.sojournDegraded && p95 > h.cfg.SojournDegradeMs {
		h.sojournDegraded = true
	} else if h.sojournDegraded && p95 <= h.cfg.SojournRecoverMs {
		h.sojournDegraded = false
	}
	if h.state != LaneConnecting && h.state != LaneBlackholed {
		h.state = h.recomputeBaselineStateLocked()
	}
}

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
	p95 := h.sojourn.P95Ms()

	h.mu.Lock()
	defer h.mu.Unlock()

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

	// 1. Check in-flight directed CtrlPing timeout.
	//    Once probeInFlight is true, ONLY a matching OnPong(seq, ...) clears it;
	//    unsolicited peer RX cannot prove forward-path reachability during a 1-way TX blackhole.
	if h.probeInFlight {
		if now.Sub(h.probeSentAt) >= h.cfg.PongTimeout {
			h.missedPongs++
			if h.missedPongs >= h.cfg.MaxMissedPongs {
				h.probeInFlight = false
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

		// Still waiting for in-flight Pong within PongTimeout.
		h.state = h.recomputeBaselineStateLocked()
		return HealthAction{
			State:        h.state,
			PrevState:    prev,
			StateChanged: h.state != prev,
		}
	}

	// 2. No probe currently in flight: refresh baseline state (sojourn recovery/degradation).
	h.state = h.recomputeBaselineStateLocked()

	// 3. Active-TX silence rule:
	//    If this lane sent real data recently (since(lastTxAt) < ActiveTxWindow)
	//    AND has received no valid decrypted peer frame for >= TxSilenceProbe (3s),
	//    send an on-demand CtrlPing on THIS exact lane!
	activeTx := !h.lastTxAt.IsZero() && now.Sub(h.lastTxAt) < h.cfg.ActiveTxWindow
	rxSilent := now.Sub(h.lastRxValidAt) >= h.cfg.TxSilenceProbe
	if activeTx && rxSilent {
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
	return h.sojourn.P95Ms()
}

// Snapshot returns a thread-safe HealthSnapshot for stats/logging.
func (h *LaneHealth) Snapshot() HealthSnapshot {
	p95 := h.sojourn.P95Ms()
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
		SojournP95Ms:   p95,
		LastTxAt:       h.lastTxAt,
		LastRxValidAt:  h.lastRxValidAt,
		PingsSent:      h.pingsSent,
		PongsReceived:  h.pongsReceived,
		BlackholeCount: h.blackholeCount,
	}
}
