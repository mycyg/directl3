package directl3

import (
	"errors"
	"math"
	"sync"
	"time"
)

// ErrTCPInfoUnavailable is returned by ReadTCPSample on platforms without
// Linux TCP_INFO support or when the underlying connection is not a *net.TCPConn.
var ErrTCPInfoUnavailable = errors.New("tcp_info unavailable")

const (
	// Shared periodic TCP_INFO sampling intervals (Section A0.3).
	TCPMetricsIntervalActive     = 250 * time.Millisecond
	TCPMetricsIntervalSuspect    = 100 * time.Millisecond
	TCPMetricsIntervalIdle       = 1 * time.Second
	TCPMetricsIntervalHotStandby = 2 * time.Second

	// Default TCPMetricsTracker calculation thresholds (Sections A0.3, A2.2, A4.2, A5.3).
	DefaultMinRetransSegs        uint32        = 100
	DefaultStallMinDuration      time.Duration = 250 * time.Millisecond
	DefaultStallSRTTMultiplier   float64       = 3.0
	DefaultWriteStallMinDuration time.Duration = 200 * time.Millisecond
	DefaultWriteStallSRTTMult    float64       = 2.0
	DefaultCongestedQueueDelay   time.Duration = 25 * time.Millisecond
	DefaultCongestedRetransRatio float64       = 0.015 // 1.5%
	DefaultMetricsRateAlpha      float64       = 0.35
	DefaultMaxKernelQueueDelay   time.Duration = 10 * time.Second
)

// TCPMetricsSamplingInterval returns the recommended TCP_INFO polling cadence
// for a lane's current activity state (Section A0.3).
func TCPMetricsSamplingInterval(active, suspectStall, hotStandby bool) time.Duration {
	if suspectStall {
		return TCPMetricsIntervalSuspect
	}
	if active {
		return TCPMetricsIntervalActive
	}
	if hotStandby {
		return TCPMetricsIntervalHotStandby
	}
	return TCPMetricsIntervalIdle
}

// TCPSample holds a single point-in-time snapshot extracted from kernel TCP_INFO
// and TCP_MAXSEG for an outer TCP connection.
//
// DeliveryRateBps is normalized to bit/s (Linux tcpi_delivery_rate * 8).
type TCPSample struct {
	At    time.Time
	Valid bool

	MSS      uint32
	SRTTUs   uint32
	RTTVarUs uint32
	MinRTTUs uint32
	RTOUs    uint32

	SndCwnd      uint32
	Unacked      uint32
	NotsentBytes uint32

	BytesAcked    uint64
	BytesReceived uint64
	BytesRetrans  uint64

	DataSegsOut    uint32
	TotalRetrans   uint32
	LastDataRecvMs uint32

	DeliveryRateBps uint64
	AppLimited      bool
}

// SRTT returns the kernel smoothed RTT as a time.Duration.
func (s TCPSample) SRTT() time.Duration {
	return time.Duration(s.SRTTUs) * time.Microsecond
}

// RTTVar returns the kernel RTT variance as a time.Duration.
func (s TCPSample) RTTVar() time.Duration {
	return time.Duration(s.RTTVarUs) * time.Microsecond
}

// MinRTT returns the kernel minimum RTT as a time.Duration.
func (s TCPSample) MinRTT() time.Duration {
	return time.Duration(s.MinRTTUs) * time.Microsecond
}

// RTO returns the kernel retransmission timeout as a time.Duration.
func (s TCPSample) RTO() time.Duration {
	return time.Duration(s.RTOUs) * time.Microsecond
}

// LaneMetrics holds derived per-connection transport telemetry computed from
// consecutive TCPSample readings on a single TCP connection instance.
//
// AckRateBps, DeliveryRateBps, and EffectiveRateBps are all in bit/s.
type LaneMetrics struct {
	ConnInstanceID uint64
	Sample         TCPSample

	AppLimited        bool
	AckRateBps        float64
	DeliveryRateBps   float64
	EffectiveRateBps  float64
	RetransRatio      float64
	RetransByteRate   float64
	RetransSampleSegs uint32

	KernelQueueDelay time.Duration
	WriteAge         time.Duration

	TxOutstanding   bool
	TxProgress      bool
	RxProgress      bool
	LastAckProgress time.Time
	LastRxProgress  time.Time
	AckStallAge     time.Duration

	Stalled   bool
	Congested bool
}

// TCPMetricsConfig tunes delta aggregation and stall/congestion classification
// inside TCPMetricsTracker.
type TCPMetricsConfig struct {
	MinRetransSegs        uint32
	StallMinDuration      time.Duration
	StallSRTTMultiplier   float64
	WriteStallMinDuration time.Duration
	WriteStallSRTTMult    float64
	CongestedQueueDelay   time.Duration
	CongestedRetransRatio float64
	RateAlpha             float64
	MaxKernelQueueDelay   time.Duration
}

// DefaultTCPMetricsConfig returns the DirectL3 v1.3 Phase 1 telemetry defaults.
func DefaultTCPMetricsConfig() TCPMetricsConfig {
	return TCPMetricsConfig{
		MinRetransSegs:        DefaultMinRetransSegs,
		StallMinDuration:      DefaultStallMinDuration,
		StallSRTTMultiplier:   DefaultStallSRTTMultiplier,
		WriteStallMinDuration: DefaultWriteStallMinDuration,
		WriteStallSRTTMult:    DefaultWriteStallSRTTMult,
		CongestedQueueDelay:   DefaultCongestedQueueDelay,
		CongestedRetransRatio: DefaultCongestedRetransRatio,
		RateAlpha:             DefaultMetricsRateAlpha,
		MaxKernelQueueDelay:   DefaultMaxKernelQueueDelay,
	}
}

func (c TCPMetricsConfig) normalized() TCPMetricsConfig {
	def := DefaultTCPMetricsConfig()
	if c.MinRetransSegs == 0 {
		c.MinRetransSegs = def.MinRetransSegs
	}
	if c.StallMinDuration <= 0 {
		c.StallMinDuration = def.StallMinDuration
	}
	if c.StallSRTTMultiplier <= 0 {
		c.StallSRTTMultiplier = def.StallSRTTMultiplier
	}
	if c.WriteStallMinDuration <= 0 {
		c.WriteStallMinDuration = def.WriteStallMinDuration
	}
	if c.WriteStallSRTTMult <= 0 {
		c.WriteStallSRTTMult = def.WriteStallSRTTMult
	}
	if c.CongestedQueueDelay <= 0 {
		c.CongestedQueueDelay = def.CongestedQueueDelay
	}
	if c.CongestedRetransRatio <= 0 {
		c.CongestedRetransRatio = def.CongestedRetransRatio
	}
	if c.RateAlpha <= 0 || c.RateAlpha > 1 {
		c.RateAlpha = def.RateAlpha
	}
	if c.MaxKernelQueueDelay <= 0 {
		c.MaxKernelQueueDelay = def.MaxKernelQueueDelay
	}
	return c
}

// TCPMetricsTracker computes differential rates, merged-window retransmission
// ratios, kernel queue delay, and forward progress / stall flags for a single
// TCP connection instance.
//
// A tracker is strictly scoped to one connection instance and MUST be reset or
// replaced on reconnect so cumulative kernel counters are never inherited across
// different sockets.
type TCPMetricsTracker struct {
	mu  sync.Mutex
	cfg TCPMetricsConfig

	connInstanceID uint64
	hasBaseline    bool
	prev           TCPSample

	// Merged window accumulators for small-sample (< MinRetransSegs) protection.
	winSegsOut     uint64
	winTotalRetran uint64
	winBytesAcked  uint64
	winBytesRetran uint64

	// Persistent derived estimates for this connection instance.
	effectiveRateBps  float64
	retransRatio      float64
	retransByteRate   float64
	retransSampleSegs uint32

	lastAckProgress time.Time
	lastRxProgress  time.Time
	stallAnchor     time.Time

	latest LaneMetrics
}

// NewTCPMetricsTracker creates a fresh per-connection metrics tracker with defaults.
func NewTCPMetricsTracker(connInstanceID uint64) *TCPMetricsTracker {
	return NewTCPMetricsTrackerWithConfig(connInstanceID, DefaultTCPMetricsConfig())
}

// NewTCPMetricsTrackerWithConfig creates a per-connection metrics tracker with
// custom thresholds.
func NewTCPMetricsTrackerWithConfig(connInstanceID uint64, cfg TCPMetricsConfig) *TCPMetricsTracker {
	return &TCPMetricsTracker{
		cfg:            cfg.normalized(),
		connInstanceID: connInstanceID,
		latest: LaneMetrics{
			ConnInstanceID: connInstanceID,
		},
	}
}

// Reset clears all baseline and differential state for a new connection instance.
func (t *TCPMetricsTracker) Reset(connInstanceID uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.connInstanceID = connInstanceID
	t.hasBaseline = false
	t.prev = TCPSample{}
	t.winSegsOut = 0
	t.winTotalRetran = 0
	t.winBytesAcked = 0
	t.winBytesRetran = 0
	t.effectiveRateBps = 0
	t.retransRatio = 0
	t.retransByteRate = 0
	t.retransSampleSegs = 0
	t.lastAckProgress = time.Time{}
	t.lastRxProgress = time.Time{}
	t.stallAnchor = time.Time{}
	t.latest = LaneMetrics{
		ConnInstanceID: connInstanceID,
	}
}

// Latest returns the most recently computed LaneMetrics snapshot.
func (t *TCPMetricsTracker) Latest() LaneMetrics {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.latest
}

// Observe ingests sample with no active application write-block context.
func (t *TCPMetricsTracker) Observe(sample TCPSample) LaneMetrics {
	return t.Update(sample, false, 0)
}

// Update ingests a new TCPSample along with optional application-layer write
// stall context (whether a WriteBlock is currently in flight and how long it has
// been blocked) and returns the updated LaneMetrics.
func (t *TCPMetricsTracker) Update(sample TCPSample, writeInFlight bool, writeAge time.Duration) LaneMetrics {
	t.mu.Lock()
	defer t.mu.Unlock()

	if writeAge < 0 {
		writeAge = 0
	}
	if !sample.Valid {
		m := t.latest
		m.ConnInstanceID = t.connInstanceID
		m.Sample.Valid = false
		m.TxOutstanding = writeInFlight
		m.WriteAge = writeAge
		if writeInFlight && writeAge >= t.writeStallThreshold(m.Sample.SRTT()) {
			m.Stalled = true
			m.Congested = true
		}
		t.latest = m
		return m
	}

	if sample.At.IsZero() {
		sample.At = time.Now()
	}

	txOutstanding := sample.Unacked > 0 || sample.NotsentBytes > 0 || writeInFlight
	deliveryBps := float64(sample.DeliveryRateBps)

	if !t.hasBaseline {
		t.hasBaseline = true
		t.prev = sample
		t.lastAckProgress = sample.At
		if sample.BytesReceived > 0 {
			t.lastRxProgress = sample.At
		}
		if txOutstanding {
			t.stallAnchor = sample.At
		}
		if !sample.AppLimited && deliveryBps > 0 {
			t.effectiveRateBps = deliveryBps
		}

		qDelay := t.computeKernelQueueDelay(sample.NotsentBytes, 0, t.effectiveRateBps, deliveryBps, 0)
		writeStalled := writeInFlight && writeAge >= t.writeStallThreshold(sample.SRTT())
		stalled := writeStalled
		congested := stalled || qDelay >= t.cfg.CongestedQueueDelay

		m := LaneMetrics{
			ConnInstanceID:   t.connInstanceID,
			Sample:           sample,
			AppLimited:       sample.AppLimited,
			DeliveryRateBps:  deliveryBps,
			EffectiveRateBps: t.effectiveRateBps,
			KernelQueueDelay: qDelay,
			WriteAge:         writeAge,
			TxOutstanding:    txOutstanding,
			LastAckProgress:  t.lastAckProgress,
			LastRxProgress:   t.lastRxProgress,
			Stalled:          stalled,
			Congested:        congested,
		}
		t.latest = m
		return m
	}

	dt := sample.At.Sub(t.prev.At)
	if dt <= 0 {
		// Non-advancing timestamp: refresh instantaneous fields without dividing by zero.
		m := t.latest
		m.ConnInstanceID = t.connInstanceID
		m.Sample = sample
		m.AppLimited = sample.AppLimited
		m.DeliveryRateBps = deliveryBps
		m.TxOutstanding = txOutstanding
		m.WriteAge = writeAge
		t.latest = m
		return m
	}

	// Exact unsigned wraparound deltas for uint32 kernel counters.
	dSegsOut := deltaUint32(t.prev.DataSegsOut, sample.DataSegsOut)
	dTotalRetrans := deltaUint32(t.prev.TotalRetrans, sample.TotalRetrans)

	// Monotonic deltas for uint64 byte counters.
	dBytesAcked := deltaUint64(t.prev.BytesAcked, sample.BytesAcked)
	dBytesRecv := deltaUint64(t.prev.BytesReceived, sample.BytesReceived)
	dBytesRetrans := deltaUint64(t.prev.BytesRetrans, sample.BytesRetrans)

	// Interval ACK rate in bit/s.
	dtSec := dt.Seconds()
	ackRateBps := 0.0
	if dtSec > 0 && dBytesAcked > 0 {
		ackRateBps = float64(dBytesAcked) * 8.0 / dtSec
	}

	// Forward TX progress & stall age tracking.
	txProgress := dBytesAcked > 0
	var ackStallAge time.Duration
	if txProgress {
		t.lastAckProgress = sample.At
		if txOutstanding {
			t.stallAnchor = sample.At
		} else {
			t.stallAnchor = time.Time{}
		}
	} else if txOutstanding {
		if t.stallAnchor.IsZero() {
			t.stallAnchor = sample.At
		}
		if sample.At.After(t.stallAnchor) {
			ackStallAge = sample.At.Sub(t.stallAnchor)
		}
	} else {
		t.stallAnchor = time.Time{}
	}

	// Reverse RX progress tracking.
	rxProgress := false
	if dBytesRecv > 0 {
		rxProgress = true
		t.lastRxProgress = sample.At
	} else if sample.LastDataRecvMs > 0 &&
		(sample.LastDataRecvMs < t.prev.LastDataRecvMs ||
			time.Duration(sample.LastDataRecvMs)*time.Millisecond <= dt) {
		rxProgress = true
		rxAt := sample.At.Add(-time.Duration(sample.LastDataRecvMs) * time.Millisecond)
		if rxAt.After(t.lastRxProgress) {
			t.lastRxProgress = rxAt
		}
	}

	// Small-sample (< MinRetransSegs, default 100) window merging for RetransRatio & RetransByteRate.
	t.winSegsOut += uint64(dSegsOut)
	t.winTotalRetran += uint64(dTotalRetrans)
	t.winBytesAcked += dBytesAcked
	t.winBytesRetran += dBytesRetrans

	if t.winSegsOut >= uint64(t.cfg.MinRetransSegs) {
		ratio := float64(t.winTotalRetran) / float64(t.winSegsOut)
		if ratio > 1.0 {
			ratio = 1.0
		}
		t.retransRatio = ratio
		if t.winSegsOut > math.MaxUint32 {
			t.retransSampleSegs = math.MaxUint32
		} else {
			t.retransSampleSegs = uint32(t.winSegsOut)
		}

		byteDenom := t.winBytesAcked + t.winBytesRetran
		if byteDenom > 0 {
			br := float64(t.winBytesRetran) / float64(byteDenom)
			if br > 1.0 {
				br = 1.0
			}
			t.retransByteRate = br
		} else {
			t.retransByteRate = 0
		}

		// Reset window for the next sample batch.
		t.winSegsOut = 0
		t.winTotalRetran = 0
		t.winBytesAcked = 0
		t.winBytesRetran = 0
	}

	// Stall classification (Sections A2.2, A5.3).
	srtt := sample.SRTT()
	stallThresh := t.ackStallThreshold(srtt)
	writeThresh := t.writeStallThreshold(srtt)
	ackStalled := txOutstanding && !txProgress && ackStallAge >= stallThresh
	writeStalled := writeInFlight && writeAge >= writeThresh
	stalled := ackStalled || writeStalled

	// Effective rate smoothing: respect AppLimited so low demand never looks like low capacity.
	t.updateEffectiveRate(ackRateBps, deliveryBps, sample.AppLimited, txOutstanding, stalled)

	// Kernel queue delay: safe against zero division; uses stall age when ACK rate is 0.
	qDelay := t.computeKernelQueueDelay(sample.NotsentBytes, ackRateBps, t.effectiveRateBps, deliveryBps, ackStallAge)

	congested := stalled ||
		qDelay >= t.cfg.CongestedQueueDelay ||
		(t.retransSampleSegs >= t.cfg.MinRetransSegs && t.retransRatio >= t.cfg.CongestedRetransRatio)

	t.prev = sample

	m := LaneMetrics{
		ConnInstanceID:    t.connInstanceID,
		Sample:            sample,
		AppLimited:        sample.AppLimited,
		AckRateBps:        ackRateBps,
		DeliveryRateBps:   deliveryBps,
		EffectiveRateBps:  t.effectiveRateBps,
		RetransRatio:      t.retransRatio,
		RetransByteRate:   t.retransByteRate,
		RetransSampleSegs: t.retransSampleSegs,
		KernelQueueDelay:  qDelay,
		WriteAge:          writeAge,
		TxOutstanding:     txOutstanding,
		TxProgress:        txProgress,
		RxProgress:        rxProgress,
		LastAckProgress:   t.lastAckProgress,
		LastRxProgress:    t.lastRxProgress,
		AckStallAge:       ackStallAge,
		Stalled:           stalled,
		Congested:         congested,
	}
	t.latest = m
	return m
}

func (t *TCPMetricsTracker) ackStallThreshold(srtt time.Duration) time.Duration {
	thresh := t.cfg.StallMinDuration
	if srtt > 0 {
		scaled := time.Duration(float64(srtt) * t.cfg.StallSRTTMultiplier)
		if scaled > thresh {
			thresh = scaled
		}
	}
	return thresh
}

func (t *TCPMetricsTracker) writeStallThreshold(srtt time.Duration) time.Duration {
	thresh := t.cfg.WriteStallMinDuration
	if srtt > 0 {
		scaled := time.Duration(float64(srtt) * t.cfg.WriteStallSRTTMult)
		if scaled > thresh {
			thresh = scaled
		}
	}
	return thresh
}

func (t *TCPMetricsTracker) updateEffectiveRate(ackRateBps, deliveryBps float64, appLimited, txOutstanding, stalled bool) {
	alpha := t.cfg.RateAlpha

	if appLimited {
		// Under app-limited traffic, never decay capacity downward; only raise if we
		// observe a higher realized rate or initialize from zero.
		obs := ackRateBps
		if deliveryBps > obs {
			obs = deliveryBps
		}
		if obs > 0 && obs > t.effectiveRateBps {
			if t.effectiveRateBps == 0 {
				t.effectiveRateBps = obs
			} else {
				t.effectiveRateBps = alpha*obs + (1-alpha)*t.effectiveRateBps
			}
		}
		return
	}

	var obs float64
	switch {
	case ackRateBps > 0 && deliveryBps > 0:
		obs = 0.5*ackRateBps + 0.5*deliveryBps
	case ackRateBps > 0:
		obs = ackRateBps
	case deliveryBps > 0 && !stalled:
		obs = deliveryBps
	}

	if obs > 0 {
		if t.effectiveRateBps == 0 {
			t.effectiveRateBps = obs
		} else {
			t.effectiveRateBps = alpha*obs + (1-alpha)*t.effectiveRateBps
		}
		return
	}

	// Non-app-limited stall with zero ACK progress: decay effective rate toward 0.
	if txOutstanding && stalled && t.effectiveRateBps > 0 {
		t.effectiveRateBps *= (1 - alpha)
		if t.effectiveRateBps < 1 {
			t.effectiveRateBps = 0
		}
	}
}

func (t *TCPMetricsTracker) computeKernelQueueDelay(notsentBytes uint32, ackRateBps, effectiveRateBps, deliveryBps float64, ackStallAge time.Duration) time.Duration {
	if notsentBytes == 0 {
		return 0
	}

	bits := float64(notsentBytes) * 8.0
	var rate float64
	switch {
	case ackRateBps > 0:
		rate = ackRateBps
	case effectiveRateBps > 0:
		rate = effectiveRateBps
	case deliveryBps > 0:
		rate = deliveryBps
	}

	var d time.Duration
	if rate > 0 && !math.IsNaN(rate) && !math.IsInf(rate, 0) {
		sec := bits / rate
		maxSec := t.cfg.MaxKernelQueueDelay.Seconds()
		if sec >= maxSec {
			d = t.cfg.MaxKernelQueueDelay
		} else if sec > 0 {
			d = time.Duration(sec * float64(time.Second))
		}
	}

	// When there is no ACK progress, ensure queue delay is at least the sustained stall age
	// without ever dividing by zero.
	if ackRateBps == 0 && ackStallAge > d {
		d = ackStallAge
	}
	if d > t.cfg.MaxKernelQueueDelay {
		d = t.cfg.MaxKernelQueueDelay
	}
	if d < 0 {
		d = 0
	}
	return d
}

// deltaUint32 computes modular unsigned subtraction cur - prev for wrapping
// 32-bit kernel counters (e.g. tcpi_data_segs_out, tcpi_total_retrans).
func deltaUint32(prev, cur uint32) uint32 {
	return cur - prev
}

// deltaUint64 computes monotonic counter delta for 64-bit byte counters.
func deltaUint64(prev, cur uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return 0
}
