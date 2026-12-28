package directl3

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultHandshakePoolCap bounds concurrent pre-authentication handshakes
	// (Phase 1 fast pool, completely isolated from slow Phase 2 mirrors).
	DefaultHandshakePoolCap = 128
	// DefaultMirrorCap bounds concurrent Phase 2 unauthenticated fallback mirrors.
	DefaultMirrorCap = 32
	// DefaultPhase1MaxDuration is the maximum time a target dial stays in Phase 1
	// before promoting to a Phase 2 fallback mirror (legit handshakes finish in <100ms).
	DefaultPhase1MaxDuration = 2 * time.Second
	// DefaultPhase1MaxBytes is the maximum bidirectional bytes on target conn in Phase 1
	// before promoting to Phase 2 (legit REALITY handshakes transfer only ClientHello+ServerHello, ~2-6 KiB).
	DefaultPhase1MaxBytes = 16 * 1024
	// DefaultFallbackMaxBytesPerConn caps total bidirectional bytes per Phase 2 mirror connection.
	DefaultFallbackMaxBytesPerConn = 256 * 1024
	// DefaultFallbackIdleTimeout closes idle Phase 2 mirror connections.
	DefaultFallbackIdleTimeout = 10 * time.Second
	// DefaultFallbackHardDeadline bounds maximum lifetime of any fallback target connection.
	DefaultFallbackHardDeadline = 20 * time.Second
	// DefaultFallbackDialTimeout bounds TCP dial latency to the borrow destination.
	DefaultFallbackDialTimeout = 3 * time.Second
	// DefaultPreAuthPerIPRate is the default steady-state connection rate per client IP.
	DefaultPreAuthPerIPRate = 20.0
	// DefaultPreAuthPerIPBurst is the default burst capacity per client IP.
	DefaultPreAuthPerIPBurst = 40
	// maxTrackedIPBuckets caps memory usage of the per-IP token bucket map.
	maxTrackedIPBuckets = 65536
)

var (
	// ErrPreAuthRateLimited indicates a remote IP exceeded its PreAuthGuard token bucket.
	ErrPreAuthRateLimited = errors.New("pre-auth per-IP rate limit exceeded")
	// ErrPreAuthPoolExhausted indicates the fast handshake concurrency pool is full.
	ErrPreAuthPoolExhausted = errors.New("pre-auth handshake pool exhausted")
	// ErrFallbackQuotaExceeded indicates Phase 2 MirrorSemaphore is full and the probe target was closed.
	ErrFallbackQuotaExceeded = errors.New("fallback mirror concurrency quota exceeded")
	// ErrFallbackByteLimit indicates a Phase 2 mirror exceeded MaxBytesPerConn.
	ErrFallbackByteLimit = errors.New("fallback mirror byte budget exceeded")
)

// FallbackGuardConfig configures both PreAuthGuard and TwoPhaseFallbackConn limits.
type FallbackGuardConfig struct {
	// PreAuthGuard settings
	PerIPRate               float64       `json:"per_ip_rate"`               // tokens/sec per IP (<=0 disables)
	PerIPBurst              int           `json:"per_ip_burst"`              // burst per IP (<=0 disables)
	DisablePerIPRateLimit   bool          `json:"disable_per_ip_rate_limit"` // explicitly disable per-IP bucket (e.g. loopback load tests)
	HandshakePoolCap        int           `json:"handshake_pool_cap"`        // default 128
	HandshakeAcquireTimeout time.Duration `json:"handshake_acquire_timeout"` // optional wait for fast pool slot (default 250ms)

	// TwoPhaseFallbackConn settings
	MirrorCap         int           `json:"mirror_cap"`          // default 32
	Phase1MaxDuration time.Duration `json:"phase1_max_duration"` // default 2s
	Phase1MaxBytes    int64         `json:"phase1_max_bytes"`    // default 16 KiB
	MaxBytesPerConn   int64         `json:"max_bytes_per_conn"`  // default 256 KiB
	IdleTimeout       time.Duration `json:"idle_timeout"`        // default 10s
	HardDeadline      time.Duration `json:"hard_deadline"`       // default 20s
	DialTimeout       time.Duration `json:"dial_timeout"`        // default 3s

	// Optional custom dialer (defaults to net.Dialer{Timeout: DialTimeout}).
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// DefaultFallbackGuardConfig returns production-safe Rev 2 defaults.
func DefaultFallbackGuardConfig() FallbackGuardConfig {
	return FallbackGuardConfig{
		PerIPRate:               DefaultPreAuthPerIPRate,
		PerIPBurst:              DefaultPreAuthPerIPBurst,
		HandshakePoolCap:        DefaultHandshakePoolCap,
		HandshakeAcquireTimeout: 250 * time.Millisecond,
		MirrorCap:               DefaultMirrorCap,
		Phase1MaxDuration:       DefaultPhase1MaxDuration,
		Phase1MaxBytes:          DefaultPhase1MaxBytes,
		MaxBytesPerConn:         DefaultFallbackMaxBytesPerConn,
		IdleTimeout:             DefaultFallbackIdleTimeout,
		HardDeadline:            DefaultFallbackHardDeadline,
		DialTimeout:             DefaultFallbackDialTimeout,
	}
}

func (c *FallbackGuardConfig) normalize() {
	if c.HandshakePoolCap <= 0 {
		c.HandshakePoolCap = DefaultHandshakePoolCap
	}
	if c.MirrorCap <= 0 {
		c.MirrorCap = DefaultMirrorCap
	}
	if c.Phase1MaxDuration <= 0 {
		c.Phase1MaxDuration = DefaultPhase1MaxDuration
	}
	if c.Phase1MaxBytes <= 0 {
		c.Phase1MaxBytes = DefaultPhase1MaxBytes
	}
	if c.MaxBytesPerConn <= 0 {
		c.MaxBytesPerConn = DefaultFallbackMaxBytesPerConn
	}
	if c.MaxBytesPerConn < c.Phase1MaxBytes {
		c.MaxBytesPerConn = c.Phase1MaxBytes
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultFallbackIdleTimeout
	}
	if c.HardDeadline <= 0 {
		c.HardDeadline = DefaultFallbackHardDeadline
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultFallbackDialTimeout
	}
	if !c.DisablePerIPRateLimit && c.PerIPRate == 0 && c.PerIPBurst == 0 {
		c.PerIPRate = DefaultPreAuthPerIPRate
		c.PerIPBurst = DefaultPreAuthPerIPBurst
	}
}

// FallbackMetrics tracks distinct atomic counters separating target dials,
// authenticated handshakes, and Phase 2 fallback mirrors.
type FallbackMetrics struct {
	TargetDials          atomic.Uint64
	TargetDialFailures   atomic.Uint64
	AuthedHandshakes     atomic.Uint64
	FallbackMirrors      atomic.Uint64
	FallbackMirrorActive atomic.Int64
	FallbackMirrorPeak   atomic.Int64
	FallbackQuotaDrops   atomic.Uint64
	FallbackBytesTotal   atomic.Uint64
	PreAuthRateDrops     atomic.Uint64
	PreAuthPoolDrops     atomic.Uint64
	HandshakePoolActive  atomic.Int64
}

// FallbackMetricsSnapshot is a point-in-time copy of FallbackMetrics.
type FallbackMetricsSnapshot struct {
	TargetDials          uint64 `json:"target_dials"`
	TargetDialFailures   uint64 `json:"target_dial_failures"`
	AuthedHandshakes     uint64 `json:"authed_handshakes"`
	FallbackMirrors      uint64 `json:"fallback_mirrors"`
	FallbackMirrorActive int64  `json:"fallback_mirror_active"`
	FallbackMirrorPeak   int64  `json:"fallback_mirror_peak"`
	FallbackQuotaDrops   uint64 `json:"fallback_quota_drops"`
	FallbackBytesTotal   uint64 `json:"fallback_bytes_total"`
	PreAuthRateDrops     uint64 `json:"pre_auth_rate_drops"`
	PreAuthPoolDrops     uint64 `json:"pre_auth_pool_drops"`
	HandshakePoolActive  int64  `json:"handshake_pool_active"`
}

// Snapshot returns an atomic snapshot of all fallback guard metrics.
func (m *FallbackMetrics) Snapshot() FallbackMetricsSnapshot {
	return FallbackMetricsSnapshot{
		TargetDials:          m.TargetDials.Load(),
		TargetDialFailures:   m.TargetDialFailures.Load(),
		AuthedHandshakes:     m.AuthedHandshakes.Load(),
		FallbackMirrors:      m.FallbackMirrors.Load(),
		FallbackMirrorActive: m.FallbackMirrorActive.Load(),
		FallbackMirrorPeak:   m.FallbackMirrorPeak.Load(),
		FallbackQuotaDrops:   m.FallbackQuotaDrops.Load(),
		FallbackBytesTotal:   m.FallbackBytesTotal.Load(),
		PreAuthRateDrops:     m.PreAuthRateDrops.Load(),
		PreAuthPoolDrops:     m.PreAuthPoolDrops.Load(),
		HandshakePoolActive:  m.HandshakePoolActive.Load(),
	}
}

type ipTokenBucket struct {
	tokens   float64
	lastTime time.Time
}

// PreAuthGuard provides per-IP token bucket throttling and a bounded fast
// handshake concurrency pool ahead of protocol parsing.
type PreAuthGuard struct {
	rate           float64
	burst          int
	rateEnabled    bool
	acquireTimeout time.Duration
	handshakeSem   chan struct{}
	metrics        *FallbackMetrics

	mu       sync.Mutex
	buckets  map[string]*ipTokenBucket
	lastGC   time.Time
}

// NewPreAuthGuard builds a standalone PreAuthGuard.
func NewPreAuthGuard(cfg FallbackGuardConfig, metrics *FallbackMetrics) *PreAuthGuard {
	cfg.normalize()
	if metrics == nil {
		metrics = &FallbackMetrics{}
	}
	rateEnabled := !cfg.DisablePerIPRateLimit && cfg.PerIPRate > 0 && cfg.PerIPBurst > 0
	return &PreAuthGuard{
		rate:           cfg.PerIPRate,
		burst:          cfg.PerIPBurst,
		rateEnabled:    rateEnabled,
		acquireTimeout: cfg.HandshakeAcquireTimeout,
		handshakeSem:   make(chan struct{}, cfg.HandshakePoolCap),
		metrics:        metrics,
		buckets:        make(map[string]*ipTokenBucket, 256),
		lastGC:         time.Now(),
	}
}

// AllowIP checks the per-IP token bucket for remoteAddr without consuming a pool slot.
func (g *PreAuthGuard) AllowIP(remoteAddr net.Addr) bool {
	if !g.rateEnabled {
		return true
	}
	ipKey := extractIPKey(remoteAddr)
	now := time.Now()

	g.mu.Lock()
	defer g.mu.Unlock()

	if len(g.buckets) > maxTrackedIPBuckets || now.Sub(g.lastGC) > 60*time.Second {
		g.pruneBucketsLocked(now)
	}

	b, ok := g.buckets[ipKey]
	if !ok {
		b = &ipTokenBucket{
			tokens:   float64(g.burst),
			lastTime: now,
		}
		g.buckets[ipKey] = b
	} else {
		elapsed := now.Sub(b.lastTime).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * g.rate
			if b.tokens > float64(g.burst) {
				b.tokens = float64(g.burst)
			}
			b.lastTime = now
		}
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (g *PreAuthGuard) pruneBucketsLocked(now time.Time) {
	g.lastGC = now
	for k, b := range g.buckets {
		if now.Sub(b.lastTime) > 2*time.Minute {
			delete(g.buckets, k)
		}
	}
	// Hard cap eviction if still above limit under spoofed flood.
	if len(g.buckets) > maxTrackedIPBuckets {
		excess := len(g.buckets) - maxTrackedIPBuckets/2
		for k := range g.buckets {
			delete(g.buckets, k)
			excess--
			if excess <= 0 {
				break
			}
		}
	}
}

// Acquire admits an incoming connection through the per-IP token bucket and
// fast handshake pool. The returned release function is idempotent and safe to
// invoke multiple times (e.g. both on Phase 2 promotion and on Handshake return).
func (g *PreAuthGuard) Acquire(ctx context.Context, remoteAddr net.Addr) (release func(), err error) {
	if !g.AllowIP(remoteAddr) {
		g.metrics.PreAuthRateDrops.Add(1)
		return nil, ErrPreAuthRateLimited
	}

	// Fast non-blocking acquire first.
	select {
	case g.handshakeSem <- struct{}{}:
		return g.makeRelease(), nil
	default:
	}

	if g.acquireTimeout <= 0 {
		g.metrics.PreAuthPoolDrops.Add(1)
		return nil, ErrPreAuthPoolExhausted
	}

	timer := time.NewTimer(g.acquireTimeout)
	defer timer.Stop()

	select {
	case g.handshakeSem <- struct{}{}:
		return g.makeRelease(), nil
	case <-timer.C:
		g.metrics.PreAuthPoolDrops.Add(1)
		return nil, ErrPreAuthPoolExhausted
	case <-ctx.Done():
		g.metrics.PreAuthPoolDrops.Add(1)
		return nil, ctx.Err()
	}
}

func (g *PreAuthGuard) makeRelease() func() {
	g.metrics.HandshakePoolActive.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			<-g.handshakeSem
			g.metrics.HandshakePoolActive.Add(-1)
		})
	}
}

func extractIPKey(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	if ta, ok := addr.(*net.TCPAddr); ok && ta.IP != nil {
		return ta.IP.String()
	}
	s := addr.String()
	host, _, err := net.SplitHostPort(s)
	if err == nil && host != "" {
		return host
	}
	return s
}

type phase2HookCtxKey struct{}
type fallbackAbortCtxKey struct{}

// ContextWithPhase2Release attaches an idempotent callback to ctx that
// TwoPhaseFallbackConn invokes as soon as a connection promotes out of Phase 1
// (into Phase 2 mirroring or quota-drop), immediately freeing its fast handshake
// pool slot so slow probes NEVER starve legitimate handshakes.
func ContextWithPhase2Release(ctx context.Context, onPhase2 func()) context.Context {
	if onPhase2 == nil {
		return ctx
	}
	return context.WithValue(ctx, phase2HookCtxKey{}, onPhase2)
}

func phase2ReleaseFromContext(ctx context.Context) func() {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(phase2HookCtxKey{}).(func())
	return fn
}

// ContextWithFallbackAbort attaches an idempotent callback to ctx that
// TwoPhaseFallbackConn invokes ONLY when it self-terminates due to a fallback
// safety limit (Phase-2 quota drop, byte limit, or Phase-2 idle/hard timeout).
// It is NEVER invoked on clean Phase-1 Close() from legitimate handshakes.
func ContextWithFallbackAbort(ctx context.Context, onAbort func()) context.Context {
	if onAbort == nil {
		return ctx
	}
	return context.WithValue(ctx, fallbackAbortCtxKey{}, onAbort)
}

func fallbackAbortFromContext(ctx context.Context) func() {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(fallbackAbortCtxKey{}).(func())
	return fn
}

// FallbackGuard coordinates PreAuthGuard and TwoPhaseFallbackConn for
// github.com/xtls/reality.Config.DialContext.
type FallbackGuard struct {
	cfg       FallbackGuardConfig
	PreAuth   *PreAuthGuard
	Metrics   *FallbackMetrics
	mirrorSem chan struct{}
}

// NewFallbackGuard creates a FallbackGuard with independent fast-handshake and
// slow-mirror resource pools.
func NewFallbackGuard(cfg FallbackGuardConfig) *FallbackGuard {
	cfg.normalize()
	metrics := &FallbackMetrics{}
	return &FallbackGuard{
		cfg:       cfg,
		PreAuth:   NewPreAuthGuard(cfg, metrics),
		Metrics:   metrics,
		mirrorSem: make(chan struct{}, cfg.MirrorCap),
	}
}

// Config returns the normalized FallbackGuardConfig.
func (fg *FallbackGuard) Config() FallbackGuardConfig {
	return fg.cfg
}

// RecordAuthedHandshake increments the authenticated handshake counter.
func (fg *FallbackGuard) RecordAuthedHandshake() {
	fg.Metrics.AuthedHandshakes.Add(1)
}

// DialContext is injected directly into github.com/xtls/reality.Config.DialContext.
// It dials the borrow destination with a bounded DialTimeout and returns a
// TwoPhaseFallbackConn starting in Phase 1 (fast handshake window).
func (fg *FallbackGuard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	fg.Metrics.TargetDials.Add(1)

	dialCtx, cancel := context.WithTimeout(ctx, fg.cfg.DialTimeout)
	defer cancel()

	var raw net.Conn
	var err error
	if fg.cfg.Dialer != nil {
		raw, err = fg.cfg.Dialer(dialCtx, network, addr)
	} else {
		d := &net.Dialer{Timeout: fg.cfg.DialTimeout}
		raw, err = d.DialContext(dialCtx, network, addr)
	}
	if err != nil {
		fg.Metrics.TargetDialFailures.Add(1)
		return nil, err
	}

	onPhase2 := phase2ReleaseFromContext(ctx)
	onAbort := fallbackAbortFromContext(ctx)
	return newTwoPhaseFallbackConn(raw, fg, onPhase2, onAbort), nil
}

// TwoPhaseFallbackConn wraps the borrow-target connection returned to reality.Server.
//
// Phase 1 (<= Phase1MaxDuration AND <= Phase1MaxBytes):
//   - Serves legitimate REALITY handshakes (which close target in <100ms after reading
//     ServerHello) without ever touching MirrorSemaphore.
//
// Phase 2 (> Phase1MaxDuration OR > Phase1MaxBytes):
//   - Proves the connection is unauthenticated fallback mirroring.
//   - Releases the fast handshake pool slot (via onPhase2) and attempts a non-blocking
//     acquire on MirrorSemaphore (default cap 32).
//   - If MirrorSemaphore is full, increments FallbackQuotaDrops and immediately closes
//     the target connection.
//   - While active in Phase 2, strictly enforces MaxBytesPerConn (256 KiB),
//     IdleTimeout (10s), and HardDeadline (20s).
type TwoPhaseFallbackConn struct {
	raw       net.Conn
	guard     *FallbackGuard
	createdAt time.Time
	hardDL    time.Time

	mu              sync.Mutex
	phase           int
	closed          bool
	hasSlot         bool
	transferred     int64
	phase1Timer     *time.Timer
	phase2IdleTimer *time.Timer
	onPhase2        func()
	onAbort         func()
}

func newTwoPhaseFallbackConn(raw net.Conn, guard *FallbackGuard, onPhase2, onAbort func()) *TwoPhaseFallbackConn {
	now := time.Now()
	c := &TwoPhaseFallbackConn{
		raw:       raw,
		guard:     guard,
		createdAt: now,
		hardDL:    now.Add(guard.cfg.HardDeadline),
		phase:     1,
		onPhase2:  onPhase2,
		onAbort:   onAbort,
	}
	// Apply overall hard deadline immediately as an outer safety bound.
	_ = raw.SetDeadline(c.hardDL)

	// Schedule Phase 1 -> Phase 2 timer so even completely silent slowloris probes
	// cannot stay in Phase 1 indefinitely.
	c.mu.Lock()
	c.phase1Timer = time.AfterFunc(guard.cfg.Phase1MaxDuration, func() {
		_ = c.promoteIfNeeded(0, true)
	})
	c.mu.Unlock()

	return c
}

// Phase returns the current phase (1 or 2) for diagnostics and testing.
func (c *TwoPhaseFallbackConn) Phase() int {
	c.mu.Lock()
	p := c.phase
	c.mu.Unlock()
	return p
}

// Read implements net.Conn with two-phase promotion, byte budget, and idle/hard deadline enforcement.
func (c *TwoPhaseFallbackConn) Read(p []byte) (int, error) {
	p, err := c.prepareIO(p)
	if err != nil {
		return 0, err
	}
	n, err := c.raw.Read(p)
	if n > 0 {
		if pErr := c.promoteIfNeeded(int64(n), false); pErr != nil && err == nil {
			return n, pErr
		}
	}
	if err != nil && isTimeoutError(err) && c.Phase() == 2 {
		c.abortOnTimeout()
	}
	return n, err
}

// Write implements net.Conn with two-phase promotion, byte budget, and idle/hard deadline enforcement.
func (c *TwoPhaseFallbackConn) Write(p []byte) (int, error) {
	p, err := c.prepareIO(p)
	if err != nil {
		return 0, err
	}
	n, err := c.raw.Write(p)
	if n > 0 {
		if pErr := c.promoteIfNeeded(int64(n), false); pErr != nil && err == nil {
			return n, pErr
		}
	}
	if err != nil && isTimeoutError(err) && c.Phase() == 2 {
		c.abortOnTimeout()
	}
	return n, err
}

func (c *TwoPhaseFallbackConn) prepareIO(p []byte) ([]byte, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.phase == 2 {
		rem := c.guard.cfg.MaxBytesPerConn - c.transferred
		if rem <= 0 {
			closeRaw, cb, abort := c.closeLocked(true)
			c.mu.Unlock()
			c.finishClose(closeRaw, cb, abort)
			return nil, ErrFallbackByteLimit
		}
		if int64(len(p)) > rem {
			p = p[:rem]
		}
	}
	c.mu.Unlock()
	return p, nil
}

func (c *TwoPhaseFallbackConn) promoteIfNeeded(addBytes int64, fromTimer bool) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}

	c.transferred += addBytes
	now := time.Now()

	if c.phase == 2 {
		if addBytes > 0 {
			c.guard.Metrics.FallbackBytesTotal.Add(uint64(addBytes))
		}
		if c.transferred >= c.guard.cfg.MaxBytesPerConn {
			closeRaw, cb, abort := c.closeLocked(true)
			c.mu.Unlock()
			c.finishClose(closeRaw, cb, abort)
			return ErrFallbackByteLimit
		}
		dl := minTime(now.Add(c.guard.cfg.IdleTimeout), c.hardDL)
		wait := dl.Sub(now)
		if wait <= 0 {
			closeRaw, cb, abort := c.closeLocked(true)
			c.mu.Unlock()
			c.finishClose(closeRaw, cb, abort)
			return net.ErrClosed
		}
		if c.phase2IdleTimer != nil {
			c.phase2IdleTimer.Reset(wait)
		}
		c.mu.Unlock()
		_ = c.raw.SetDeadline(dl)
		return nil
	}

	// Currently Phase 1: check promotion condition.
	shouldPromote := fromTimer ||
		c.transferred > c.guard.cfg.Phase1MaxBytes ||
		now.Sub(c.createdAt) >= c.guard.cfg.Phase1MaxDuration
	if !shouldPromote {
		c.mu.Unlock()
		return nil
	}

	// Stop Phase 1 timer if we promoted via bytes/clock rather than the timer callback.
	if !fromTimer && c.phase1Timer != nil {
		c.phase1Timer.Stop()
	}
	cb := c.onPhase2
	c.onPhase2 = nil

	// Attempt non-blocking acquire of a Phase 2 mirror slot.
	select {
	case c.guard.mirrorSem <- struct{}{}:
		c.phase = 2
		c.hasSlot = true
		c.guard.Metrics.FallbackMirrors.Add(1)
		active := c.guard.Metrics.FallbackMirrorActive.Add(1)
		updateAtomicPeak(&c.guard.Metrics.FallbackMirrorPeak, active)
		if c.transferred > 0 {
			c.guard.Metrics.FallbackBytesTotal.Add(uint64(c.transferred))
		}
		if c.transferred >= c.guard.cfg.MaxBytesPerConn {
			closeRaw, _, abort := c.closeLocked(true)
			c.mu.Unlock()
			c.finishClose(closeRaw, cb, abort)
			return ErrFallbackByteLimit
		}
		dl := minTime(now.Add(c.guard.cfg.IdleTimeout), c.hardDL)
		wait := dl.Sub(now)
		if wait <= 0 {
			closeRaw, _, abort := c.closeLocked(true)
			c.mu.Unlock()
			c.finishClose(closeRaw, cb, abort)
			return net.ErrClosed
		}
		// Arm Phase-2 idle/hard watchdog so half-open probes are aborted promptly
		// even if the borrow target already closed and no target Read is active.
		c.phase2IdleTimer = time.AfterFunc(wait, func() {
			c.abortOnTimeout()
		})
		c.mu.Unlock()
		if cb != nil {
			cb()
		}
		_ = c.raw.SetDeadline(dl)
		return nil

	default:
		// MirrorSemaphore full -> immediately close target AND abort client probe conn.
		c.guard.Metrics.FallbackQuotaDrops.Add(1)
		closeRaw, _, abort := c.closeLocked(true)
		c.mu.Unlock()
		c.finishClose(closeRaw, cb, abort)
		return ErrFallbackQuotaExceeded
	}
}

func (c *TwoPhaseFallbackConn) abortOnTimeout() {
	c.mu.Lock()
	closeRaw, cb, abort := c.closeLocked(true)
	c.mu.Unlock()
	c.finishClose(closeRaw, cb, abort)
}

func (c *TwoPhaseFallbackConn) finishClose(closeRaw bool, onPhase2, onAbort func()) {
	if onPhase2 != nil {
		onPhase2()
	}
	if onAbort != nil {
		onAbort()
	}
	if closeRaw {
		_ = c.raw.Close()
	}
}

// closeLocked marks the connection closed, stops all timers, and releases any
// acquired MirrorSemaphore slot. invokeAbort must be true ONLY on self-termination
// (quota drop, byte budget, or Phase-2 idle/hard timeout), never on clean Close().
// Caller MUST hold c.mu and run returned callbacks / raw.Close() after unlocking.
func (c *TwoPhaseFallbackConn) closeLocked(invokeAbort bool) (shouldCloseRaw bool, onPhase2 func(), onAbort func()) {
	if c.closed {
		return false, nil, nil
	}
	c.closed = true
	if c.phase1Timer != nil {
		c.phase1Timer.Stop()
	}
	if c.phase2IdleTimer != nil {
		c.phase2IdleTimer.Stop()
	}
	if c.hasSlot {
		c.hasSlot = false
		<-c.guard.mirrorSem
		c.guard.Metrics.FallbackMirrorActive.Add(-1)
	}
	cb := c.onPhase2
	c.onPhase2 = nil
	abort := c.onAbort
	c.onAbort = nil
	if !invokeAbort {
		abort = nil
	}
	return true, cb, abort
}

// Close closes the underlying target connection and releases all timers/slots idempotently.
// It never invokes onAbort (preserving legitimate client sockets when reality.Server closes target).
func (c *TwoPhaseFallbackConn) Close() error {
	c.mu.Lock()
	closeRaw, cb, _ := c.closeLocked(false)
	c.mu.Unlock()

	if cb != nil {
		cb()
	}
	if closeRaw {
		return c.raw.Close()
	}
	return nil
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// CloseWrite forwards TCP half-close when supported by the underlying connection.
func (c *TwoPhaseFallbackConn) CloseWrite() error {
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *TwoPhaseFallbackConn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *TwoPhaseFallbackConn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

func (c *TwoPhaseFallbackConn) clampDeadline(t time.Time) time.Time {
	c.mu.Lock()
	phase := c.phase
	c.mu.Unlock()

	capDL := c.hardDL
	if phase == 2 {
		capDL = minTime(time.Now().Add(c.guard.cfg.IdleTimeout), c.hardDL)
	}
	if t.IsZero() || t.After(capDL) {
		return capDL
	}
	return t
}

func (c *TwoPhaseFallbackConn) SetDeadline(t time.Time) error {
	return c.raw.SetDeadline(c.clampDeadline(t))
}

func (c *TwoPhaseFallbackConn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(c.clampDeadline(t))
}

func (c *TwoPhaseFallbackConn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(c.clampDeadline(t))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func updateAtomicPeak(peak *atomic.Int64, val int64) {
	for {
		cur := peak.Load()
		if val <= cur {
			return
		}
		if peak.CompareAndSwap(cur, val) {
			return
		}
	}
}
