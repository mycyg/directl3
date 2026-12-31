package directl3

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// EntryManager coordinates generic priority-ordered Multi-Entry -> Single-Exit
// active-standby failover and idle-aware failback without any vendor/topology coupling.
type EntryManager struct {
	mu                 sync.Mutex
	cfg                EntryFailoverConfig
	entries            []EntryConfig
	activeIdx          int
	healthy            []bool
	consecutiveHealthy []int
	lastSwitchAt       time.Time
	minSwitchCooldown  time.Duration

	switches atomic.Uint64
}

// NewEntryManager validates and priority-orders entries (lower Priority first,
// preserving config order on ties).
func NewEntryManager(entries []EntryConfig, cfg EntryFailoverConfig) (*EntryManager, error) {
	if len(entries) == 0 {
		return nil, errors.New("entry manager requires at least one entry")
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}

	ordered := make([]EntryConfig, len(entries))
	copy(ordered, entries)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Priority < ordered[j].Priority
	})

	healthy := make([]bool, len(ordered))
	for i := range healthy {
		healthy[i] = true
	}

	return &EntryManager{
		cfg:                cfg,
		entries:            ordered,
		activeIdx:          0,
		healthy:            healthy,
		consecutiveHealthy: make([]int, len(ordered)),
		minSwitchCooldown:  1 * time.Second,
	}, nil
}

// SetSwitchCooldown overrides the anti-flap cooldown between automatic switches
// (useful in accelerated tests; ForceFailover always bypasses cooldown).
func (m *EntryManager) SetSwitchCooldown(d time.Duration) {
	m.mu.Lock()
	m.minSwitchCooldown = d
	m.mu.Unlock()
}

// Entries returns a copy of the priority-ordered entry list.
func (m *EntryManager) Entries() []EntryConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]EntryConfig, len(m.entries))
	copy(out, m.entries)
	return out
}

// ActiveEntry returns the currently selected EntryConfig.
func (m *EntryManager) ActiveEntry() EntryConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.entries[m.activeIdx]
}

// ActiveIndex returns the index of the active entry in the priority-ordered list.
func (m *EntryManager) ActiveIndex() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeIdx
}

// Switches returns the cumulative number of entry switches performed.
func (m *EntryManager) Switches() uint64 {
	return m.switches.Load()
}

// ShouldFailover reports whether lane health warrants failing over to a standby entry:
// Layered mode exhausts the active path first. Legacy mode uses Lane 0 or the unhealthy ratio.
func (m *EntryManager) ShouldFailover(lane0Blackholed bool, unhealthyLanes, totalLanes int) bool {
	m.mu.Lock()
	n := len(m.entries)
	layered := m.cfg.Mode == LayeredMode
	ratio := m.cfg.UnhealthyLaneRatio
	m.mu.Unlock()

	if n <= 1 || totalLanes <= 0 {
		return false
	}
	if layered {
		return unhealthyLanes >= totalLanes
	}
	if lane0Blackholed {
		return true
	}
	return float64(unhealthyLanes)/float64(totalLanes) >= ratio
}

// TriggerFailover atomically marks failedEntryName (if still active) unhealthy
// and advances to the next highest-priority healthy entry. Passing the failing
// entry name provides compare-and-swap protection so simultaneous multi-lane
// disconnects on the same dead entry trigger EXACTLY ONE switch (never double-flip).
func (m *EntryManager) TriggerFailover(failedEntryName string, now time.Time) (newEntry EntryConfig, switched bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.entries) <= 1 {
		return m.entries[0], false
	}
	if failedEntryName != "" && m.entries[m.activeIdx].Name != failedEntryName {
		// Another lane already failed over away from failedEntryName.
		return m.entries[m.activeIdx], false
	}
	if !m.lastSwitchAt.IsZero() && m.minSwitchCooldown > 0 && now.Sub(m.lastSwitchAt) < m.minSwitchCooldown {
		return m.entries[m.activeIdx], false
	}

	prevIdx := m.activeIdx
	m.healthy[prevIdx] = false
	m.consecutiveHealthy[prevIdx] = 0

	nextIdx := -1
	// Prefer highest-priority healthy entry other than prevIdx.
	for i := range m.entries {
		if i != prevIdx && m.healthy[i] {
			nextIdx = i
			break
		}
	}
	// If every other entry was marked unhealthy earlier, rotate round-robin so we keep trying.
	if nextIdx < 0 {
		nextIdx = (prevIdx + 1) % len(m.entries)
		m.healthy[nextIdx] = true
	}

	m.activeIdx = nextIdx
	m.lastSwitchAt = now
	m.switches.Add(1)
	return m.entries[nextIdx], true
}

// ForceFailover unconditionally rotates to the next entry in the list, bypassing
// cooldown (for operator maintenance and deterministic failover testing).
func (m *EntryManager) ForceFailover() (EntryConfig, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.entries) <= 1 {
		return m.entries[0], false
	}
	nextIdx := (m.activeIdx + 1) % len(m.entries)
	m.healthy[nextIdx] = true
	m.activeIdx = nextIdx
	m.lastSwitchAt = time.Now()
	m.switches.Add(1)
	return m.entries[nextIdx], true
}

// RecordStandbyProbe records the result of probing entries[idx].
// If a higher-priority entry (idx < activeIdx) passes FailbackHealthyChecks
// consecutive probes AND currentThroughputKBps <= FailbackIdleKBps, EntryManager
// transitions activeIdx back to idx and returns shouldFailback=true.
func (m *EntryManager) RecordStandbyProbe(idx int, ok bool, currentThroughputKBps float64, now time.Time) (EntryConfig, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if idx < 0 || idx >= len(m.entries) {
		return m.entries[m.activeIdx], false
	}
	m.healthy[idx] = ok
	if !ok {
		m.consecutiveHealthy[idx] = 0
		return m.entries[m.activeIdx], false
	}

	m.consecutiveHealthy[idx]++
	if idx < m.activeIdx &&
		m.consecutiveHealthy[idx] >= m.cfg.FailbackHealthyChecks &&
		currentThroughputKBps <= m.cfg.FailbackIdleKBps {
		m.activeIdx = idx
		m.lastSwitchAt = now
		m.switches.Add(1)
		return m.entries[idx], true
	}
	return m.entries[m.activeIdx], false
}

// StandbyProbeLoop periodically probes higher-priority entries while
// probesAllowed() returns true (automatically paused during dormant mode).
func (m *EntryManager) StandbyProbeLoop(
	ctx context.Context,
	probesAllowed func() bool,
	probeFn func(ctx context.Context, entry EntryConfig) bool,
	throughputKBps func() float64,
	onFailback func(newEntry EntryConfig),
) {
	if len(m.Entries()) <= 1 || probeFn == nil {
		return
	}
	interval := m.cfg.ProbeStandbyInterval.Duration()
	if interval <= 0 {
		interval = DefaultProbeStandbyInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if probesAllowed != nil && !probesAllowed() {
				continue
			}
			entries := m.Entries()
			for idx, entry := range entries {
				if entry.Priority >= m.ActiveEntry().Priority {
					break
				}
				if ctx.Err() != nil {
					return
				}
				ok := probeFn(ctx, entry)
				var kbps float64
				if throughputKBps != nil {
					kbps = throughputKBps()
				}
				newEntry, shouldFailback := m.RecordStandbyProbe(idx, ok, kbps, time.Now())
				if shouldFailback {
					if onFailback != nil {
						onFailback(newEntry)
					}
					break
				}
			}
		}
	}
}
