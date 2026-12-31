package directl3

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
)

const (
	// Application-layer RFC 9347-inspired AGGFRAG sub-entry types inside an outer block.
	// Wire format per sub-entry: [1B sub_type][2B big-endian sub_len][payload...].
	// Remaining tail bytes start at SubChaffEnd (0x00) followed by random chaff.
	SubChaffEnd    uint8 = 0x00 // Sentinel: this byte and all remaining bytes in block are random chaff
	SubIPComplete  uint8 = 0x01 // Complete raw IP packet
	SubIPFragStart uint8 = 0x02 // First fragment of a split IP packet
	SubIPFragCont  uint8 = 0x03 // Continuation fragment of a split IP packet
	SubIPFragEnd   uint8 = 0x04 // Final fragment of a split IP packet
	SubControl     uint8 = 0x05 // Control message payload (CtrlLaneInit/Ping/Pong/Drain/Keepalive)
	SubDualIP      uint8 = 0x06 // Dual-sent IP packet: [2B big-endian dedup_id][raw_ip...]

	SubEntryHeaderLen = 3
	minFragSplitBytes = 16 // Minimum payload bytes in a leading fragment before flushing early

	// TFC profile identifiers.
	TFCProfilePerf          = "perf"
	TFCProfileStealthBucket = "stealth-bucket"
	TFCProfileCBR           = "tfc-cbr"

	// TFC default parameters.
	DefaultTFCMaxBlock       = 1424
	DefaultTFCAggWindow      = 3 * time.Millisecond
	DefaultTFCGapChaffMinMs  = 15
	DefaultTFCGapChaffMaxMs  = 120
	DefaultTFCGapChaffMinBlk = 1
	DefaultTFCGapChaffMaxBlk = 3
	DefaultTFCCBRStepMin     = 15 * time.Second
	DefaultTFCCBRStepMax     = 30 * time.Second
	DefaultTFCQueueCap       = 256
	DefaultTFCACKQueueCap    = 32
	DefaultTFCMaxACKBurst    = 8
	DefaultChaffRecoveryTime = 5 * time.Second
)

// ChaffState represents the congestion-aware Adaptive Gap Chaff operating level.
type ChaffState uint8

const (
	ChaffNormal ChaffState = iota
	ChaffReduced
	ChaffSuppressed
)

func (c ChaffState) String() string {
	switch c {
	case ChaffNormal:
		return "normal"
	case ChaffReduced:
		return "reduced"
	case ChaffSuppressed:
		return "suppressed"
	default:
		return "unknown"
	}
}

// ShaperPressure supplies live congestion/loss/budget signals to TFCShaper's
// Adaptive Gap Chaff controller without coupling tfc.go to TCP_INFO or path state.
type ShaperPressure struct {
	RetransRatio     float64       // Recent outer TCP retransmission ratio (0.015 = 1.5%)
	OldestQueueWait  time.Duration // Oldest pending app-layer queue wait
	KernelQueueDelay time.Duration // Estimated outer TCP unsent kernel queue delay
	ExpansionRatio   float64       // Recent 10s TFC expansion ratio (0 = unknown)
	Stalled          bool          // Lane forward ACK progress stalled
	PathSuspect      bool          // Active path in Suspect state
	PathSoftDegraded bool          // Active path in SoftDegraded state
	PathSwitching    bool          // Active path switch in progress
	Draining         bool          // Underlying lane connection is draining
	SendQueuePending int           // Pending packets in outer sendCh/ackCh outside TFCShaper
}

// BlockCapOverride describes a dynamic dual-cap block budget applied to
// TFCPacker / TFCShaper between batches when no fragment chain is open.
type BlockCapOverride struct {
	AlignedCap int
	LegacyCap  int
	Buckets    []int
}

// DefaultStealthBuckets returns a fresh copy of the default stealth-bucket
// coarse quantization sizes (all <= DefaultTFCMaxBlock).
func DefaultStealthBuckets() []int {
	return []int{256, 512, 1024, 1424}
}

// DefaultCBRRateLadder returns a fresh copy of the default piecewise-constant
// CBR rate ladder in bytes/sec.
func DefaultCBRRateLadder() []int {
	return []int{
		16 * 1024,       // 16 KiB/s (~128 kbps)
		64 * 1024,       // 64 KiB/s (~512 kbps)
		256 * 1024,      // 256 KiB/s (~2 Mbps)
		1024 * 1024,     // 1 MiB/s (~8 Mbps)
		4 * 1024 * 1024, // 4 MiB/s (~32 Mbps)
	}
}

// TFCConfig configures the application-layer AGGFRAG packer & TFC shaper.
type TFCConfig struct {
	Profile string // "perf", "stealth-bucket" (default), or "tfc-cbr"

	MaxBlock int   // Maximum outer block size in bytes (default 1424)
	Buckets  []int // Sorted ascending quantization sizes <= MaxBlock for "stealth-bucket"

	// Short aggregation window for "stealth-bucket" (default 3ms; 2-4ms recommended).
	AggWindow time.Duration

	// WTF-PAD adaptive gap chaff for "stealth-bucket" (disabled automatically when Dormant).
	DisableGapChaff   bool
	GapChaffMinBlocks int           // Default 1
	GapChaffMaxBlocks int           // Default 3
	GapChaffMinDelay  time.Duration // Default 15ms
	GapChaffMaxDelay  time.Duration // Default 120ms

	// Constant-bit-rate / slow-stepping piecewise-constant settings for "tfc-cbr".
	FixedBlockSize      int           // Exact emitted block size (default MaxBlock = 1424)
	CBRRatesBytesPerSec []int         // Sorted ascending rate ladder in bytes/sec
	CBRInitialRateIndex int           // Initial rung in CBRRatesBytesPerSec (default 0)
	CBRStepIntervalMin  time.Duration // Minimum time between rate steps (default 15s)
	CBRStepIntervalMax  time.Duration // Maximum time between rate steps (default 30s)

	// Bounded input queue capacity for TFCShaper (default 256).
	QueueCap int

	// DirectL3 v1.3 Phase 1 adaptive shaping & outer MSS alignment controls.
	MSSAlignment        string  // "preserve-ip" (default), "unified-mtu", or "off"
	AdaptiveGapChaff    bool    // Suppress/reduce stealth-bucket gap chaff under loss/congestion (default true)
	BulkExpansionTarget float64 // Target bulk expansion ratio hint (default 1.12)
}

// DefaultTFCConfig returns the default stealth-bucket TFC configuration.
func DefaultTFCConfig() TFCConfig {
	return TFCConfig{
		Profile:             TFCProfileStealthBucket,
		MaxBlock:            DefaultTFCMaxBlock,
		Buckets:             DefaultStealthBuckets(),
		AggWindow:           DefaultTFCAggWindow,
		GapChaffMinBlocks:   DefaultTFCGapChaffMinBlk,
		GapChaffMaxBlocks:   DefaultTFCGapChaffMaxBlk,
		GapChaffMinDelay:    DefaultTFCGapChaffMinMs * time.Millisecond,
		GapChaffMaxDelay:    DefaultTFCGapChaffMaxMs * time.Millisecond,
		FixedBlockSize:      DefaultTFCMaxBlock,
		CBRRatesBytesPerSec: DefaultCBRRateLadder(),
		CBRStepIntervalMin:  DefaultTFCCBRStepMin,
		CBRStepIntervalMax:  DefaultTFCCBRStepMax,
		QueueCap:            DefaultTFCQueueCap,
		MSSAlignment:        MSSAlignmentPreserveIP,
		AdaptiveGapChaff:    true,
		BulkExpansionTarget: 1.12,
	}
}

// NormalizeAndValidate populates unset defaults and strictly validates invariants
// (profile name, sorted buckets <= MaxBlock, valid CBR rate ladder & intervals).
func (c *TFCConfig) NormalizeAndValidate() error {
	if c.Profile == "" {
		c.Profile = TFCProfileStealthBucket
	}
	switch c.Profile {
	case TFCProfilePerf, TFCProfileStealthBucket, TFCProfileCBR:
	default:
		return fmt.Errorf("invalid tfc profile %q: must be %q, %q, or %q",
			c.Profile, TFCProfilePerf, TFCProfileStealthBucket, TFCProfileCBR)
	}

	if c.MaxBlock <= 0 {
		if len(c.Buckets) > 0 {
			c.MaxBlock = c.Buckets[len(c.Buckets)-1]
		} else if c.FixedBlockSize > 0 {
			c.MaxBlock = c.FixedBlockSize
		} else {
			c.MaxBlock = DefaultTFCMaxBlock
		}
	}
	if c.MaxBlock < 64 || c.MaxBlock > MaxSingleChunkPayload {
		return fmt.Errorf("tfc max_block %d out of range [64..%d]", c.MaxBlock, MaxSingleChunkPayload)
	}

	if c.QueueCap <= 0 {
		c.QueueCap = DefaultTFCQueueCap
	}

	switch c.MSSAlignment {
	case "":
		c.MSSAlignment = MSSAlignmentPreserveIP
	case MSSAlignmentPreserveIP, MSSAlignmentUnifiedMTU, MSSAlignmentOff:
	default:
		return fmt.Errorf("invalid tfc mss_alignment %q: must be %q, %q, or %q",
			c.MSSAlignment, MSSAlignmentPreserveIP, MSSAlignmentUnifiedMTU, MSSAlignmentOff)
	}
	if c.BulkExpansionTarget <= 0 {
		c.BulkExpansionTarget = 1.12
	}

	if c.Profile == TFCProfileStealthBucket {
		if len(c.Buckets) == 0 {
			if c.MaxBlock == DefaultTFCMaxBlock {
				c.Buckets = DefaultStealthBuckets()
			} else {
				var derived []int
				for _, b := range []int{256, 512, 1024} {
					if b < c.MaxBlock {
						derived = append(derived, b)
					}
				}
				derived = append(derived, c.MaxBlock)
				c.Buckets = derived
			}
		} else {
			cp := make([]int, len(c.Buckets))
			copy(cp, c.Buckets)
			c.Buckets = cp
		}
		for i, b := range c.Buckets {
			if b < 32 {
				return fmt.Errorf("tfc bucket[%d]=%d too small (min 32)", i, b)
			}
			if b > c.MaxBlock {
				return fmt.Errorf("tfc bucket[%d]=%d exceeds max_block=%d", i, b, c.MaxBlock)
			}
			if i > 0 && b <= c.Buckets[i-1] {
				return fmt.Errorf("tfc buckets must be strictly sorted ascending: bucket[%d]=%d <= bucket[%d]=%d",
					i, b, i-1, c.Buckets[i-1])
			}
		}

		if c.AggWindow < 0 {
			return fmt.Errorf("tfc agg_window %v must be >= 0", c.AggWindow)
		}
		if c.AggWindow == 0 {
			c.AggWindow = DefaultTFCAggWindow
		}

		if c.GapChaffMinBlocks <= 0 {
			c.GapChaffMinBlocks = DefaultTFCGapChaffMinBlk
		}
		if c.GapChaffMaxBlocks <= 0 {
			c.GapChaffMaxBlocks = DefaultTFCGapChaffMaxBlk
		}
		if c.GapChaffMinBlocks > c.GapChaffMaxBlocks {
			return fmt.Errorf("tfc gap_chaff_min_blocks %d > max %d", c.GapChaffMinBlocks, c.GapChaffMaxBlocks)
		}
		if c.GapChaffMinDelay <= 0 {
			c.GapChaffMinDelay = DefaultTFCGapChaffMinMs * time.Millisecond
		}
		if c.GapChaffMaxDelay <= 0 {
			c.GapChaffMaxDelay = DefaultTFCGapChaffMaxMs * time.Millisecond
		}
		if c.GapChaffMinDelay > c.GapChaffMaxDelay {
			return fmt.Errorf("tfc gap_chaff_min_delay %v > max %v", c.GapChaffMinDelay, c.GapChaffMaxDelay)
		}
	}

	if c.Profile == TFCProfileCBR {
		if c.FixedBlockSize <= 0 {
			c.FixedBlockSize = c.MaxBlock
		}
		if c.FixedBlockSize < 64 || c.FixedBlockSize > c.MaxBlock {
			return fmt.Errorf("tfc fixed_block_size %d out of range [64..%d]", c.FixedBlockSize, c.MaxBlock)
		}
		if len(c.CBRRatesBytesPerSec) == 0 {
			c.CBRRatesBytesPerSec = DefaultCBRRateLadder()
		} else {
			cp := make([]int, len(c.CBRRatesBytesPerSec))
			copy(cp, c.CBRRatesBytesPerSec)
			c.CBRRatesBytesPerSec = cp
		}
		for i, r := range c.CBRRatesBytesPerSec {
			if r <= 0 {
				return fmt.Errorf("tfc cbr rate[%d]=%d must be > 0", i, r)
			}
			if i > 0 && r <= c.CBRRatesBytesPerSec[i-1] {
				return fmt.Errorf("tfc cbr rates must be strictly sorted ascending: rate[%d]=%d <= rate[%d]=%d",
					i, r, i-1, c.CBRRatesBytesPerSec[i-1])
			}
		}
		if c.CBRInitialRateIndex < 0 || c.CBRInitialRateIndex >= len(c.CBRRatesBytesPerSec) {
			return fmt.Errorf("tfc cbr_initial_rate_index %d out of range [0..%d]",
				c.CBRInitialRateIndex, len(c.CBRRatesBytesPerSec)-1)
		}
		if c.CBRStepIntervalMin <= 0 {
			c.CBRStepIntervalMin = DefaultTFCCBRStepMin
		}
		if c.CBRStepIntervalMax <= 0 {
			c.CBRStepIntervalMax = DefaultTFCCBRStepMax
		}
		if c.CBRStepIntervalMin > c.CBRStepIntervalMax {
			return fmt.Errorf("tfc cbr_step_interval_min %v > max %v", c.CBRStepIntervalMin, c.CBRStepIntervalMax)
		}
	}

	return nil
}

// TFCStats maintains exact lock-free atomic accounting for the TFC engine.
// Byte conservation invariant:
//
//	PayloadBytes + ControlBytes + HeaderBytes + ChaffBytes == sum(emitted block lengths)
type TFCStats struct {
	PayloadBytes            atomic.Uint64
	ChaffBytes              atomic.Uint64
	ControlBytes            atomic.Uint64
	HeaderBytes             atomic.Uint64
	BlocksEmitted           atomic.Uint64
	ChaffBlocks             atomic.Uint64
	AggregatedItems         atomic.Uint64
	FragmentedPackets       atomic.Uint64
	PaddingBytes            atomic.Uint64
	GapChaffBytes           atomic.Uint64
	GapChaffBlocks          atomic.Uint64
	GapSuppressedCongestion atomic.Uint64
	GapSuppressedLoss       atomic.Uint64
	GapSuppressedBudget     atomic.Uint64
	AlignedBlocks           atomic.Uint64
	OversizePreservedBlocks atomic.Uint64
	FragmentedIPPackets     atomic.Uint64
}

// TFCStatsSnapshot is a point-in-time value copy of TFCStats.
type TFCStatsSnapshot struct {
	PayloadBytes            uint64 `json:"payload_bytes"`
	ChaffBytes              uint64 `json:"chaff_bytes"`
	ControlBytes            uint64 `json:"control_bytes"`
	HeaderBytes             uint64 `json:"header_bytes"`
	BlocksEmitted           uint64 `json:"blocks_emitted"`
	ChaffBlocks             uint64 `json:"chaff_blocks"`
	AggregatedItems         uint64 `json:"aggregated_items"`
	FragmentedPackets       uint64 `json:"fragmented_packets"`
	PaddingBytes            uint64 `json:"padding_bytes"`
	GapChaffBytes           uint64 `json:"gap_chaff_bytes"`
	GapChaffBlocks          uint64 `json:"gap_chaff_blocks"`
	GapSuppressedCongestion uint64 `json:"gap_suppressed_congestion"`
	GapSuppressedLoss       uint64 `json:"gap_suppressed_loss"`
	GapSuppressedBudget     uint64 `json:"gap_suppressed_budget"`
	AlignedBlocks           uint64 `json:"aligned_blocks"`
	OversizePreservedBlocks uint64 `json:"oversize_preserved_blocks"`
	FragmentedIPPackets     uint64 `json:"fragmented_ip_packets"`
}

// Snapshot returns an atomic snapshot of TFCStats.
func (s *TFCStats) Snapshot() TFCStatsSnapshot {
	return TFCStatsSnapshot{
		PayloadBytes:            s.PayloadBytes.Load(),
		ChaffBytes:              s.ChaffBytes.Load(),
		ControlBytes:            s.ControlBytes.Load(),
		HeaderBytes:             s.HeaderBytes.Load(),
		BlocksEmitted:           s.BlocksEmitted.Load(),
		ChaffBlocks:             s.ChaffBlocks.Load(),
		AggregatedItems:         s.AggregatedItems.Load(),
		FragmentedPackets:       s.FragmentedPackets.Load(),
		PaddingBytes:            s.PaddingBytes.Load(),
		GapChaffBytes:           s.GapChaffBytes.Load(),
		GapChaffBlocks:          s.GapChaffBlocks.Load(),
		GapSuppressedCongestion: s.GapSuppressedCongestion.Load(),
		GapSuppressedLoss:       s.GapSuppressedLoss.Load(),
		GapSuppressedBudget:     s.GapSuppressedBudget.Load(),
		AlignedBlocks:           s.AlignedBlocks.Load(),
		OversizePreservedBlocks: s.OversizePreservedBlocks.Load(),
		FragmentedIPPackets:     s.FragmentedIPPackets.Load(),
	}
}

// TotalWireBytes returns the exact sum of all emitted outer block bytes.
func (sn TFCStatsSnapshot) TotalWireBytes() uint64 {
	return sn.PayloadBytes + sn.ControlBytes + sn.HeaderBytes + sn.ChaffBytes
}

// ExpansionRatio returns TotalWireBytes / PayloadBytes (or 0 if PayloadBytes == 0).
func (sn TFCStatsSnapshot) ExpansionRatio() float64 {
	if sn.PayloadBytes == 0 {
		return 0
	}
	return float64(sn.TotalWireBytes()) / float64(sn.PayloadBytes)
}

// TFCItem represents a single logical item handed to TFCPacker or TFCShaper.
type TFCItem struct {
	Epoch     PacketEpoch
	SubType   uint8  // SubIPComplete, SubControl, or SubDualIP
	DedupID   uint16 // Used when SubType == SubDualIP
	Data      []byte // Raw IP packet or control payload
	Immediate bool   // Bypass AggWindow in stealth-bucket mode (still bucket-quantized)
}

// DecodedItem represents a reassembled logical item produced by FragReassembler.
type DecodedItem struct {
	SubType uint8  // SubIPComplete (including reassembled fragments), SubControl, or SubDualIP
	DedupID uint16 // Populated when SubType == SubDualIP
	Data    []byte
}

// RawSubEntry represents a single raw wire sub-entry inside an outer TFC block.
type RawSubEntry struct {
	SubType uint8
	Payload []byte
}

// TFCPacker packs logical IP/Dual/Control items into AGGFRAG outer blocks
// according to the configured TFC profile and maintains exact TFCStats.
type TFCPacker struct {
	cfg         TFCConfig
	stats       *TFCStats
	origPackCap int

	mu         sync.Mutex
	chaffPR    *chacha20.Cipher
	alignedCap int
	legacyCap  int
	buckets    []int
	dynamicSet bool
}

// NewTFCPacker validates cfg and creates a TFCPacker. If stats is nil, a fresh
// TFCStats instance is allocated internally.
func NewTFCPacker(cfg TFCConfig, stats *TFCStats) (*TFCPacker, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	if stats == nil {
		stats = &TFCStats{}
	}
	var key [32]byte
	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return nil, fmt.Errorf("seed tfc chaff PRNG: %w", err)
	}
	prng, err := chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
	if err != nil {
		return nil, err
	}
	origCap := cfg.packCap()
	var buckets []int
	if len(cfg.Buckets) > 0 {
		buckets = append([]int(nil), cfg.Buckets...)
	}
	return &TFCPacker{
		cfg:         cfg,
		stats:       stats,
		origPackCap: origCap,
		chaffPR:     prng,
		alignedCap:  origCap,
		legacyCap:   origCap,
		buckets:     buckets,
	}, nil
}

func normalizeDynamicBudget(alignedCap, legacyCap int, buckets []int) (BlockCapOverride, error) {
	if alignedCap < 64 || alignedCap > MaxSingleChunkPayload {
		return BlockCapOverride{}, fmt.Errorf("dynamic aligned_cap %d out of range [64..%d]", alignedCap, MaxSingleChunkPayload)
	}
	if legacyCap == 0 {
		legacyCap = alignedCap
	}
	if legacyCap < alignedCap || legacyCap > MaxSingleChunkPayload {
		return BlockCapOverride{}, fmt.Errorf("dynamic legacy_cap %d invalid for aligned_cap %d", legacyCap, alignedCap)
	}
	var normBuckets []int
	if len(buckets) == 0 {
		for _, b := range []int{256, 512, 1024} {
			if b < alignedCap {
				normBuckets = append(normBuckets, b)
			}
		}
		normBuckets = append(normBuckets, alignedCap)
		if legacyCap > alignedCap {
			normBuckets = append(normBuckets, legacyCap)
		}
	} else {
		normBuckets = make([]int, len(buckets))
		copy(normBuckets, buckets)
		hasAligned := false
		for i, b := range normBuckets {
			if b < 32 {
				return BlockCapOverride{}, fmt.Errorf("dynamic bucket[%d]=%d too small (min 32)", i, b)
			}
			if b > legacyCap {
				return BlockCapOverride{}, fmt.Errorf("dynamic bucket[%d]=%d exceeds legacy_cap=%d", i, b, legacyCap)
			}
			if i > 0 && b <= normBuckets[i-1] {
				return BlockCapOverride{}, fmt.Errorf("dynamic buckets must be strictly sorted ascending: bucket[%d]=%d <= bucket[%d]=%d",
					i, b, i-1, normBuckets[i-1])
			}
			if b == alignedCap {
				hasAligned = true
			}
		}
		if !hasAligned {
			return BlockCapOverride{}, fmt.Errorf("dynamic buckets %v must include aligned_cap %d", normBuckets, alignedCap)
		}
		if legacyCap > alignedCap && normBuckets[len(normBuckets)-1] != legacyCap {
			return BlockCapOverride{}, fmt.Errorf("dynamic buckets %v must end with legacy_cap %d", normBuckets, legacyCap)
		}
	}
	return BlockCapOverride{
		AlignedCap: alignedCap,
		LegacyCap:  legacyCap,
		Buckets:    normBuckets,
	}, nil
}

// SetDynamicBudget updates the packer's active dual-cap MSS quantization budget.
// Concurrent PackBatch calls snapshot the budget at batch start, so changes take
// effect cleanly between batches without splitting any open fragment chain.
func (p *TFCPacker) SetDynamicBudget(alignedCap, legacyCap int, buckets []int) error {
	b, err := normalizeDynamicBudget(alignedCap, legacyCap, buckets)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.alignedCap = b.AlignedCap
	p.legacyCap = b.LegacyCap
	p.buckets = b.Buckets
	p.dynamicSet = true
	p.mu.Unlock()
	return nil
}

// DynamicBudget returns a copy of the packer's currently active block budget.
func (p *TFCPacker) DynamicBudget() BlockCapOverride {
	p.mu.Lock()
	defer p.mu.Unlock()
	return BlockCapOverride{
		AlignedCap: p.alignedCap,
		LegacyCap:  p.legacyCap,
		Buckets:    append([]int(nil), p.buckets...),
	}
}

// CanDualSend reports whether a raw IP packet of length pktLen fits intact as
// SubDualIP under the packer's active block cap.
func (p *TFCPacker) CanDualSend(pktLen int) bool {
	p.mu.Lock()
	capVal := p.legacyCap
	p.mu.Unlock()
	return canDualSend(p.cfg.Profile, capVal, pktLen)
}

func (p *TFCPacker) alignedPackCap() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.alignedCap
}

func (p *TFCPacker) budgetSnapshot() (alignedCap, legacyCap int, buckets []int, dynamicSet bool) {
	p.mu.Lock()
	alignedCap = p.alignedCap
	legacyCap = p.legacyCap
	buckets = p.buckets
	dynamicSet = p.dynamicSet
	p.mu.Unlock()
	return alignedCap, legacyCap, buckets, dynamicSet
}

func selectBucketFrom(buckets []int, usedBytes int, fallback int) int {
	for _, b := range buckets {
		if usedBytes <= b {
			return b
		}
	}
	if len(buckets) > 0 {
		return buckets[len(buckets)-1]
	}
	return fallback
}

// Config returns the normalized TFCConfig.
func (p *TFCPacker) Config() TFCConfig {
	return p.cfg
}

// Stats returns the live atomic TFCStats pointer.
func (p *TFCPacker) Stats() *TFCStats {
	return p.stats
}

// SelectBucket returns the smallest configured bucket >= usedBytes for
// stealth-bucket mode, or active FixedBlockSize for tfc-cbr mode.
func (p *TFCPacker) SelectBucket(usedBytes int) int {
	if p.cfg.Profile == TFCProfilePerf {
		return usedBytes
	}
	alignedCap, legacyCap, buckets, _ := p.budgetSnapshot()
	if p.cfg.Profile == TFCProfileCBR {
		return alignedCap
	}
	return selectBucketFrom(buckets, usedBytes, legacyCap)
}

// RandomBucketSize picks a uniform crypto-random bucket size for WTF-PAD gap chaff.
// Under dual-cap budgets, gap chaff stays strictly within buckets <= alignedCap.
func (p *TFCPacker) RandomBucketSize() int {
	alignedCap, _, buckets, _ := p.budgetSnapshot()
	if p.cfg.Profile == TFCProfileCBR {
		return alignedCap
	}
	if len(buckets) == 0 {
		return alignedCap
	}
	limit := 0
	for limit < len(buckets) && buckets[limit] <= alignedCap {
		limit++
	}
	if limit == 0 {
		limit = len(buckets)
	}
	idx := cryptoRandInt64(0, int64(limit-1))
	return buckets[idx]
}

// fillChaffLocked writes SubChaffEnd (0x00) at dst[0] and fills dst[1:] with
// fast ChaCha20 keystream randomness.
func (p *TFCPacker) fillChaffLocked(dst []byte) {
	if len(dst) == 0 {
		return
	}
	dst[0] = SubChaffEnd
	if len(dst) > 1 {
		tail := dst[1:]
		clear(tail)
		p.chaffPR.XORKeyStream(tail, tail)
	}
}

// MakeChaffBlock constructs a pure chaff outer block of exact size bytes
// ([0x00][random bytes...]) and updates exact atomic counters.
func (p *TFCPacker) MakeChaffBlock(size int) []byte {
	if size <= 0 {
		return nil
	}
	blk := make([]byte, size)
	p.mu.Lock()
	alignedCap := p.alignedCap
	p.fillChaffLocked(blk)
	p.mu.Unlock()

	p.stats.ChaffBytes.Add(uint64(size))
	p.stats.BlocksEmitted.Add(1)
	p.stats.ChaffBlocks.Add(1)
	if size <= alignedCap {
		p.stats.AlignedBlocks.Add(1)
	} else {
		p.stats.OversizePreservedBlocks.Add(1)
	}
	return blk
}

// MakeGapChaffBlock constructs a stealth-bucket WTF-PAD gap chaff block and
// records both overall Chaff* and GapChaff* counters.
func (p *TFCPacker) MakeGapChaffBlock(size int) []byte {
	blk := p.MakeChaffBlock(size)
	if len(blk) == 0 {
		return nil
	}
	p.stats.GapChaffBytes.Add(uint64(len(blk)))
	p.stats.GapChaffBlocks.Add(1)
	return blk
}

// PackBatch packs items into one or more outer blocks according to p.cfg.Profile.
//   - "perf": direct emit, 1 item per block, 0 chaff.
//   - "stealth-bucket": AGGFRAG coalescing + cross-block fragmentation + bucket quantization.
//   - "tfc-cbr": AGGFRAG coalescing + cross-block fragmentation + strict FixedBlockSize blocks.
func (p *TFCPacker) PackBatch(items []TFCItem) ([][]byte, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if p.cfg.Profile == TFCProfilePerf {
		return p.packPerf(items)
	}
	return p.packQuantized(items)
}

func (p *TFCPacker) packPerf(items []TFCItem) ([][]byte, error) {
	out := make([][]byte, 0, len(items))
	for _, item := range items {
		if len(item.Data) == 0 {
			return nil, errors.New("tfc item has empty data")
		}
		switch item.SubType {
		case SubIPComplete:
			if len(item.Data) > MaxPayloadSize {
				return nil, fmt.Errorf("ip payload length %d exceeds max %d", len(item.Data), MaxPayloadSize)
			}
			blk := make([]byte, SubEntryHeaderLen+len(item.Data))
			blk[0] = SubIPComplete
			binary.BigEndian.PutUint16(blk[1:3], uint16(len(item.Data)))
			copy(blk[3:], item.Data)
			out = append(out, blk)
			p.stats.PayloadBytes.Add(uint64(len(item.Data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen)
			p.stats.BlocksEmitted.Add(1)

		case SubControl:
			if len(item.Data) > MaxPayloadSize {
				return nil, fmt.Errorf("control payload length %d exceeds max %d", len(item.Data), MaxPayloadSize)
			}
			blk := make([]byte, SubEntryHeaderLen+len(item.Data))
			blk[0] = SubControl
			binary.BigEndian.PutUint16(blk[1:3], uint16(len(item.Data)))
			copy(blk[3:], item.Data)
			out = append(out, blk)
			p.stats.ControlBytes.Add(uint64(len(item.Data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen)
			p.stats.BlocksEmitted.Add(1)

		case SubDualIP:
			if len(item.Data)+2 > MaxPayloadSize {
				return nil, fmt.Errorf("dual ip payload length %d exceeds max %d", len(item.Data)+2, MaxPayloadSize)
			}
			blk := make([]byte, SubEntryHeaderLen+2+len(item.Data))
			blk[0] = SubDualIP
			binary.BigEndian.PutUint16(blk[1:3], uint16(2+len(item.Data)))
			binary.BigEndian.PutUint16(blk[3:5], item.DedupID)
			copy(blk[5:], item.Data)
			out = append(out, blk)
			p.stats.PayloadBytes.Add(uint64(len(item.Data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen + 2)
			p.stats.BlocksEmitted.Add(1)

		default:
			return nil, fmt.Errorf("unsupported tfc input sub_type 0x%02x", item.SubType)
		}
	}
	return out, nil
}

func (c TFCConfig) packCap() int {
	switch c.Profile {
	case TFCProfilePerf:
		return MaxPayloadSize
	case TFCProfileStealthBucket:
		return c.Buckets[len(c.Buckets)-1]
	default:
		return c.FixedBlockSize
	}
}

func canDualSend(profile string, packCap, pktLen int) bool {
	return profile != TransportConnectIP && SubEntryHeaderLen+2+pktLen <= packCap
}

func (p *TFCPacker) packQuantized(items []TFCItem) ([][]byte, error) {
	alignedCap, legacyCap, buckets, dynamicSet := p.budgetSnapshot()
	origCap := p.origPackCap
	bufCap := legacyCap
	if origCap > bufCap {
		bufCap = origCap
	}

	var blocks [][]byte
	work := make([]byte, bufCap)
	pos := 0
	itemsInBuf := 0

	selectTarget := func(usedBytes int, useOrigBuckets bool) int {
		if p.cfg.Profile == TFCProfileCBR {
			if useOrigBuckets && usedBytes > alignedCap {
				return origCap
			}
			if usedBytes > alignedCap && usedBytes <= legacyCap {
				return legacyCap
			}
			return alignedCap
		}
		if useOrigBuckets {
			return selectBucketFrom(p.cfg.Buckets, usedBytes, origCap)
		}
		return selectBucketFrom(buckets, usedBytes, legacyCap)
	}

	flushWith := func(useOrigBuckets bool) {
		if pos == 0 {
			return
		}
		target := selectTarget(pos, useOrigBuckets)
		blk := make([]byte, target)
		copy(blk[:pos], work[:pos])
		if pos < target {
			pad := uint64(target - pos)
			p.mu.Lock()
			p.fillChaffLocked(blk[pos:target])
			p.mu.Unlock()
			p.stats.ChaffBytes.Add(pad)
			p.stats.PaddingBytes.Add(pad)
		}
		p.stats.BlocksEmitted.Add(1)
		if target <= alignedCap {
			p.stats.AlignedBlocks.Add(1)
		} else {
			p.stats.OversizePreservedBlocks.Add(1)
		}
		if itemsInBuf > 1 {
			p.stats.AggregatedItems.Add(uint64(itemsInBuf))
		}
		blocks = append(blocks, blk)
		pos = 0
		itemsInBuf = 0
	}

	flush := func() {
		flushWith(false)
	}

	packFragmentedIP := func(data []byte) {
		fragCap := alignedCap
		// If remaining space in current block is too tiny for a meaningful first
		// fragment, flush first so SubIPFragStart begins on a fresh block.
		if pos > 0 && fragCap-pos < SubEntryHeaderLen+minFragSplitBytes {
			flush()
		}
		// Defensive guard: if data fits intact in the remaining space of the current
		// block (e.g. an oversized SubDualIP of length packCap-4 or packCap-3 after
		// dropping the 2B dedupID), emit SubIPComplete instead of an unterminated
		// SubIPFragStart.
		if SubEntryHeaderLen+len(data) <= fragCap-pos {
			need := SubEntryHeaderLen + len(data)
			work[pos] = SubIPComplete
			binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(data)))
			copy(work[pos+3:pos+need], data)
			pos += need
			itemsInBuf++
			p.stats.PayloadBytes.Add(uint64(len(data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen)
			if pos == fragCap {
				flush()
			}
			return
		}
		p.stats.FragmentedPackets.Add(1)
		p.stats.FragmentedIPPackets.Add(1)
		for off := 0; off < len(data); {
			avail := fragCap - pos - SubEntryHeaderLen
			if avail <= 0 {
				flush()
				avail = fragCap - SubEntryHeaderLen
			}
			rem := len(data) - off
			chunk := rem
			if chunk > avail {
				chunk = avail
			}
			var subType uint8
			switch {
			case off == 0 && off+chunk == len(data):
				subType = SubIPComplete
			case off == 0:
				subType = SubIPFragStart
			case off+chunk == len(data):
				subType = SubIPFragEnd
			default:
				subType = SubIPFragCont
			}
			work[pos] = subType
			binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(chunk))
			copy(work[pos+3:pos+3+chunk], data[off:off+chunk])
			pos += SubEntryHeaderLen + chunk
			itemsInBuf++
			p.stats.PayloadBytes.Add(uint64(chunk))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen)
			off += chunk
			// A continuation must be drainable on its original socket without
			// carrying any new packet, even when the last fragment is tiny.
			if subType == SubIPFragEnd || off < len(data) || pos == fragCap {
				flush()
			}
		}
	}

	writeSubDual := func(item TFCItem, need int) {
		work[pos] = SubDualIP
		binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(2+len(item.Data)))
		binary.BigEndian.PutUint16(work[pos+3:pos+5], item.DedupID)
		copy(work[pos+5:pos+need], item.Data)
		pos += need
		itemsInBuf++
		p.stats.PayloadBytes.Add(uint64(len(item.Data)))
		p.stats.HeaderBytes.Add(SubEntryHeaderLen + 2)
	}

	for i, item := range items {
		if i > 0 && item.Epoch != items[i-1].Epoch {
			flush()
		}
		if len(item.Data) == 0 {
			return nil, errors.New("tfc item has empty data")
		}
		if len(item.Data) > MaxPayloadSize {
			return nil, fmt.Errorf("tfc item length %d exceeds max %d", len(item.Data), MaxPayloadSize)
		}

		switch item.SubType {
		case SubControl:
			need := SubEntryHeaderLen + len(item.Data)
			if need > legacyCap {
				return nil, fmt.Errorf("control payload length %d exceeds block capacity %d", len(item.Data), legacyCap-SubEntryHeaderLen)
			}
			if need > alignedCap {
				// Preserve oversize control entry intact in legacyCap without spilling
				// already-accumulated aligned entries into an unaligned bucket.
				if pos > 0 {
					flush()
				}
				work[pos] = SubControl
				binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
				copy(work[pos+3:pos+need], item.Data)
				pos += need
				itemsInBuf++
				p.stats.ControlBytes.Add(uint64(len(item.Data)))
				p.stats.HeaderBytes.Add(SubEntryHeaderLen)
				flush()
				continue
			}
			if pos > 0 && pos+need > alignedCap {
				flush()
			}
			work[pos] = SubControl
			binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
			copy(work[pos+3:pos+need], item.Data)
			pos += need
			itemsInBuf++
			p.stats.ControlBytes.Add(uint64(len(item.Data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen)
			if pos == alignedCap {
				flush()
			}

		case SubDualIP:
			need := SubEntryHeaderLen + 2 + len(item.Data)
			if need <= alignedCap {
				if pos > 0 && pos+need > alignedCap {
					flush()
				}
				writeSubDual(item, need)
				if pos == alignedCap {
					flush()
				}
				continue
			}
			if need <= legacyCap {
				// Dual-cap preserve: keep SubDualIP intact (with DedupID!) inside
				// legacyCap rather than degrading or fragmenting.
				if pos > 0 {
					flush()
				}
				writeSubDual(item, need)
				flush()
				continue
			}
			if dynamicSet {
				// Never silently degrade an already-queued SubDualIP into an un-deduped
				// SubIPComplete when a dynamic cap shrinks below origPackCap.
				if need <= origCap {
					if pos > 0 {
						flush()
					}
					writeSubDual(item, need)
					flushWith(true)
					continue
				}
				return nil, fmt.Errorf("SubDualIP wire length %d exceeds dynamic cap %d (orig %d)", need, legacyCap, origCap)
			}

			// Legacy static-budget fallback (preserves v1.1 boundary behavior when no
			// dynamic budget shrink is active).
			ipNeed := SubEntryHeaderLen + len(item.Data)
			if ipNeed <= alignedCap {
				if pos+ipNeed <= alignedCap {
					work[pos] = SubIPComplete
					binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
					copy(work[pos+3:pos+ipNeed], item.Data)
					pos += ipNeed
					itemsInBuf++
					p.stats.PayloadBytes.Add(uint64(len(item.Data)))
					p.stats.HeaderBytes.Add(SubEntryHeaderLen)
					if pos == alignedCap {
						flush()
					}
					continue
				}
				if p.cfg.Profile == TFCProfileStealthBucket || alignedCap-pos < SubEntryHeaderLen+minFragSplitBytes {
					flush()
					work[pos] = SubIPComplete
					binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
					copy(work[pos+3:pos+ipNeed], item.Data)
					pos += ipNeed
					itemsInBuf++
					p.stats.PayloadBytes.Add(uint64(len(item.Data)))
					p.stats.HeaderBytes.Add(SubEntryHeaderLen)
					if pos == alignedCap {
						flush()
					}
					continue
				}
			}
			packFragmentedIP(item.Data)

		case SubIPComplete:
			need := SubEntryHeaderLen + len(item.Data)
			if need <= alignedCap {
				if pos+need <= alignedCap {
					work[pos] = SubIPComplete
					binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
					copy(work[pos+3:pos+need], item.Data)
					pos += need
					itemsInBuf++
					p.stats.PayloadBytes.Add(uint64(len(item.Data)))
					p.stats.HeaderBytes.Add(SubEntryHeaderLen)
					if pos == alignedCap {
						flush()
					}
				} else if p.cfg.Profile == TFCProfileStealthBucket || alignedCap-pos < SubEntryHeaderLen+minFragSplitBytes {
					// In stealth-bucket mode (or when very little tail space remains in CBR),
					// flush the current aligned block and emit the packet intact in a fresh
					// aligned block to avoid unnecessary fragmentation.
					flush()
					work[pos] = SubIPComplete
					binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
					copy(work[pos+3:pos+need], item.Data)
					pos += need
					itemsInBuf++
					p.stats.PayloadBytes.Add(uint64(len(item.Data)))
					p.stats.HeaderBytes.Add(SubEntryHeaderLen)
					if pos == alignedCap {
						flush()
					}
				} else {
					packFragmentedIP(item.Data)
				}
			} else if need <= legacyCap {
				// Dual-cap mode: items with alignedCap < wireLen <= legacyCap (e.g.
				// 1380B full IP under 1344/1424) emit intact into legacyCap with ZERO
				// AGGFRAG tail fragments!
				if pos > 0 {
					flush()
				}
				work[pos] = SubIPComplete
				binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
				copy(work[pos+3:pos+need], item.Data)
				pos += need
				itemsInBuf++
				p.stats.PayloadBytes.Add(uint64(len(item.Data)))
				p.stats.HeaderBytes.Add(SubEntryHeaderLen)
				flush()
			} else {
				// True AGGFRAG cross-block fragmentation (each fragment <= alignedCap).
				packFragmentedIP(item.Data)
			}

		default:
			return nil, fmt.Errorf("unsupported tfc input sub_type 0x%02x", item.SubType)
		}
	}

	flush()
	return blocks, nil
}

// UnpackRawSubEntries parses the wire sub-entries inside a single outer block
// without reassembling fragments. Returns parsed entries and chaff tail bytes.
func UnpackRawSubEntries(block []byte) ([]RawSubEntry, int, error) {
	var entries []RawSubEntry
	pos := 0
	chaffBytes := 0

	for pos < len(block) {
		subType := block[pos]
		if subType == SubChaffEnd {
			chaffBytes = len(block) - pos
			break
		}
		if pos+SubEntryHeaderLen > len(block) {
			return nil, chaffBytes, fmt.Errorf("truncated sub-entry header at offset %d (block len %d)", pos, len(block))
		}
		subLen := int(binary.BigEndian.Uint16(block[pos+1 : pos+3]))
		pos += SubEntryHeaderLen
		if pos+subLen > len(block) {
			return nil, chaffBytes, fmt.Errorf("sub-entry 0x%02x len %d exceeds remaining %d bytes", subType, subLen, len(block)-pos)
		}
		payload := make([]byte, subLen)
		copy(payload, block[pos:pos+subLen])
		entries = append(entries, RawSubEntry{
			SubType: subType,
			Payload: payload,
		})
		pos += subLen
	}
	return entries, chaffBytes, nil
}

// FragReassembler is a per-lane bounded AGGFRAG unpacker and fragment reassembler.
// It enforces strict Start -> Cont* -> End sequencing and bounded memory limits
// to guarantee zero silent corruption.
type FragReassembler struct {
	mu      sync.Mutex
	maxSize int
	inFrag  bool
	buf     []byte
}

// NewFragReassembler creates a per-lane FragReassembler bounded to maxPacketSize
// (defaults to MaxPayloadSize = 65535 if <= 0).
func NewFragReassembler(maxPacketSize int) *FragReassembler {
	if maxPacketSize <= 0 {
		maxPacketSize = MaxPayloadSize
	}
	return &FragReassembler{
		maxSize: maxPacketSize,
		buf:     make([]byte, 0, 2048),
	}
}

// InProgress reports whether a fragmented IP packet is currently being reassembled.
func (r *FragReassembler) InProgress() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inFrag
}

// Reset discards any partial fragment buffer cleanly.
func (r *FragReassembler) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inFrag = false
	r.buf = r.buf[:0]
}

// UnpackBlock decodes an outer TFC block into complete DecodedItems and returns
// the number of chaff bytes stripped from the block.
func (r *FragReassembler) UnpackBlock(block []byte) ([]DecodedItem, int, error) {
	rawEntries, chaffBytes, err := UnpackRawSubEntries(block)
	if err != nil {
		return nil, chaffBytes, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	var decoded []DecodedItem
	for _, e := range rawEntries {
		switch e.SubType {
		case SubControl:
			// Control entries are atomic and may appear safely even between fragments.
			decoded = append(decoded, DecodedItem{
				SubType: SubControl,
				Data:    e.Payload,
			})

		case SubIPComplete:
			if r.inFrag {
				r.inFrag = false
				r.buf = r.buf[:0]
				return decoded, chaffBytes, errors.New("unexpected SubIPComplete while fragment reassembly in progress")
			}
			if len(e.Payload) == 0 {
				return decoded, chaffBytes, errors.New("empty SubIPComplete payload")
			}
			if len(e.Payload) > r.maxSize {
				return decoded, chaffBytes, fmt.Errorf("SubIPComplete length %d exceeds max %d", len(e.Payload), r.maxSize)
			}
			decoded = append(decoded, DecodedItem{
				SubType: SubIPComplete,
				Data:    e.Payload,
			})

		case SubDualIP:
			if r.inFrag {
				r.inFrag = false
				r.buf = r.buf[:0]
				return decoded, chaffBytes, errors.New("unexpected SubDualIP while fragment reassembly in progress")
			}
			if len(e.Payload) < 3 {
				return decoded, chaffBytes, fmt.Errorf("SubDualIP payload too short (%d bytes)", len(e.Payload))
			}
			dedupID := binary.BigEndian.Uint16(e.Payload[0:2])
			ipBytes := make([]byte, len(e.Payload)-2)
			copy(ipBytes, e.Payload[2:])
			if len(ipBytes) > r.maxSize {
				return decoded, chaffBytes, fmt.Errorf("SubDualIP ip length %d exceeds max %d", len(ipBytes), r.maxSize)
			}
			decoded = append(decoded, DecodedItem{
				SubType: SubDualIP,
				DedupID: dedupID,
				Data:    ipBytes,
			})

		case SubIPFragStart:
			if r.inFrag {
				r.inFrag = false
				r.buf = r.buf[:0]
				return decoded, chaffBytes, errors.New("unexpected SubIPFragStart before prior fragment ended")
			}
			if len(e.Payload) == 0 {
				return decoded, chaffBytes, errors.New("empty SubIPFragStart payload")
			}
			if len(e.Payload) > r.maxSize {
				return decoded, chaffBytes, fmt.Errorf("SubIPFragStart length %d exceeds max %d", len(e.Payload), r.maxSize)
			}
			r.inFrag = true
			r.buf = append(r.buf[:0], e.Payload...)

		case SubIPFragCont:
			if !r.inFrag {
				return decoded, chaffBytes, errors.New("unexpected SubIPFragCont without SubIPFragStart")
			}
			if len(e.Payload) == 0 {
				r.inFrag = false
				r.buf = r.buf[:0]
				return decoded, chaffBytes, errors.New("empty SubIPFragCont payload")
			}
			if len(r.buf)+len(e.Payload) > r.maxSize {
				r.inFrag = false
				r.buf = r.buf[:0]
				return decoded, chaffBytes, fmt.Errorf("reassembled fragment exceeds max buffer %d", r.maxSize)
			}
			r.buf = append(r.buf, e.Payload...)

		case SubIPFragEnd:
			if !r.inFrag {
				return decoded, chaffBytes, errors.New("unexpected SubIPFragEnd without SubIPFragStart")
			}
			if len(e.Payload) == 0 {
				r.inFrag = false
				r.buf = r.buf[:0]
				return decoded, chaffBytes, errors.New("empty SubIPFragEnd payload")
			}
			if len(r.buf)+len(e.Payload) > r.maxSize {
				r.inFrag = false
				r.buf = r.buf[:0]
				return decoded, chaffBytes, fmt.Errorf("reassembled fragment exceeds max buffer %d", r.maxSize)
			}
			r.buf = append(r.buf, e.Payload...)
			pkt := make([]byte, len(r.buf))
			copy(pkt, r.buf)
			r.inFrag = false
			r.buf = r.buf[:0]
			decoded = append(decoded, DecodedItem{
				SubType: SubIPComplete,
				Data:    pkt,
			})

		default:
			r.inFrag = false
			r.buf = r.buf[:0]
			return decoded, chaffBytes, fmt.Errorf("unknown tfc sub_type 0x%02x", e.SubType)
		}
	}

	return decoded, chaffBytes, nil
}

type queuedItem struct {
	original outboundPacket
	TFCItem
	owner      *payloadQueue
	enqueuedAt time.Time
}

func (item queuedItem) sameBatch(other queuedItem) bool {
	return item.owner == other.owner && item.Epoch == other.Epoch
}

func (item queuedItem) release() {
	if item.owner != nil {
		item.owner.finish(item.original.ticket, len(item.Data))
	}
}

func (s *TFCShaper) notifyBulkDrain() {
	if s.bulkDrainCh == nil {
		return
	}
	select {
	case s.bulkDrainCh <- struct{}{}:
	default:
	}
}

func (s *TFCShaper) discardQueued() {
	for {
		select {
		case item := <-s.ackInCh:
			item.release()
		default:
			goto drainBulk
		}
	}
drainBulk:
	for {
		select {
		case item := <-s.inCh:
			item.release()
			s.notifyBulkDrain()
		default:
			return
		}
	}
}

type chaffSuppressReason uint8

const (
	chaffSuppressNone chaffSuppressReason = iota
	chaffSuppressCongestion
	chaffSuppressLoss
	chaffSuppressBudget
)

type adaptiveChaffController struct {
	state              ChaffState
	lastSuppressReason chaffSuppressReason
	lowPressureSince   time.Time
	recoveryWindow     time.Duration
}

func newAdaptiveChaffController(recoveryWindow time.Duration) adaptiveChaffController {
	if recoveryWindow <= 0 {
		recoveryWindow = DefaultChaffRecoveryTime
	}
	return adaptiveChaffController{
		state:          ChaffNormal,
		recoveryWindow: recoveryWindow,
	}
}

func evaluatePressureTarget(p ShaperPressure) (ChaffState, chaffSuppressReason) {
	if p.RetransRatio >= 0.015 {
		return ChaffSuppressed, chaffSuppressLoss
	}
	if p.Stalled || p.PathSoftDegraded || p.PathSwitching || p.Draining ||
		p.OldestQueueWait >= 25*time.Millisecond || p.KernelQueueDelay >= 25*time.Millisecond {
		return ChaffSuppressed, chaffSuppressCongestion
	}
	if p.ExpansionRatio > 1.25 {
		return ChaffSuppressed, chaffSuppressBudget
	}
	if p.RetransRatio >= 0.005 ||
		p.OldestQueueWait >= 10*time.Millisecond ||
		p.KernelQueueDelay >= 10*time.Millisecond ||
		p.ExpansionRatio > 1.15 ||
		p.PathSuspect {
		return ChaffReduced, chaffSuppressNone
	}
	return ChaffNormal, chaffSuppressNone
}

func (c *adaptiveChaffController) update(p ShaperPressure, now time.Time) (ChaffState, chaffSuppressReason) {
	target, reason := evaluatePressureTarget(p)
	if target > c.state {
		c.state = target
		if target == ChaffSuppressed {
			c.lastSuppressReason = reason
		}
		c.lowPressureSince = time.Time{}
		return c.state, c.lastSuppressReason
	}
	if target == c.state {
		if target == ChaffSuppressed {
			c.lastSuppressReason = reason
		}
		c.lowPressureSince = time.Time{}
		return c.state, c.lastSuppressReason
	}
	// Pressure dropped below current level: step down one level at a time only
	// after sustained low pressure for recoveryWindow (default 5s).
	if c.lowPressureSince.IsZero() {
		c.lowPressureSince = now
		return c.state, c.lastSuppressReason
	}
	if now.Sub(c.lowPressureSince) >= c.recoveryWindow {
		c.state--
		if c.state != ChaffSuppressed {
			c.lastSuppressReason = chaffSuppressNone
		}
		if target < c.state {
			c.lowPressureSince = now
		} else {
			c.lowPressureSince = time.Time{}
		}
	}
	return c.state, c.lastSuppressReason
}

// TFCShaper runs an asynchronous per-lane TFC shaping loop supporting all 3
// profiles ("perf", "stealth-bucket", "tfc-cbr"), active-burst WTF-PAD adaptive
// gap chaff (suppressed when Dormant or under pressure), priority ACK bypass,
// dynamic dual-cap MSS quantization, and slow-stepping piecewise-constant CBR.
type TFCShaper struct {
	cfg     TFCConfig
	packer  *TFCPacker
	emit    func(shapedBlock) error
	inCh        chan queuedItem
	ackInCh     chan queuedItem
	bulkDrainCh chan struct{}

	dormant             atomic.Bool
	currentCBRRate      atomic.Int64
	cbrStepCount        atomic.Uint64
	enqueuedDemandBytes atomic.Uint64

	pressureMu   sync.RWMutex
	pressureFn   func() ShaperPressure
	chaffCtrlMu  sync.Mutex
	chaffCtrl    adaptiveChaffController
	chaffState   atomic.Uint32
	nowFn        func() time.Time // Overridable in tests for deterministic recovery timing

	budgetMu      sync.Mutex
	batchActive   bool
	pendingBudget *BlockCapOverride
}

// NewTFCShaper constructs a validated TFCShaper that delivers shaped blocks to emit.
func NewTFCShaper(cfg TFCConfig, emit func(block []byte) error) (*TFCShaper, error) {
	if emit == nil {
		return nil, errors.New("tfc shaper requires non-nil emit callback")
	}
	return newShaper(cfg, func(b shapedBlock) error { return emit(b.data) })
}

func newShaper(cfg TFCConfig, emit func(shapedBlock) error) (*TFCShaper, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	packer, err := NewTFCPacker(cfg, nil)
	if err != nil {
		return nil, err
	}
	s := &TFCShaper{
		cfg:         cfg,
		packer:      packer,
		emit:        emit,
		inCh:        make(chan queuedItem, cfg.QueueCap),
		ackInCh:     make(chan queuedItem, DefaultTFCACKQueueCap),
		bulkDrainCh: make(chan struct{}, 1),
		chaffCtrl:   newAdaptiveChaffController(DefaultChaffRecoveryTime),
		nowFn:       time.Now,
	}
	if cfg.Profile == TFCProfileCBR {
		s.currentCBRRate.Store(int64(cfg.CBRRatesBytesPerSec[cfg.CBRInitialRateIndex]))
	}
	return s, nil
}

// SetPressureFunc installs a callback providing live congestion/loss/budget signals
// for Adaptive Gap Chaff in stealth-bucket mode. Passing nil resets to ChaffNormal.
func (s *TFCShaper) SetPressureFunc(fn func() ShaperPressure) {
	s.pressureMu.Lock()
	s.pressureFn = fn
	s.pressureMu.Unlock()
	if fn == nil {
		s.chaffCtrlMu.Lock()
		s.chaffCtrl = newAdaptiveChaffController(s.chaffCtrl.recoveryWindow)
		s.chaffCtrlMu.Unlock()
		s.chaffState.Store(uint32(ChaffNormal))
	}
}

// ChaffState returns the current Adaptive Gap Chaff state.
func (s *TFCShaper) ChaffState() ChaffState {
	return ChaffState(s.chaffState.Load())
}

// SetDynamicBudget schedules a dual-cap MSS quantization budget update on this
// shaper. If no batch/fragment chain is currently active, it applies immediately;
// otherwise it is deferred and applied cleanly between batches once any open
// fragment chain has finished.
func (s *TFCShaper) SetDynamicBudget(alignedCap, legacyCap int, buckets []int) error {
	b, err := normalizeDynamicBudget(alignedCap, legacyCap, buckets)
	if err != nil {
		return err
	}
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	if !s.batchActive {
		s.pendingBudget = nil
		return s.packer.SetDynamicBudget(b.AlignedCap, b.LegacyCap, b.Buckets)
	}
	cp := b
	s.pendingBudget = &cp
	return nil
}

// DynamicBudget returns the shaper's currently active block budget.
func (s *TFCShaper) DynamicBudget() BlockCapOverride {
	return s.packer.DynamicBudget()
}

// CanDualSend reports whether a raw IP packet of pktLen fits intact as SubDualIP
// under the shaper's active block cap.
func (s *TFCShaper) CanDualSend(pktLen int) bool {
	return s.packer.CanDualSend(pktLen)
}

func (s *TFCShaper) beginBatchLocked() {
	s.budgetMu.Lock()
	if s.pendingBudget != nil {
		b := s.pendingBudget
		s.pendingBudget = nil
		_ = s.packer.SetDynamicBudget(b.AlignedCap, b.LegacyCap, b.Buckets)
	}
	s.batchActive = true
	s.budgetMu.Unlock()
}

func (s *TFCShaper) endBatchLocked() {
	s.budgetMu.Lock()
	s.batchActive = false
	if s.pendingBudget != nil {
		b := s.pendingBudget
		s.pendingBudget = nil
		_ = s.packer.SetDynamicBudget(b.AlignedCap, b.LegacyCap, b.Buckets)
	}
	s.budgetMu.Unlock()
}

func (s *TFCShaper) applyPendingBudgetIfIdle() {
	s.budgetMu.Lock()
	if !s.batchActive && s.pendingBudget != nil {
		b := s.pendingBudget
		s.pendingBudget = nil
		_ = s.packer.SetDynamicBudget(b.AlignedCap, b.LegacyCap, b.Buckets)
	}
	s.budgetMu.Unlock()
}

func (s *TFCShaper) sampleChaffState() (ChaffState, chaffSuppressReason, ShaperPressure) {
	s.pressureMu.RLock()
	fn := s.pressureFn
	s.pressureMu.RUnlock()
	if fn == nil {
		return ChaffNormal, chaffSuppressNone, ShaperPressure{}
	}
	p := fn()
	now := s.nowFn()
	s.chaffCtrlMu.Lock()
	state, reason := s.chaffCtrl.update(p, now)
	s.chaffCtrlMu.Unlock()
	s.chaffState.Store(uint32(state))
	return state, reason, p
}

func (s *TFCShaper) recordGapSuppressed(reason chaffSuppressReason) {
	switch reason {
	case chaffSuppressLoss:
		s.packer.stats.GapSuppressedLoss.Add(1)
	case chaffSuppressBudget:
		s.packer.stats.GapSuppressedBudget.Add(1)
	default:
		s.packer.stats.GapSuppressedCongestion.Add(1)
	}
}

// SetDormant toggles dormant mode. When dormant is true, stealth-bucket gap
// chaff and CBR idle chaff are suppressed (0 B/s chaff).
func (s *TFCShaper) SetDormant(dormant bool) {
	s.dormant.Store(dormant)
}

// IsDormant reports whether the shaper is currently in dormant (zero-chaff) mode.
func (s *TFCShaper) IsDormant() bool {
	return s.dormant.Load()
}

// Enqueue attempts a non-blocking enqueue of item into the shaper bulk queue.
// Returns false if the bounded queue is full.
func (s *TFCShaper) Enqueue(item TFCItem) bool {
	select {
	case s.inCh <- queuedItem{TFCItem: item}:
		s.enqueuedDemandBytes.Add(uint64(itemWireApprox(item)))
		return true
	default:
		return false
	}
}

// EnqueueBlocking enqueues item into the bulk queue or returns ctx.Err() if canceled.
func (s *TFCShaper) EnqueueBlocking(ctx context.Context, item TFCItem) error {
	return s.enqueue(ctx, queuedItem{TFCItem: item})
}

func (s *TFCShaper) enqueue(ctx context.Context, item queuedItem) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.inCh <- item:
		s.enqueuedDemandBytes.Add(uint64(itemWireApprox(item.TFCItem)))
		return nil
	}
}

// EnqueueACK enqueues an ACK/SACK item into the dedicated priority ACK channel
// (cap 32) so ACKs bypass bulk backlog inside TFCShaper.
func (s *TFCShaper) EnqueueACK(ctx context.Context, item TFCItem) error {
	return s.enqueueACK(ctx, queuedItem{TFCItem: item})
}

// TryEnqueueACK attempts a non-blocking enqueue into the priority ACK channel.
func (s *TFCShaper) TryEnqueueACK(item TFCItem) bool {
	select {
	case s.ackInCh <- queuedItem{TFCItem: item}:
		s.enqueuedDemandBytes.Add(uint64(itemWireApprox(item)))
		return true
	default:
		return false
	}
}

func (s *TFCShaper) enqueueACK(ctx context.Context, item queuedItem) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.ackInCh <- item:
		s.enqueuedDemandBytes.Add(uint64(itemWireApprox(item.TFCItem)))
		return nil
	}
}

// popNextNonBlocking dequeues one ready item with ACK priority and a bounded
// burst cap (up to DefaultTFCMaxACKBurst consecutive ACKs before yielding to inCh).
func (s *TFCShaper) popNextNonBlocking(ackBurst *int) (item queuedItem, fromACK bool, ok bool) {
	if *ackBurst >= DefaultTFCMaxACKBurst {
		select {
		case item = <-s.inCh:
			s.notifyBulkDrain()
			*ackBurst = 0
			return item, false, true
		default:
		}
		select {
		case item = <-s.ackInCh:
			*ackBurst = 1
			return item, true, true
		default:
			return queuedItem{}, false, false
		}
	}
	select {
	case item = <-s.ackInCh:
		*ackBurst++
		return item, true, true
	default:
	}
	select {
	case item = <-s.inCh:
		s.notifyBulkDrain()
		*ackBurst = 0
		return item, false, true
	default:
		return queuedItem{}, false, false
	}
}

// Stats returns the live atomic TFCStats.
func (s *TFCShaper) Stats() *TFCStats {
	return s.packer.Stats()
}

// StatsSnapshot returns an atomic snapshot of TFCStats.
func (s *TFCShaper) StatsSnapshot() TFCStatsSnapshot {
	return s.packer.Stats().Snapshot()
}

// CurrentCBRRate returns the active CBR pacing rate in bytes/sec (0 for non-CBR profiles).
func (s *TFCShaper) CurrentCBRRate() int {
	return int(s.currentCBRRate.Load())
}

// CBRStepCount returns the number of slow-stepping rate transitions completed in tfc-cbr mode.
func (s *TFCShaper) CBRStepCount() uint64 {
	return s.cbrStepCount.Load()
}

// Run executes the TFC shaper loop until ctx is canceled or emit returns an error.
func (s *TFCShaper) Run(ctx context.Context) error {
	switch s.cfg.Profile {
	case TFCProfilePerf:
		return s.runPerf(ctx)
	case TFCProfileStealthBucket:
		return s.runStealthBucket(ctx)
	case TFCProfileCBR:
		return s.runCBR(ctx)
	default:
		return fmt.Errorf("unknown tfc profile %q", s.cfg.Profile)
	}
}

// Keep metadata paired with the bytes, including while waiting for a CBR tick.
type shapedBlock struct {
	data         []byte
	owner        *payloadQueue
	starts       []time.Time
	epoch        PacketEpoch
	items        []queuedItem
	open         bool
	continuation bool
	probeSeq     uint32
}

func (b shapedBlock) release() {
	for i, item := range b.items {
		if !b.open || i != len(b.items)-1 {
			item.release()
		}
	}
}

func (p outboundPacket) queued() queuedItem {
	return queuedItem{original: p, owner: p.owner, enqueuedAt: p.enqueuedAt, TFCItem: TFCItem{Epoch: p.epoch, SubType: p.subType, DedupID: p.dedupID, Data: p.data, Immediate: p.immediate}}
}

func (s *TFCShaper) pack(batch []queuedItem) ([]shapedBlock, error) {
	var out []shapedBlock
	original := batch
	for len(batch) > 0 {
		n := 1
		for n < len(batch) && batch[n].sameBatch(batch[0]) {
			n++
		}
		items := batch[:n]
		batch = batch[n:]
		var small [4]TFCItem
		inputs := small[:0]
		for _, item := range items {
			inputs = append(inputs, item.TFCItem)
		}
		blocks, err := s.packer.PackBatch(inputs)
		if err != nil {
			for _, item := range original {
				item.release()
			}
			return nil, err
		}
		for _, data := range blocks {
			b := shapedBlock{data: data, owner: items[0].owner, epoch: items[0].Epoch}
			for p := data; len(p) > 0 && p[0] != SubChaffEnd; p = p[SubEntryHeaderLen+int(binary.BigEndian.Uint16(p[1:3])):] {
				typ := p[0]
				if typ == SubControl {
					items = items[1:]
					continue
				}
				b.items = append(b.items, items[0])
				b.open = typ == SubIPFragStart || typ == SubIPFragCont
				if typ != SubIPFragCont && typ != SubIPFragEnd {
					b.starts = append(b.starts, items[0].enqueuedAt)
				}
				if !b.open {
					items = items[1:]
				}
			}
			out = append(out, b)
		}
	}
	return out, nil
}

func (s *TFCShaper) runPerf(ctx context.Context) error {
	ackBurst := 0
	for {
		item, _, ok := s.popNextNonBlocking(&ackBurst)
		if !ok {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case item = <-s.ackInCh:
				ackBurst++
			case item = <-s.inCh:
				s.notifyBulkDrain()
				ackBurst = 0
			}
		}
		blocks, err := s.pack([]queuedItem{item})
		if err != nil {
			return err
		}
		for _, blk := range blocks {
			if err := s.emit(blk); err != nil {
				return err
			}
		}
	}
}

func (s *TFCShaper) runStealthBucket(ctx context.Context) error {
	var gapTimer *time.Timer
	var gapCh <-chan time.Time
	pendingGap := 0
	ackBurst := 0

	stopGap := func() {
		pendingGap = 0
		if gapTimer != nil {
			gapTimer.Stop()
		}
		gapCh = nil
	}
	defer func() {
		if gapTimer != nil {
			gapTimer.Stop()
		}
	}()

	armGap := func(delay time.Duration) {
		if gapTimer == nil {
			gapTimer = time.NewTimer(delay)
		} else {
			gapTimer.Reset(delay)
		}
		gapCh = gapTimer.C
	}

	aggTimer := time.NewTimer(time.Hour)
	stopAgg := func() {
		if !aggTimer.Stop() {
			select {
			case <-aggTimer.C:
			default:
			}
		}
	}
	stopAgg()
	defer stopAgg()

	// Preserve FIFO across a boundary without sharing the previous
	// epoch's aggregation timer or block budget.
	var carry *queuedItem
	var carryFromACK bool
	defer func() {
		if carry != nil {
			carry.release()
		}
	}()
	for {
		s.applyPendingBudgetIfIdle()

		var first queuedItem
		var firstFromACK bool
		if carry != nil {
			first, firstFromACK, carry, carryFromACK = *carry, carryFromACK, nil, false
		} else if item, fromACK, ok := s.popNextNonBlocking(&ackBurst); ok {
			first, firstFromACK = item, fromACK
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()

			case <-gapCh:
				if len(s.inCh) > 0 || len(s.ackInCh) > 0 {
					// Real traffic is already queued; skip gap chaff and yield immediately.
					stopGap()
					continue
				}
				if s.IsDormant() || s.cfg.DisableGapChaff || pendingGap <= 0 {
					stopGap()
					continue
				}
				s.applyPendingBudgetIfIdle()
				chaffState, suppressReason, pressure := s.sampleChaffState()
				if pressure.Draining || pressure.PathSwitching || pressure.SendQueuePending > 0 {
					s.recordGapSuppressed(chaffSuppressCongestion)
					stopGap()
					continue
				}
				if chaffState == ChaffSuppressed {
					s.recordGapSuppressed(suppressReason)
					stopGap()
					continue
				}
				if chaffState == ChaffReduced && pendingGap > 1 {
					pendingGap = 1
				}
				blk := shapedBlock{data: s.packer.MakeGapChaffBlock(s.packer.RandomBucketSize())}
				if err := s.emit(blk); err != nil {
					return err
				}
				pendingGap--
				if pendingGap > 0 {
					armGap(cryptoRandDuration(s.cfg.GapChaffMinDelay, s.cfg.GapChaffMaxDelay))
				} else {
					gapCh = nil
				}
				continue

			case first = <-s.ackInCh:
				firstFromACK = true
				ackBurst++
			case first = <-s.inCh:
				s.notifyBulkDrain()
				firstFromACK = false
				ackBurst = 0
			}
		}
		// Real traffic arriving supersedes any pending gap chaff.
		stopGap()

		s.beginBatchLocked()
		packCap := s.packer.alignedPackCap()

		batch := []queuedItem{first}
		approx := itemWireApprox(first.TFCItem)
		hasControl := first.SubType == SubControl
		isImmediate := first.Immediate || hasControl || firstFromACK

		if isImmediate {
			// Zero-wait immediate flush for handshake/coherent/express/control/ACK traffic:
			// non-blockingly drain any items ALREADY queued (respecting ACK priority and
			// bounded burst) up to packCap, then PackBatch & emit now.
		immediateDrain:
			for approx < packCap {
				next, nextFromACK, ok := s.popNextNonBlocking(&ackBurst)
				if !ok {
					break immediateDrain
				}
				if !first.sameBatch(next) {
					carry = new(next)
					carryFromACK = nextFromACK
					break immediateDrain
				}
				batch = append(batch, next)
				approx += itemWireApprox(next.TFCItem)
				if next.SubType == SubControl {
					hasControl = true
				}
			}
		} else if approx < packCap && s.cfg.AggWindow > 0 {
			// Short aggregation window (default 3ms) for bulk non-immediate traffic until block fills.
			stopAgg()
			aggTimer.Reset(s.cfg.AggWindow)
		aggLoop:
			for approx < packCap {
				if next, nextFromACK, ok := s.popNextNonBlocking(&ackBurst); ok {
					if !first.sameBatch(next) {
						carry = new(next)
						carryFromACK = nextFromACK
						break aggLoop
					}
					batch = append(batch, next)
					approx += itemWireApprox(next.TFCItem)
					if nextFromACK || next.Immediate || next.SubType == SubControl {
						if next.SubType == SubControl {
							hasControl = true
						}
						break aggLoop
					}
					continue
				}
				select {
				case <-ctx.Done():
					stopAgg()
					s.endBatchLocked()
					for _, item := range batch {
						item.release()
					}
					return ctx.Err()
				case <-aggTimer.C:
					break aggLoop
				case next := <-s.ackInCh:
					ackBurst++
					if !first.sameBatch(next) {
						carry = new(next)
						carryFromACK = true
						break aggLoop
					}
					batch = append(batch, next)
					approx += itemWireApprox(next.TFCItem)
					break aggLoop
				case next := <-s.inCh:
					s.notifyBulkDrain()
					ackBurst = 0
					if !first.sameBatch(next) {
						carry = new(next)
						carryFromACK = false
						break aggLoop
					}
					batch = append(batch, next)
					approx += itemWireApprox(next.TFCItem)
					if next.Immediate || next.SubType == SubControl {
						if next.SubType == SubControl {
							hasControl = true
						}
						break aggLoop
					}
				}
			}
			stopAgg()
		}

		blocks, err := s.pack(batch)
		if err != nil {
			s.endBatchLocked()
			return err
		}
		for _, blk := range blocks {
			if err := s.emit(blk); err != nil {
				s.endBatchLocked()
				return err
			}
		}
		s.endBatchLocked()

		// Active-burst WTF-PAD adaptive gap chaff: schedule random bucket chaff blocks
		// after a data burst turnaround (strictly suppressed when Dormant, queued,
		// draining, or under high congestion/loss/budget pressure).
		if !s.IsDormant() && !s.cfg.DisableGapChaff && !hasControl && carry == nil && len(s.inCh) == 0 && len(s.ackInCh) == 0 {
			chaffState, suppressReason, pressure := s.sampleChaffState()
			if pressure.Draining || pressure.PathSwitching || pressure.SendQueuePending > 0 {
				s.recordGapSuppressed(chaffSuppressCongestion)
				continue
			}
			switch chaffState {
			case ChaffSuppressed:
				s.recordGapSuppressed(suppressReason)
			case ChaffReduced:
				// Under ChaffReduced: halve trigger probability and cap burst to 1 block.
				if cryptoRandInt64(0, 1) == 1 {
					pendingGap = 1
					armGap(cryptoRandDuration(s.cfg.GapChaffMinDelay, s.cfg.GapChaffMaxDelay))
				}
			default:
				pendingGap = int(cryptoRandInt64(int64(s.cfg.GapChaffMinBlocks), int64(s.cfg.GapChaffMaxBlocks)))
				if pendingGap > 0 {
					armGap(cryptoRandDuration(s.cfg.GapChaffMinDelay, s.cfg.GapChaffMaxDelay))
				}
			}
		}
	}
}

func (s *TFCShaper) runCBR(ctx context.Context) error {
	rates := s.cfg.CBRRatesBytesPerSec
	rateIdx := s.cfg.CBRInitialRateIndex
	currentRate := rates[rateIdx]
	s.currentCBRRate.Store(int64(currentRate))
	ackBurst := 0

	blockSize := s.packer.alignedPackCap()
	calcInterval := func(blkSize, rateBps int) time.Duration {
		d := time.Duration(float64(blkSize) / float64(rateBps) * float64(time.Second))
		if d < 200*time.Microsecond {
			d = 200 * time.Microsecond
		}
		return d
	}

	ticker := time.NewTicker(calcInterval(blockSize, currentRate))
	defer ticker.Stop()

	windowStart := time.Now()
	nextStepAt := windowStart.Add(cryptoRandDuration(s.cfg.CBRStepIntervalMin, s.cfg.CBRStepIntervalMax))
	s.enqueuedDemandBytes.Store(0)
	var pendingBlocks []shapedBlock
	var carry *queuedItem
	defer func() {
		s.endBatchLocked()
		if carry != nil {
			carry.release()
		}
		for _, b := range pendingBlocks {
			for _, item := range b.items {
				item.release()
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case now := <-ticker.C:
			if len(pendingBlocks) == 0 {
				s.endBatchLocked()
				if newBlockSize := s.packer.alignedPackCap(); newBlockSize != blockSize {
					blockSize = newBlockSize
					ticker.Reset(calcInterval(blockSize, currentRate))
				}
			}

			// Slow-stepping piecewise-constant rate evaluation (ONLY every 15-30s by default).
			if !now.Before(nextStepAt) {
				elapsedSec := now.Sub(windowStart).Seconds()
				demandBytes := s.enqueuedDemandBytes.Swap(0)
				if elapsedSec > 0 && len(rates) > 1 {
					observedBps := float64(demandBytes) / elapsedSec
					newIdx := rateIdx
					if (observedBps > 0.75*float64(currentRate) || len(s.inCh)+len(s.ackInCh) >= 4 || len(pendingBlocks) >= 4) && rateIdx+1 < len(rates) {
						newIdx = rateIdx + 1
					} else if observedBps < 0.25*float64(currentRate) && len(s.inCh) == 0 && len(s.ackInCh) == 0 && carry == nil && len(pendingBlocks) == 0 && rateIdx > 0 {
						newIdx = rateIdx - 1
					}
					if newIdx != rateIdx {
						rateIdx = newIdx
						currentRate = rates[rateIdx]
						s.currentCBRRate.Store(int64(currentRate))
						s.cbrStepCount.Add(1)
						ticker.Reset(calcInterval(blockSize, currentRate))
					}
				}
				windowStart = now
				nextStepAt = now.Add(cryptoRandDuration(s.cfg.CBRStepIntervalMin, s.cfg.CBRStepIntervalMax))
			}

			// Emit carry-over block from a previously split packet first.
			if len(pendingBlocks) > 0 {
				blk := pendingBlocks[0]
				pendingBlocks = pendingBlocks[1:]
				if err := s.emit(blk); err != nil {
					return err
				}
				if len(pendingBlocks) == 0 {
					s.endBatchLocked()
				}
				continue
			}

			// Drain queued items non-blockingly up to one FixedBlockSize budget.
			s.beginBatchLocked()
			blockSize = s.packer.alignedPackCap()
			var batch []queuedItem
			approx := 0
			if carry != nil {
				batch = append(batch, *carry)
				approx = itemWireApprox(carry.TFCItem)
				carry = nil
			}
		drainLoop:
			for approx < blockSize {
				item, _, ok := s.popNextNonBlocking(&ackBurst)
				if !ok {
					break drainLoop
				}
				if len(batch) > 0 && !batch[0].sameBatch(item) {
					carry = new(item)
					break drainLoop
				}
				batch = append(batch, item)
				approx += itemWireApprox(item.TFCItem)
			}

			if len(batch) > 0 {
				blocks, err := s.pack(batch)
				if err != nil {
					return err
				}
				if len(blocks) > 0 {
					if err := s.emit(blocks[0]); err != nil {
						return err
					}
					if len(blocks) > 1 {
						pendingBlocks = append(pendingBlocks, blocks[1:]...)
					} else {
						s.endBatchLocked()
					}
				} else {
					s.endBatchLocked()
				}
				continue
			}

			s.endBatchLocked()
			// Queue empty: emit encrypted FixedBlockSize chaff unless Dormant.
			if !s.IsDormant() {
				blk := shapedBlock{data: s.packer.MakeChaffBlock(blockSize)}
				if err := s.emit(blk); err != nil {
					return err
				}
			}
		}
	}
}

func itemWireApprox(item TFCItem) int {
	if item.SubType == SubDualIP {
		return SubEntryHeaderLen + 2 + len(item.Data)
	}
	return SubEntryHeaderLen + len(item.Data)
}

// cryptoRandInt64 returns a uniform crypto-random integer in [minVal, maxVal].
func cryptoRandInt64(minVal, maxVal int64) int64 {
	if maxVal <= minVal {
		return minVal
	}
	span := uint64(maxVal - minVal + 1)
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return minVal
	}
	// Rejection-free unbiased fast path when span is small vs uint64 space;
	// modulo bias over 2^64 for spans <= 2^40 is < 2^-24.
	return minVal + int64(binary.BigEndian.Uint64(b[:])%span)
}

// cryptoRandDuration returns a uniform crypto-random duration in [minD, maxD].
func cryptoRandDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	return time.Duration(cryptoRandInt64(int64(minD), int64(maxD)))
}
