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
)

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
	PayloadBytes      atomic.Uint64
	ChaffBytes        atomic.Uint64
	ControlBytes      atomic.Uint64
	HeaderBytes       atomic.Uint64
	BlocksEmitted     atomic.Uint64
	ChaffBlocks       atomic.Uint64
	AggregatedItems   atomic.Uint64
	FragmentedPackets atomic.Uint64
}

// TFCStatsSnapshot is a point-in-time value copy of TFCStats.
type TFCStatsSnapshot struct {
	PayloadBytes      uint64 `json:"payload_bytes"`
	ChaffBytes        uint64 `json:"chaff_bytes"`
	ControlBytes      uint64 `json:"control_bytes"`
	HeaderBytes       uint64 `json:"header_bytes"`
	BlocksEmitted     uint64 `json:"blocks_emitted"`
	ChaffBlocks       uint64 `json:"chaff_blocks"`
	AggregatedItems   uint64 `json:"aggregated_items"`
	FragmentedPackets uint64 `json:"fragmented_packets"`
}

// Snapshot returns an atomic snapshot of TFCStats.
func (s *TFCStats) Snapshot() TFCStatsSnapshot {
	return TFCStatsSnapshot{
		PayloadBytes:      s.PayloadBytes.Load(),
		ChaffBytes:        s.ChaffBytes.Load(),
		ControlBytes:      s.ControlBytes.Load(),
		HeaderBytes:       s.HeaderBytes.Load(),
		BlocksEmitted:     s.BlocksEmitted.Load(),
		ChaffBlocks:       s.ChaffBlocks.Load(),
		AggregatedItems:   s.AggregatedItems.Load(),
		FragmentedPackets: s.FragmentedPackets.Load(),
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
	cfg   TFCConfig
	stats *TFCStats

	mu      sync.Mutex
	chaffPR *chacha20.Cipher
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
	return &TFCPacker{
		cfg:     cfg,
		stats:   stats,
		chaffPR: prng,
	}, nil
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
// stealth-bucket mode, or FixedBlockSize for tfc-cbr mode.
func (p *TFCPacker) SelectBucket(usedBytes int) int {
	if p.cfg.Profile == TFCProfileCBR {
		return p.cfg.FixedBlockSize
	}
	if p.cfg.Profile == TFCProfilePerf {
		return usedBytes
	}
	for _, b := range p.cfg.Buckets {
		if usedBytes <= b {
			return b
		}
	}
	return p.cfg.Buckets[len(p.cfg.Buckets)-1]
}

// RandomBucketSize picks a uniform crypto-random bucket size for WTF-PAD gap chaff.
func (p *TFCPacker) RandomBucketSize() int {
	if p.cfg.Profile == TFCProfileCBR {
		return p.cfg.FixedBlockSize
	}
	if len(p.cfg.Buckets) == 0 {
		return p.cfg.MaxBlock
	}
	idx := cryptoRandInt64(0, int64(len(p.cfg.Buckets)-1))
	return p.cfg.Buckets[idx]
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
	p.fillChaffLocked(blk)
	p.mu.Unlock()

	p.stats.ChaffBytes.Add(uint64(size))
	p.stats.BlocksEmitted.Add(1)
	p.stats.ChaffBlocks.Add(1)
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
	packCap := p.cfg.packCap()
	var blocks [][]byte
	work := make([]byte, packCap)
	pos := 0
	itemsInBuf := 0

	flush := func() {
		if pos == 0 {
			return
		}
		target := p.SelectBucket(pos)
		blk := make([]byte, target)
		copy(blk[:pos], work[:pos])
		if pos < target {
			p.mu.Lock()
			p.fillChaffLocked(blk[pos:target])
			p.mu.Unlock()
			p.stats.ChaffBytes.Add(uint64(target - pos))
		}
		p.stats.BlocksEmitted.Add(1)
		if itemsInBuf > 1 {
			p.stats.AggregatedItems.Add(uint64(itemsInBuf))
		}
		blocks = append(blocks, blk)
		pos = 0
		itemsInBuf = 0
	}

	packFragmentedIP := func(data []byte) {
		// If remaining space in current block is too tiny for a meaningful first
		// fragment, flush first so SubIPFragStart begins on a fresh block.
		if pos > 0 && packCap-pos < SubEntryHeaderLen+minFragSplitBytes {
			flush()
		}
		// Defensive guard: if data fits intact in the remaining space of the current
		// block (e.g. an oversized SubDualIP of length packCap-4 or packCap-3 after
		// dropping the 2B dedupID), emit SubIPComplete instead of an unterminated
		// SubIPFragStart.
		if SubEntryHeaderLen+len(data) <= packCap-pos {
			need := SubEntryHeaderLen + len(data)
			work[pos] = SubIPComplete
			binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(data)))
			copy(work[pos+3:pos+need], data)
			pos += need
			itemsInBuf++
			p.stats.PayloadBytes.Add(uint64(len(data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen)
			if pos == packCap {
				flush()
			}
			return
		}
		p.stats.FragmentedPackets.Add(1)
		for off := 0; off < len(data); {
			avail := packCap - pos - SubEntryHeaderLen
			if avail <= 0 {
				flush()
				avail = packCap - SubEntryHeaderLen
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
			if subType == SubIPFragEnd || off < len(data) || pos == packCap {
				flush()
			}
		}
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
			if need > packCap {
				return nil, fmt.Errorf("control payload length %d exceeds block capacity %d", len(item.Data), packCap-SubEntryHeaderLen)
			}
			if pos > 0 && pos+need > packCap {
				flush()
			}
			work[pos] = SubControl
			binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
			copy(work[pos+3:pos+need], item.Data)
			pos += need
			itemsInBuf++
			p.stats.ControlBytes.Add(uint64(len(item.Data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen)
			if pos == packCap {
				flush()
			}

		case SubDualIP:
			need := SubEntryHeaderLen + 2 + len(item.Data)
			if need > packCap {
				// Preserve strict block-size invariant if an oversized IP is marked dual.
				// If it fits intact as SubIPComplete without the 2B dedupID (lengths
				// packCap-4 or packCap-3), pack it intact (respecting stealth-bucket
				// flush-before-write) rather than fragmenting.
				ipNeed := SubEntryHeaderLen + len(item.Data)
				if ipNeed <= packCap {
					if pos+ipNeed <= packCap {
						work[pos] = SubIPComplete
						binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
						copy(work[pos+3:pos+ipNeed], item.Data)
						pos += ipNeed
						itemsInBuf++
						p.stats.PayloadBytes.Add(uint64(len(item.Data)))
						p.stats.HeaderBytes.Add(SubEntryHeaderLen)
						if pos == packCap {
							flush()
						}
						continue
					}
					if p.cfg.Profile == TFCProfileStealthBucket || packCap-pos < SubEntryHeaderLen+minFragSplitBytes {
						flush()
						work[pos] = SubIPComplete
						binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
						copy(work[pos+3:pos+ipNeed], item.Data)
						pos += ipNeed
						itemsInBuf++
						p.stats.PayloadBytes.Add(uint64(len(item.Data)))
						p.stats.HeaderBytes.Add(SubEntryHeaderLen)
						if pos == packCap {
							flush()
						}
						continue
					}
				}
				packFragmentedIP(item.Data)
				continue
			}
			if pos > 0 && pos+need > packCap {
				flush()
			}
			work[pos] = SubDualIP
			binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(2+len(item.Data)))
			binary.BigEndian.PutUint16(work[pos+3:pos+5], item.DedupID)
			copy(work[pos+5:pos+need], item.Data)
			pos += need
			itemsInBuf++
			p.stats.PayloadBytes.Add(uint64(len(item.Data)))
			p.stats.HeaderBytes.Add(SubEntryHeaderLen + 2)
			if pos == packCap {
				flush()
			}

		case SubIPComplete:
			need := SubEntryHeaderLen + len(item.Data)
			if pos+need <= packCap {
				work[pos] = SubIPComplete
				binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
				copy(work[pos+3:pos+need], item.Data)
				pos += need
				itemsInBuf++
				p.stats.PayloadBytes.Add(uint64(len(item.Data)))
				p.stats.HeaderBytes.Add(SubEntryHeaderLen)
				if pos == packCap {
					flush()
				}
			} else if need <= packCap && (p.cfg.Profile == TFCProfileStealthBucket || packCap-pos < SubEntryHeaderLen+minFragSplitBytes) {
				// In stealth-bucket mode (or when very little tail space remains in CBR),
				// flush the current block and emit the packet intact in a fresh block to
				// prevent unnecessary MTU-1380B fragmentation across blocks.
				flush()
				work[pos] = SubIPComplete
				binary.BigEndian.PutUint16(work[pos+1:pos+3], uint16(len(item.Data)))
				copy(work[pos+3:pos+need], item.Data)
				pos += need
				itemsInBuf++
				p.stats.PayloadBytes.Add(uint64(len(item.Data)))
				p.stats.HeaderBytes.Add(SubEntryHeaderLen)
				if pos == packCap {
					flush()
				}
			} else {
				// True AGGFRAG cross-block fragmentation.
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

func (s *TFCShaper) discardQueued() {
	for {
		select {
		case item := <-s.inCh:
			item.release()
		default:
			return
		}
	}
}

// TFCShaper runs an asynchronous per-lane TFC shaping loop supporting all 3
// profiles ("perf", "stealth-bucket", "tfc-cbr"), active-burst WTF-PAD adaptive
// gap chaff (suppressed when Dormant), and slow-stepping piecewise-constant CBR.
type TFCShaper struct {
	cfg    TFCConfig
	packer *TFCPacker
	emit   func(shapedBlock) error
	inCh   chan queuedItem

	dormant             atomic.Bool
	currentCBRRate      atomic.Int64
	cbrStepCount        atomic.Uint64
	enqueuedDemandBytes atomic.Uint64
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
		cfg:    cfg,
		packer: packer,
		emit:   emit,
		inCh:   make(chan queuedItem, cfg.QueueCap),
	}
	if cfg.Profile == TFCProfileCBR {
		s.currentCBRRate.Store(int64(cfg.CBRRatesBytesPerSec[cfg.CBRInitialRateIndex]))
	}
	return s, nil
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

// Enqueue attempts a non-blocking enqueue of item into the shaper queue.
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

// EnqueueBlocking enqueues item or returns ctx.Err() if canceled while waiting.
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
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item := <-s.inCh:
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
}

func (s *TFCShaper) runStealthBucket(ctx context.Context) error {
	packCap := s.cfg.Buckets[len(s.cfg.Buckets)-1]
	var gapTimer *time.Timer
	var gapCh <-chan time.Time
	pendingGap := 0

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
	defer func() {
		if carry != nil {
			carry.release()
		}
	}()
	for {
		var first queuedItem
		if carry != nil {
			first, carry = *carry, nil
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()

			case <-gapCh:
				if len(s.inCh) > 0 {
					// Real traffic is already queued; skip gap chaff and yield immediately.
					stopGap()
					continue
				}
				if s.IsDormant() || s.cfg.DisableGapChaff || pendingGap <= 0 {
					stopGap()
					continue
				}
				blk := shapedBlock{data: s.packer.MakeChaffBlock(s.packer.RandomBucketSize())}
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
			case first = <-s.inCh:
			}
		}
		// Real traffic arriving supersedes any pending gap chaff.
		stopGap()

		batch := []queuedItem{first}
		approx := itemWireApprox(first.TFCItem)
		hasControl := first.SubType == SubControl
		isImmediate := first.Immediate || hasControl

		if isImmediate {
			// Zero-wait immediate flush for handshake/coherent/express/control traffic:
			// non-blockingly drain any items ALREADY queued (e.g. 2-seg ClientHello or
			// multi-packet ServerHello+Cert) up to packCap, then PackBatch & emit now.
		immediateDrain:
			for approx < packCap {
				select {
				case next := <-s.inCh:
					if !first.sameBatch(next) {
						carry = new(next)
						break immediateDrain
					}
					batch = append(batch, next)
					approx += itemWireApprox(next.TFCItem)
					if next.SubType == SubControl {
						hasControl = true
					}
				default:
					break immediateDrain
				}
			}
		} else if approx < packCap && s.cfg.AggWindow > 0 {
			// Short aggregation window (default 3ms) for bulk non-immediate traffic until block fills.
			stopAgg()
			aggTimer.Reset(s.cfg.AggWindow)
		aggLoop:
			for approx < packCap {
				select {
				case <-ctx.Done():
					stopAgg()
					for _, item := range batch {
						item.release()
					}
					return ctx.Err()
				case <-aggTimer.C:
					break aggLoop
				case next := <-s.inCh:
					if !first.sameBatch(next) {
						carry = new(next)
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
			return err
		}
		for _, blk := range blocks {
			if err := s.emit(blk); err != nil {
				return err
			}
		}

		// Active-burst WTF-PAD adaptive gap chaff: schedule 1-3 random bucket chaff
		// blocks 15-120ms after a data burst turnaround (strictly disabled when Dormant).
		if !s.IsDormant() && !s.cfg.DisableGapChaff && !hasControl && carry == nil && len(s.inCh) == 0 {
			pendingGap = int(cryptoRandInt64(int64(s.cfg.GapChaffMinBlocks), int64(s.cfg.GapChaffMaxBlocks)))
			if pendingGap > 0 {
				armGap(cryptoRandDuration(s.cfg.GapChaffMinDelay, s.cfg.GapChaffMaxDelay))
			}
		}
	}
}

func (s *TFCShaper) runCBR(ctx context.Context) error {
	rates := s.cfg.CBRRatesBytesPerSec
	rateIdx := s.cfg.CBRInitialRateIndex
	currentRate := rates[rateIdx]
	s.currentCBRRate.Store(int64(currentRate))

	blockSize := s.cfg.FixedBlockSize
	calcInterval := func(rateBps int) time.Duration {
		d := time.Duration(float64(blockSize) / float64(rateBps) * float64(time.Second))
		if d < 200*time.Microsecond {
			d = 200 * time.Microsecond
		}
		return d
	}

	ticker := time.NewTicker(calcInterval(currentRate))
	defer ticker.Stop()

	windowStart := time.Now()
	nextStepAt := windowStart.Add(cryptoRandDuration(s.cfg.CBRStepIntervalMin, s.cfg.CBRStepIntervalMax))
	s.enqueuedDemandBytes.Store(0)
	var pendingBlocks []shapedBlock
	var carry *queuedItem
	defer func() {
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
			// Slow-stepping piecewise-constant rate evaluation (ONLY every 15-30s by default).
			if !now.Before(nextStepAt) {
				elapsedSec := now.Sub(windowStart).Seconds()
				demandBytes := s.enqueuedDemandBytes.Swap(0)
				if elapsedSec > 0 && len(rates) > 1 {
					observedBps := float64(demandBytes) / elapsedSec
					newIdx := rateIdx
					if (observedBps > 0.75*float64(currentRate) || len(s.inCh) >= 4 || len(pendingBlocks) >= 4) && rateIdx+1 < len(rates) {
						newIdx = rateIdx + 1
					} else if observedBps < 0.25*float64(currentRate) && len(s.inCh) == 0 && carry == nil && len(pendingBlocks) == 0 && rateIdx > 0 {
						newIdx = rateIdx - 1
					}
					if newIdx != rateIdx {
						rateIdx = newIdx
						currentRate = rates[rateIdx]
						s.currentCBRRate.Store(int64(currentRate))
						s.cbrStepCount.Add(1)
						ticker.Reset(calcInterval(currentRate))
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
				continue
			}

			// Drain queued items non-blockingly up to one FixedBlockSize budget.
			var batch []queuedItem
			approx := 0
			if carry != nil {
				batch = append(batch, *carry)
				approx = itemWireApprox(carry.TFCItem)
				carry = nil
			}
		drainLoop:
			for approx < blockSize {
				select {
				case item := <-s.inCh:
					if len(batch) > 0 && !batch[0].sameBatch(item) {
						carry = new(item)
						break drainLoop
					}
					batch = append(batch, item)
					approx += itemWireApprox(item.TFCItem)
				default:
					break drainLoop
				}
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
					}
				}
				continue
			}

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
