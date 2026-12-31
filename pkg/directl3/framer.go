package directl3

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	// Application-layer control message opcodes carried inside TFC SubControl (0x05)
	// entries. health.go defines CtrlPing (0x04) and CtrlPong (0x05).
	CtrlLaneInit  uint8 = 0x01 // [0x01][laneID:1B][totalLanes:1B][sessionID:8B][peerIDLen:1B][peerID][tokenHMAC:32B]
	CtrlKeepalive uint8 = 0x02 // [0x02][unixMilli:8B]
	CtrlDrain     uint8 = 0x03 // [0x03][laneID:1B]
	CtrlDormant   uint8 = 0x06 // [0x06][dormantFlag:1B][modeLen:1B][mode...]
	CtrlPathState uint8 = 0x07 // [0x07][flags:1B][pathID:1B][value:4B]

	// DirectL3 v1.3 Phase 2 negotiated control message opcodes (0x0A..0x0B are
	// reserved for Phase 3 FlowSeq CtrlFlowOpen/CtrlFlowClose).
	CtrlFeatures      uint8 = 0x08 // [0x08][version:1B][kind:1B][featureBits:4B][maxReorderPkts:2B][maxReorderBytes:4B] = 13B
	CtrlPathTelemetry uint8 = 0x09 // [0x09][pathID:1B][gen:4B][seq:4B][winMs:2B][flags:2B][retransPm:2B][delivKbps:4B][goodputKbps:4B][qP95Ms:2B][stalled:1B][healthyBulk:1B] = 28B
	CtrlPathProbeReq  uint8 = 0x0C // [0x0C][probeID:4B][pathID:1B][dir:1B][targetBytes:4B][chunkSize:2B] = 13B
	CtrlPathProbeData uint8 = 0x0D // [0x0D][probeID:4B][pathID:1B][seq:2B][flags:1B][reserved:1B][data...] = 10+len(data) B
	CtrlPathProbeRes  uint8 = 0x0E // [0x0E][probeID:4B][pathID:1B][status:1B][bytesRecv:4B][elapsedMs:4B][retransPm:2B][delivKbps:4B][minRTTUs:4B] = 25B
	CtrlLaneAdvisory  uint8 = 0x0F // [0x0F][pathID:1B][laneID:1B][reason:1B][retransPm:2B][delivKbps:4B] = 10B

	// Negotiated v1.3 capability bits carried in CtrlFeatures.FeatureBits.
	FeatureFlowSeq uint32 = 1 << iota
	FeatureDual32
	FeaturePathTelemetry
	FeatureCapacityProbe
	FeatureLaneAdvisory

	// CtrlFeatures protocol version and message kinds.
	FeaturesVersionV1 uint8 = 1
	FeaturesOffer     uint8 = 1
	FeaturesAck       uint8 = 2

	// CtrlPathTelemetry flags.
	TelemetryFlagAppLimited   uint16 = 1 << 0
	TelemetryFlagSoftDegraded uint16 = 1 << 1

	// CtrlPathProbeReq directions, data flags, result status, and payload caps.
	ProbeDirDownlink uint8 = 1
	ProbeDirUplink   uint8 = 2

	ProbeDataFinal uint8 = 1 << 0

	ProbeStatusOK       uint8 = 0
	ProbeStatusRejected uint8 = 1
	ProbeStatusTimeout  uint8 = 2

	MaxProbeChunkSize           = 1024      // Keeps every CtrlPathProbeData block comfortably <= 1344B/1424B TFC cap
	MaxProbeTargetBytes         = 64 * 1024 // 64 KiB maximum capacity probe budget per B1.4
	DefaultProbeFirstRoundBytes = 16 * 1024

	// CtrlLaneAdvisory reasons.
	AdvisoryHighLoss    uint8 = 1
	AdvisoryWriteStall  uint8 = 2
	AdvisoryLowDelivery uint8 = 3

	// Fixed wire lengths for Phase 2 control frames.
	CtrlFeaturesWireLen        = 13
	CtrlPathTelemetryWireLen   = 28
	CtrlPathProbeReqWireLen    = 13
	CtrlPathProbeDataHeaderLen = 10
	CtrlPathProbeResWireLen    = 25
	CtrlLaneAdvisoryWireLen    = 10

	// CtrlLaneInitMACLabel domain-separates the per-lane CtrlLaneInit HMAC.
	CtrlLaneInitMACLabel = "directl3-ctrl-lane-init-v1"

	// Shared block/packet ceilings referenced by TFC and transports.
	MaxSingleChunkPayload = 15800
	MaxPayloadSize        = 65535

	defaultReplayCacheTTL        = 120 * time.Second
	defaultReplayCacheMaxEntries = 65536
)

// TransportConn is the decoupled block-oriented encrypted connection contract
// implemented by every DirectL3 v1 transport (matches transport.FrameConn).
//
// In "reality-std" and "lowentropy" modes, ReadBlock/WriteBlock carry TFC-packed
// application blocks. In pure RFC 9484 "connect-ip" mode, ReadBlock/WriteBlock
// carry strictly unmodified complete IPv4/IPv6 packets with zero private framing.
type TransportConn interface {
	ReadBlock() ([]byte, error)
	WriteBlock(block []byte) (int, error)

	PeerID() string
	TransportName() string

	RemoteAddr() net.Addr
	LocalAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	Close() error

	RawConn() net.Conn
	TLSState() (tls.ConnectionState, bool)
}

// TransportClient dials an EntryConfig and returns an authenticated TransportConn.
type TransportClient interface {
	Name() string
	Dial(ctx context.Context, entry EntryConfig) (TransportConn, error)
	Close() error
}

// TransportServer upgrades an accepted TCP connection into an authenticated TransportConn.
type TransportServer interface {
	Name() string
	Handshake(ctx context.Context, rawConn net.Conn) (TransportConn, error)
	Close() error
}

// FallbackMetricsProvider is optionally implemented by a TransportServer (such as
// reality-std) to expose Two-Phase FallbackGuard metrics to Engine.Snapshot().
type FallbackMetricsProvider interface {
	FallbackMetricsSnapshot() FallbackMetricsSnapshot
}

// CtrlLaneInitMsg is the authenticated lane-binding control frame sent over the
// already-encrypted transport stream in non-connect-ip modes.
type CtrlLaneInitMsg struct {
	PeerID     string
	TokenHMAC  [32]byte
	LaneID     uint8
	TotalLanes uint8
	SessionID  uint64
}

// ComputeLaneInitMAC computes the HMAC-SHA256 binding a lane-init control message
// to the peer's secret token, peerID, lane topology, and sessionID.
func ComputeLaneInitMAC(token [32]byte, peerID string, laneID, totalLanes uint8, sessionID uint64) [32]byte {
	var meta [10]byte
	meta[0] = laneID
	meta[1] = totalLanes
	binary.BigEndian.PutUint64(meta[2:10], sessionID)
	return ComputePeerAuthMAC(token, CtrlLaneInitMACLabel, []byte(peerID), meta[:])
}

// VerifyLaneInitMAC verifies CtrlLaneInitMsg.TokenHMAC against peerStore in constant time.
func VerifyLaneInitMAC(store *PeerStore, msg CtrlLaneInitMsg) (PeerRecord, bool) {
	if store == nil {
		return PeerRecord{}, false
	}
	var meta [10]byte
	meta[0] = msg.LaneID
	meta[1] = msg.TotalLanes
	binary.BigEndian.PutUint64(meta[2:10], msg.SessionID)
	return store.VerifyAuthMAC(msg.PeerID, msg.TokenHMAC[:], CtrlLaneInitMACLabel, []byte(msg.PeerID), meta[:])
}

// EncodeCtrlLaneInit serializes a CtrlLaneInitMsg control payload.
func EncodeCtrlLaneInit(msg CtrlLaneInitMsg) ([]byte, error) {
	if len(msg.PeerID) == 0 || len(msg.PeerID) > 64 {
		return nil, fmt.Errorf("invalid CtrlLaneInit peer_id length %d", len(msg.PeerID))
	}
	out := make([]byte, 12+len(msg.PeerID)+32)
	out[0] = CtrlLaneInit
	out[1] = msg.LaneID
	out[2] = msg.TotalLanes
	binary.BigEndian.PutUint64(out[3:11], msg.SessionID)
	out[11] = byte(len(msg.PeerID))
	copy(out[12:12+len(msg.PeerID)], msg.PeerID)
	copy(out[12+len(msg.PeerID):], msg.TokenHMAC[:])
	return out, nil
}

// DecodeCtrlLaneInit parses a CtrlLaneInitMsg control payload.
func DecodeCtrlLaneInit(p []byte) (CtrlLaneInitMsg, error) {
	var msg CtrlLaneInitMsg
	if len(p) < 12+1+32 || p[0] != CtrlLaneInit {
		return msg, errors.New("invalid CtrlLaneInit payload")
	}
	msg.LaneID = p[1]
	msg.TotalLanes = p[2]
	msg.SessionID = binary.BigEndian.Uint64(p[3:11])
	idLen := int(p[11])
	if idLen == 0 || idLen > 64 || 12+idLen+32 != len(p) {
		return CtrlLaneInitMsg{}, errors.New("invalid CtrlLaneInit peer_id length")
	}
	msg.PeerID = string(p[12 : 12+idLen])
	copy(msg.TokenHMAC[:], p[12+idLen:])
	return msg, nil
}

// EncodeCtrlKeepalive encodes a CtrlKeepalive control payload.
func EncodeCtrlKeepalive(unixMilli int64) []byte {
	var b [9]byte
	b[0] = CtrlKeepalive
	binary.BigEndian.PutUint64(b[1:9], uint64(unixMilli))
	return b[:]
}

// DecodeCtrlKeepalive parses a CtrlKeepalive control payload.
func DecodeCtrlKeepalive(p []byte) (int64, error) {
	if len(p) != 9 || p[0] != CtrlKeepalive {
		return 0, errors.New("invalid CtrlKeepalive payload")
	}
	return int64(binary.BigEndian.Uint64(p[1:9])), nil
}

// EncodeCtrlDrain encodes a graceful Make-Before-Break CtrlDrain control payload.
func EncodeCtrlDrain(laneID uint8) []byte {
	return []byte{CtrlDrain, laneID}
}

// DecodeCtrlDrain parses a CtrlDrain control payload.
func DecodeCtrlDrain(p []byte) (uint8, error) {
	if len(p) != 2 || p[0] != CtrlDrain {
		return 0, errors.New("invalid CtrlDrain payload")
	}
	return p[1], nil
}

// EncodeCtrlDormant encodes a dormant-state synchronization notification so the
// remote peer aligns Lane 0 keepalive cadence and suppresses chaff during sleep.
func EncodeCtrlDormant(dormant bool, mode string) []byte {
	if len(mode) > 64 {
		mode = mode[:64]
	}
	out := make([]byte, 3+len(mode))
	out[0] = CtrlDormant
	if dormant {
		out[1] = 1
	}
	out[2] = byte(len(mode))
	copy(out[3:], mode)
	return out
}

// DecodeCtrlDormant parses a CtrlDormant control payload.
func DecodeCtrlDormant(p []byte) (dormant bool, mode string, err error) {
	if len(p) < 3 || p[0] != CtrlDormant {
		return false, "", errors.New("invalid CtrlDormant payload")
	}
	mLen := int(p[2])
	if 3+mLen != len(p) {
		return false, "", errors.New("invalid CtrlDormant length")
	}
	return p[1] != 0, string(p[3:]), nil
}

// blockContainsDataSubEntry reports whether a packed TFC outer block carries at
// least one real IP payload sub-entry (as opposed to pure chaff or pure control).
func blockContainsDataSubEntry(block []byte) bool {
	pos := 0
	for pos < len(block) {
		subType := block[pos]
		if subType == SubChaffEnd {
			return false
		}
		if pos+SubEntryHeaderLen > len(block) {
			return false
		}
		subLen := int(binary.BigEndian.Uint16(block[pos+1 : pos+3]))
		pos += SubEntryHeaderLen
		if pos+subLen > len(block) {
			return false
		}
		switch subType {
		case SubIPComplete, SubDualIP, SubIPFragStart, SubIPFragCont, SubIPFragEnd:
			return true
		}
		pos += subLen
	}
	return false
}

// inspectBlockFragState inspects a packed TFC outer block's AGGFRAG fragment
// boundaries so callers can pin a multi-block fragment chain onto a single
// laneConn across MBB rolls and discard orphaned trailing fragments on error.
//   - startsCont: true if the first non-control sub-entry is SubIPFragCont or SubIPFragEnd.
//   - endsOpen:   true if the block leaves a fragment chain open at its end
//     (saw SubIPFragStart or SubIPFragCont without a subsequent SubIPFragEnd).
func inspectBlockFragState(block []byte) (startsCont bool, endsOpen bool) {
	pos := 0
	sawNonControl := false
	for pos < len(block) {
		subType := block[pos]
		if subType == SubChaffEnd {
			break
		}
		if pos+SubEntryHeaderLen > len(block) {
			break
		}
		subLen := int(binary.BigEndian.Uint16(block[pos+1 : pos+3]))
		pos += SubEntryHeaderLen
		if pos+subLen > len(block) {
			break
		}
		if !sawNonControl && subType != SubControl {
			sawNonControl = true
			if subType == SubIPFragCont || subType == SubIPFragEnd {
				startsCont = true
			}
		}
		switch subType {
		case SubIPFragStart, SubIPFragCont:
			endsOpen = true
		case SubIPFragEnd:
			endsOpen = false
		}
		pos += subLen
	}
	return startsCont, endsOpen
}

// ReplayCache prevents handshake token reuse within ttl with bounded memory.
type ReplayCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxSize int
	entries map[[32]byte]time.Time
	order   [][32]byte
	head    int
}

// NewReplayCache constructs a bounded TTL replay cache.
func NewReplayCache(ttl time.Duration, maxSize int) *ReplayCache {
	if ttl <= 0 {
		ttl = defaultReplayCacheTTL
	}
	if maxSize <= 0 {
		maxSize = defaultReplayCacheMaxEntries
	}
	return &ReplayCache{
		ttl:     ttl,
		maxSize: maxSize,
		entries: make(map[[32]byte]time.Time, 1024),
		order:   make([][32]byte, 0, 1024),
	}
}

// CheckAndAdd returns true if token was already seen within ttl.
// Otherwise it records token and returns false.
func (r *ReplayCache) CheckAndAdd(token [32]byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.pruneLocked(now)

	if exp, exists := r.entries[token]; exists && now.Before(exp) {
		return true
	}

	if len(r.entries) >= r.maxSize && r.head < len(r.order) {
		oldest := r.order[r.head]
		r.head++
		delete(r.entries, oldest)
	}

	r.entries[token] = now.Add(r.ttl)
	r.order = append(r.order, token)
	return false
}

func (r *ReplayCache) pruneLocked(now time.Time) {
	for r.head < len(r.order) {
		k := r.order[r.head]
		exp, ok := r.entries[k]
		if !ok {
			r.head++
			continue
		}
		if now.Before(exp) {
			break
		}
		delete(r.entries, k)
		r.head++
	}
	if r.head > 4096 && r.head*2 >= len(r.order) {
		rem := copy(r.order, r.order[r.head:])
		r.order = r.order[:rem]
		r.head = 0
	}
}

const (
	PathCAP    uint8 = 0x04
	PathCAPAck uint8 = 0x06
	PathSet    uint8 = 0x01
	PathAck    uint8 = 0x02
)

type CtrlPathStateMsg struct {
	Flags, PathID uint8
	Value         uint32
}

func (m CtrlPathStateMsg) valid(fromClient bool) bool {
	if m.PathID > 4 {
		return false
	}
	switch m.Flags {
	case PathCAP:
		return fromClient && m.PathID == 0
	case PathCAPAck:
		return !fromClient
	case PathSet, PathAck:
		return (m.Flags == PathSet) == fromClient && m.PathID != 0 && m.Value != 0
	}
	return false
}

var errInvalidPathFrame = errors.New("invalid CtrlPathState")

func EncodeCtrlPathState(m CtrlPathStateMsg) ([]byte, error) {
	if !m.valid(m.Flags == PathCAP || m.Flags == PathSet) {
		return nil, errInvalidPathFrame
	}
	return binary.BigEndian.AppendUint32([]byte{CtrlPathState, m.Flags, m.PathID}, m.Value), nil
}
func DecodeCtrlPathState(p []byte, fromClient bool) (CtrlPathStateMsg, error) {
	if len(p) != 7 || p[0] != CtrlPathState {
		return CtrlPathStateMsg{}, errInvalidPathFrame
	}
	m := CtrlPathStateMsg{p[1], p[2], binary.BigEndian.Uint32(p[3:])}
	if !m.valid(fromClient) {
		return CtrlPathStateMsg{}, errInvalidPathFrame
	}
	return m, nil
}

// CtrlFeaturesMsg negotiates DirectL3 v1.3 capabilities after lane verification
// without modifying v1.2 PathCAP/PathSet frames. Wire length: 13 bytes.
type CtrlFeaturesMsg struct {
	Version           uint8
	Kind              uint8
	FeatureBits       uint32
	MaxReorderPackets uint16
	MaxReorderBytes   uint32
}

var (
	errInvalidCtrlFeatures      = errors.New("invalid CtrlFeatures")
	errInvalidCtrlPathTelemetry = errors.New("invalid CtrlPathTelemetry")
	errInvalidCtrlPathProbeReq  = errors.New("invalid CtrlPathProbeReq")
	errInvalidCtrlPathProbeData = errors.New("invalid CtrlPathProbeData")
	errInvalidCtrlPathProbeRes  = errors.New("invalid CtrlPathProbeRes")
	errInvalidCtrlLaneAdvisory  = errors.New("invalid CtrlLaneAdvisory")
)

func (m CtrlFeaturesMsg) valid() bool {
	return m.Version == FeaturesVersionV1 && (m.Kind == FeaturesOffer || m.Kind == FeaturesAck)
}

// EncodeCtrlFeatures encodes a 13-byte CtrlFeatures (0x08) control payload.
func EncodeCtrlFeatures(msg CtrlFeaturesMsg) ([]byte, error) {
	if !msg.valid() {
		return nil, errInvalidCtrlFeatures
	}
	var out [CtrlFeaturesWireLen]byte
	out[0] = CtrlFeatures
	out[1] = msg.Version
	out[2] = msg.Kind
	binary.BigEndian.PutUint32(out[3:7], msg.FeatureBits)
	binary.BigEndian.PutUint16(out[7:9], msg.MaxReorderPackets)
	binary.BigEndian.PutUint32(out[9:13], msg.MaxReorderBytes)
	return out[:], nil
}

// DecodeCtrlFeatures strictly decodes a 13-byte CtrlFeatures (0x08) payload.
func DecodeCtrlFeatures(p []byte) (CtrlFeaturesMsg, error) {
	if len(p) != CtrlFeaturesWireLen || p[0] != CtrlFeatures {
		return CtrlFeaturesMsg{}, errInvalidCtrlFeatures
	}
	msg := CtrlFeaturesMsg{
		Version:           p[1],
		Kind:              p[2],
		FeatureBits:       binary.BigEndian.Uint32(p[3:7]),
		MaxReorderPackets: binary.BigEndian.Uint16(p[7:9]),
		MaxReorderBytes:   binary.BigEndian.Uint32(p[9:13]),
	}
	if !msg.valid() {
		return CtrlFeaturesMsg{}, errInvalidCtrlFeatures
	}
	return msg, nil
}

// CtrlPathTelemetryMsg reports per-path aggregated egress transport quality
// from Exit to Client (resolving the downlink blind spot). Wire length: 28 bytes.
type CtrlPathTelemetryMsg struct {
	PathID          uint8
	Generation      uint32
	SampleSeq       uint32
	WindowMs        uint16
	Flags           uint16
	RetransPermille uint16
	DeliveryKbps    uint32
	GoodputKbps     uint32
	QueueP95Ms      uint16
	StalledLanes    uint8
	HealthyBulk     uint8
}

func (m CtrlPathTelemetryMsg) valid() bool {
	if m.PathID < 1 || m.PathID > MaxPathsV13 {
		return false
	}
	if m.RetransPermille > 1000 {
		return false
	}
	if m.StalledLanes > MaxLanesPerPath || m.HealthyBulk > MaxLanesPerPath-1 {
		return false
	}
	return true
}

// EncodeCtrlPathTelemetry encodes a 28-byte CtrlPathTelemetry (0x09) payload.
func EncodeCtrlPathTelemetry(msg CtrlPathTelemetryMsg) ([]byte, error) {
	if !msg.valid() {
		return nil, errInvalidCtrlPathTelemetry
	}
	var out [CtrlPathTelemetryWireLen]byte
	out[0] = CtrlPathTelemetry
	out[1] = msg.PathID
	binary.BigEndian.PutUint32(out[2:6], msg.Generation)
	binary.BigEndian.PutUint32(out[6:10], msg.SampleSeq)
	binary.BigEndian.PutUint16(out[10:12], msg.WindowMs)
	binary.BigEndian.PutUint16(out[12:14], msg.Flags)
	binary.BigEndian.PutUint16(out[14:16], msg.RetransPermille)
	binary.BigEndian.PutUint32(out[16:20], msg.DeliveryKbps)
	binary.BigEndian.PutUint32(out[20:24], msg.GoodputKbps)
	binary.BigEndian.PutUint16(out[24:26], msg.QueueP95Ms)
	out[26] = msg.StalledLanes
	out[27] = msg.HealthyBulk
	return out[:], nil
}

// DecodeCtrlPathTelemetry strictly decodes a 28-byte CtrlPathTelemetry (0x09) payload.
func DecodeCtrlPathTelemetry(p []byte) (CtrlPathTelemetryMsg, error) {
	if len(p) != CtrlPathTelemetryWireLen || p[0] != CtrlPathTelemetry {
		return CtrlPathTelemetryMsg{}, errInvalidCtrlPathTelemetry
	}
	msg := CtrlPathTelemetryMsg{
		PathID:          p[1],
		Generation:      binary.BigEndian.Uint32(p[2:6]),
		SampleSeq:       binary.BigEndian.Uint32(p[6:10]),
		WindowMs:        binary.BigEndian.Uint16(p[10:12]),
		Flags:           binary.BigEndian.Uint16(p[12:14]),
		RetransPermille: binary.BigEndian.Uint16(p[14:16]),
		DeliveryKbps:    binary.BigEndian.Uint32(p[16:20]),
		GoodputKbps:     binary.BigEndian.Uint32(p[20:24]),
		QueueP95Ms:      binary.BigEndian.Uint16(p[24:26]),
		StalledLanes:    p[26],
		HealthyBulk:     p[27],
	}
	if !msg.valid() {
		return CtrlPathTelemetryMsg{}, errInvalidCtrlPathTelemetry
	}
	return msg, nil
}

// CtrlPathProbeReqMsg requests a bounded, control-plane-only bidirectional
// capacity probe on a candidate path (never injected into TUN). Wire length: 13 bytes.
type CtrlPathProbeReqMsg struct {
	ProbeID     uint32
	PathID      uint8
	Direction   uint8
	TargetBytes uint32
	ChunkSize   uint16
}

func (m CtrlPathProbeReqMsg) validCommon() bool {
	if m.ProbeID == 0 || m.PathID < 1 || m.PathID > MaxPathsV13 {
		return false
	}
	if m.Direction != ProbeDirDownlink && m.Direction != ProbeDirUplink {
		return false
	}
	if m.TargetBytes == 0 || m.TargetBytes > MaxProbeTargetBytes {
		return false
	}
	return true
}

// EncodeCtrlPathProbeReq encodes a 13-byte CtrlPathProbeReq (0x0C) payload.
// ChunkSize is clamped to MaxProbeChunkSize (1024 B) so every CtrlPathProbeData
// frame fits comfortably inside a single 1344 B or 1424 B TFC block (0 defaults
// to MaxProbeChunkSize).
func EncodeCtrlPathProbeReq(msg CtrlPathProbeReqMsg) ([]byte, error) {
	if !msg.validCommon() {
		return nil, errInvalidCtrlPathProbeReq
	}
	chunkSize := msg.ChunkSize
	if chunkSize == 0 || chunkSize > MaxProbeChunkSize {
		chunkSize = MaxProbeChunkSize
	}
	var out [CtrlPathProbeReqWireLen]byte
	out[0] = CtrlPathProbeReq
	binary.BigEndian.PutUint32(out[1:5], msg.ProbeID)
	out[5] = msg.PathID
	out[6] = msg.Direction
	binary.BigEndian.PutUint32(out[7:11], msg.TargetBytes)
	binary.BigEndian.PutUint16(out[11:13], chunkSize)
	return out[:], nil
}

// DecodeCtrlPathProbeReq strictly decodes a 13-byte CtrlPathProbeReq (0x0C) payload.
func DecodeCtrlPathProbeReq(p []byte) (CtrlPathProbeReqMsg, error) {
	if len(p) != CtrlPathProbeReqWireLen || p[0] != CtrlPathProbeReq {
		return CtrlPathProbeReqMsg{}, errInvalidCtrlPathProbeReq
	}
	msg := CtrlPathProbeReqMsg{
		ProbeID:     binary.BigEndian.Uint32(p[1:5]),
		PathID:      p[5],
		Direction:   p[6],
		TargetBytes: binary.BigEndian.Uint32(p[7:11]),
		ChunkSize:   binary.BigEndian.Uint16(p[11:13]),
	}
	if !msg.validCommon() || msg.ChunkSize == 0 || msg.ChunkSize > MaxProbeChunkSize {
		return CtrlPathProbeReqMsg{}, errInvalidCtrlPathProbeReq
	}
	return msg, nil
}

// CtrlPathProbeDataMsg carries one bounded chunk (<= 1024 B) of control-plane
// capacity probe payload. Wire length: 10 + len(Data) bytes.
type CtrlPathProbeDataMsg struct {
	ProbeID uint32
	PathID  uint8
	Seq     uint16
	Flags   uint8
	Data    []byte
}

func (m CtrlPathProbeDataMsg) valid() bool {
	if m.ProbeID == 0 || m.PathID < 1 || m.PathID > MaxPathsV13 {
		return false
	}
	if len(m.Data) > MaxProbeChunkSize {
		return false
	}
	return true
}

// EncodeCtrlPathProbeData encodes a CtrlPathProbeData (0x0D) payload
// (10-byte header + len(Data), with len(Data) <= 1024).
func EncodeCtrlPathProbeData(msg CtrlPathProbeDataMsg) ([]byte, error) {
	if !msg.valid() {
		return nil, errInvalidCtrlPathProbeData
	}
	out := make([]byte, CtrlPathProbeDataHeaderLen+len(msg.Data))
	out[0] = CtrlPathProbeData
	binary.BigEndian.PutUint32(out[1:5], msg.ProbeID)
	out[5] = msg.PathID
	binary.BigEndian.PutUint16(out[6:8], msg.Seq)
	out[8] = msg.Flags
	out[9] = 0 // reserved
	copy(out[CtrlPathProbeDataHeaderLen:], msg.Data)
	return out, nil
}

// DecodeCtrlPathProbeData strictly decodes a CtrlPathProbeData (0x0D) payload.
func DecodeCtrlPathProbeData(p []byte) (CtrlPathProbeDataMsg, error) {
	if len(p) < CtrlPathProbeDataHeaderLen || len(p) > CtrlPathProbeDataHeaderLen+MaxProbeChunkSize || p[0] != CtrlPathProbeData || p[9] != 0 {
		return CtrlPathProbeDataMsg{}, errInvalidCtrlPathProbeData
	}
	msg := CtrlPathProbeDataMsg{
		ProbeID: binary.BigEndian.Uint32(p[1:5]),
		PathID:  p[5],
		Seq:     binary.BigEndian.Uint16(p[6:8]),
		Flags:   p[8],
	}
	if !msg.valid() {
		return CtrlPathProbeDataMsg{}, errInvalidCtrlPathProbeData
	}
	if dataLen := len(p) - CtrlPathProbeDataHeaderLen; dataLen > 0 {
		msg.Data = make([]byte, dataLen)
		copy(msg.Data, p[CtrlPathProbeDataHeaderLen:])
	}
	return msg, nil
}

// CtrlPathProbeResMsg summarizes a completed, rejected, or timed-out capacity
// probe. Wire length: 25 bytes (1B opcode + 24B body).
type CtrlPathProbeResMsg struct {
	ProbeID         uint32
	PathID          uint8
	Status          uint8
	BytesReceived   uint32
	ElapsedMs       uint32
	RetransPermille uint16
	DeliveryKbps    uint32
	MinRTTUs        uint32
}

func (m CtrlPathProbeResMsg) valid() bool {
	if m.ProbeID == 0 || m.PathID < 1 || m.PathID > MaxPathsV13 {
		return false
	}
	switch m.Status {
	case ProbeStatusOK, ProbeStatusRejected, ProbeStatusTimeout:
	default:
		return false
	}
	if m.RetransPermille > 1000 {
		return false
	}
	return true
}

// EncodeCtrlPathProbeRes encodes a 25-byte CtrlPathProbeRes (0x0E) payload.
func EncodeCtrlPathProbeRes(msg CtrlPathProbeResMsg) ([]byte, error) {
	if !msg.valid() {
		return nil, errInvalidCtrlPathProbeRes
	}
	var out [CtrlPathProbeResWireLen]byte
	out[0] = CtrlPathProbeRes
	binary.BigEndian.PutUint32(out[1:5], msg.ProbeID)
	out[5] = msg.PathID
	out[6] = msg.Status
	binary.BigEndian.PutUint32(out[7:11], msg.BytesReceived)
	binary.BigEndian.PutUint32(out[11:15], msg.ElapsedMs)
	binary.BigEndian.PutUint16(out[15:17], msg.RetransPermille)
	binary.BigEndian.PutUint32(out[17:21], msg.DeliveryKbps)
	binary.BigEndian.PutUint32(out[21:25], msg.MinRTTUs)
	return out[:], nil
}

// DecodeCtrlPathProbeRes strictly decodes a 25-byte CtrlPathProbeRes (0x0E) payload.
func DecodeCtrlPathProbeRes(p []byte) (CtrlPathProbeResMsg, error) {
	if len(p) != CtrlPathProbeResWireLen || p[0] != CtrlPathProbeRes {
		return CtrlPathProbeResMsg{}, errInvalidCtrlPathProbeRes
	}
	msg := CtrlPathProbeResMsg{
		ProbeID:         binary.BigEndian.Uint32(p[1:5]),
		PathID:          p[5],
		Status:          p[6],
		BytesReceived:   binary.BigEndian.Uint32(p[7:11]),
		ElapsedMs:       binary.BigEndian.Uint32(p[11:15]),
		RetransPermille: binary.BigEndian.Uint16(p[15:17]),
		DeliveryKbps:    binary.BigEndian.Uint32(p[17:21]),
		MinRTTUs:        binary.BigEndian.Uint32(p[21:25]),
	}
	if !msg.valid() {
		return CtrlPathProbeResMsg{}, errInvalidCtrlPathProbeRes
	}
	return msg, nil
}

// CtrlLaneAdvisoryMsg carries a peer-originated per-lane degradation hint
// (e.g. Exit advising Client to soft-replace a high-loss or stalled Bulk lane).
// Wire length: 10 bytes.
type CtrlLaneAdvisoryMsg struct {
	PathID          uint8
	LaneID          uint8
	Reason          uint8
	RetransPermille uint16
	DeliveryKbps    uint32
}

func (m CtrlLaneAdvisoryMsg) valid() bool {
	if m.PathID < 1 || m.PathID > MaxPathsV13 {
		return false
	}
	if m.LaneID >= MaxLayoutLanesV13 {
		return false
	}
	switch m.Reason {
	case AdvisoryHighLoss, AdvisoryWriteStall, AdvisoryLowDelivery:
	default:
		return false
	}
	if m.RetransPermille > 1000 {
		return false
	}
	return true
}

// EncodeCtrlLaneAdvisory encodes a 10-byte CtrlLaneAdvisory (0x0F) payload.
func EncodeCtrlLaneAdvisory(msg CtrlLaneAdvisoryMsg) ([]byte, error) {
	if !msg.valid() {
		return nil, errInvalidCtrlLaneAdvisory
	}
	var out [CtrlLaneAdvisoryWireLen]byte
	out[0] = CtrlLaneAdvisory
	out[1] = msg.PathID
	out[2] = msg.LaneID
	out[3] = msg.Reason
	binary.BigEndian.PutUint16(out[4:6], msg.RetransPermille)
	binary.BigEndian.PutUint32(out[6:10], msg.DeliveryKbps)
	return out[:], nil
}

// DecodeCtrlLaneAdvisory strictly decodes a 10-byte CtrlLaneAdvisory (0x0F) payload.
func DecodeCtrlLaneAdvisory(p []byte) (CtrlLaneAdvisoryMsg, error) {
	if len(p) != CtrlLaneAdvisoryWireLen || p[0] != CtrlLaneAdvisory {
		return CtrlLaneAdvisoryMsg{}, errInvalidCtrlLaneAdvisory
	}
	msg := CtrlLaneAdvisoryMsg{
		PathID:          p[1],
		LaneID:          p[2],
		Reason:          p[3],
		RetransPermille: binary.BigEndian.Uint16(p[4:6]),
		DeliveryKbps:    binary.BigEndian.Uint32(p[6:10]),
	}
	if !msg.valid() {
		return CtrlLaneAdvisoryMsg{}, errInvalidCtrlLaneAdvisory
	}
	return msg, nil
}
