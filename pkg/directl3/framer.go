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
	CtrlPathState uint8 = 0x07
	CtrlDormant   uint8 = 0x06 // [0x06][dormantFlag:1B][modeLen:1B][mode...]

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
