package directl3

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"sync"
	"time"
)

// DedupRing is a fixed 512-entry O(1) duplicate detector for 16-bit dedup IDs.
// It uses a FIFO ring buffer paired with an 8KiB bitset (zero heap allocations).
type DedupRing struct {
	mu   sync.Mutex
	ring [512]uint16
	head int
	size int
	bits [1024]uint64
}

// NewDedupRing creates a 512-entry deduplication ring cache.
func NewDedupRing() *DedupRing {
	return &DedupRing{}
}

// IsDuplicate returns true if id is already present in the last 512 unique IDs.
// Otherwise it records id (evicting the oldest entry if full) and returns false.
func (d *DedupRing) IsDuplicate(id uint16) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	word := id >> 6
	mask := uint64(1) << (id & 63)
	if (d.bits[word] & mask) != 0 {
		return true
	}

	if d.size == len(d.ring) {
		old := d.ring[d.head]
		d.bits[old>>6] &^= uint64(1) << (old & 63)
	} else {
		d.size++
	}

	d.ring[d.head] = id
	d.head = (d.head + 1) & (len(d.ring) - 1)
	d.bits[word] |= mask
	return false
}

// Reset clears all recorded dedup IDs from the ring.
func (d *DedupRing) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.ring[:])
	clear(d.bits[:])
	d.head = 0
	d.size = 0
}

// NewInitialDedupSeq returns the starting 16-bit dedup sequence counter for a
// new client session. Production callers pass deterministicZero=false to draw
// a crypto/rand seed; regression tests pass deterministicZero=true to force
// exact dedup ID reuse across client restarts.
func NewInitialDedupSeq(deterministicZero bool) uint16 {
	if deterministicZero {
		return 0
	}
	var b [2]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(b[:])
}

// DedupOutcome describes the result of checking a dual-sent packet against a
// session-scoped deduplicator.
type DedupOutcome uint8

const (
	// DedupAccept indicates the packet belongs to the active session and its
	// dedup ID has not yet been seen (deliver to TUN).
	DedupAccept DedupOutcome = iota
	// DedupDuplicate indicates the packet belongs to the active session and its
	// dedup ID was already delivered (drop as duplicate).
	DedupDuplicate
	// DedupStaleSession indicates the packet's session ID does not match the
	// peer's currently active session (drop without polluting the active ring).
	DedupStaleSession
)

func (o DedupOutcome) String() string {
	switch o {
	case DedupAccept:
		return "accept"
	case DedupDuplicate:
		return "duplicate"
	case DedupStaleSession:
		return "stale_session"
	default:
		return "unknown"
	}
}

const retiredSessionRingCap = 64

// SessionDedup wraps DedupRing bound strictly to (peerID, sessionID).
// Rotating to a new session immediately allocates a clean DedupRing and
// permanently retires the superseded sessionID (within a bounded 64-entry
// history) so delayed frames or reconnecting sockets from an older session
// can neither pollute the active dedup ring nor reclaim ownership.
type SessionDedup struct {
	mu           sync.Mutex
	peerID       string
	sessionID    uint64
	ring         *DedupRing
	retired      [retiredSessionRingCap]uint64
	retiredHead  int
	retiredCount int

	acceptedCount uint64
	dupCount      uint64
	staleCount    uint64
}

// NewSessionDedup creates a SessionDedup bound to peerID and initial sessionID
// (sessionID may be 0 if not yet established, in which case RotateSession binds
// the first active session).
func NewSessionDedup(peerID string, sessionID uint64) *SessionDedup {
	return &SessionDedup{
		peerID:    peerID,
		sessionID: sessionID,
		ring:      NewDedupRing(),
	}
}

// PeerID returns the immutable peer identifier bound to this deduplicator.
func (s *SessionDedup) PeerID() string {
	return s.peerID
}

// SessionID returns the currently active session ID.
func (s *SessionDedup) SessionID() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID
}

// AcceptsSession reports whether sessionID matches the currently active session.
func (s *SessionDedup) AcceptsSession(sessionID uint64) bool {
	if sessionID == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID != 0 && s.sessionID == sessionID
}

// IsRetiredSession reports whether sessionID was previously superseded.
func (s *SessionDedup) IsRetiredSession(sessionID uint64) bool {
	if sessionID == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isRetiredLocked(sessionID)
}

func (s *SessionDedup) isRetiredLocked(sessionID uint64) bool {
	for i := 0; i < s.retiredCount; i++ {
		if s.retired[i] == sessionID {
			return true
		}
	}
	return false
}

func (s *SessionDedup) retireLocked(sessionID uint64) {
	if sessionID == 0 || s.isRetiredLocked(sessionID) {
		return
	}
	s.retired[s.retiredHead] = sessionID
	s.retiredHead = (s.retiredHead + 1) % retiredSessionRingCap
	if s.retiredCount < retiredSessionRingCap {
		s.retiredCount++
	}
}

// RotateSession binds newSessionID as the active session for this peer.
//   - If newSessionID == 0 or was already retired: returns false (rejected).
//   - If newSessionID == current active sessionID: idempotent no-op, returns true.
//   - Otherwise: retires the previous session, allocates a fresh DedupRing,
//     and returns true.
func (s *SessionDedup) RotateSession(newSessionID uint64) bool {
	if newSessionID == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if newSessionID == s.sessionID {
		return true
	}
	if s.isRetiredLocked(newSessionID) {
		return false
	}
	if s.sessionID != 0 {
		s.retireLocked(s.sessionID)
	}
	s.sessionID = newSessionID
	s.ring = NewDedupRing()
	return true
}

// Check validates sessionID and checks dedupID against the active session's ring.
// Packets from stale/mismatched sessions return DedupStaleSession without
// modifying the active session's DedupRing.
func (s *SessionDedup) Check(sessionID uint64, dedupID uint16) DedupOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()

	if sessionID == 0 || s.sessionID == 0 || sessionID != s.sessionID {
		s.staleCount++
		return DedupStaleSession
	}
	if s.ring.IsDuplicate(dedupID) {
		s.dupCount++
		return DedupDuplicate
	}
	s.acceptedCount++
	return DedupAccept
}

// Counts returns cumulative (accepted, duplicates, staleSessions) counters.
func (s *SessionDedup) Counts() (accepted, duplicates, staleSessions uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acceptedCount, s.dupCount, s.staleCount
}
