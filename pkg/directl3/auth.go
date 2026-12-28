package directl3

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

var (
	// ErrPlaceholderSecret indicates a secret contains placeholder text or weak/predictable bytes.
	ErrPlaceholderSecret = errors.New("secret rejected: placeholder or low-entropy value")
	// ErrInvalidPeerConfig indicates malformed or conflicting peer configuration.
	ErrInvalidPeerConfig = errors.New("invalid peer configuration")
	// ErrPeerNotFound indicates an unknown peer ID.
	ErrPeerNotFound = errors.New("peer not found")
	// ErrPeerRevoked indicates an explicitly revoked peer.
	ErrPeerRevoked = errors.New("peer revoked")
)

// placeholderSubstrings are case-insensitive markers that are unconditionally
// rejected in tokens, keys, short IDs, and passphrases.
var placeholderSubstrings = []string{
	"replace_with",
	"replace-with",
	"replace_me",
	"replace-me",
	"replaceme",
	"change_me",
	"change-me",
	"changeme",
	"example",
	"placeholder",
	"your_key",
	"your-key",
	"your_token",
	"your-token",
	"your_secret",
	"your-secret",
	"insert_",
	"put_your",
	"todo",
	"fixme",
	"dummy",
	"sample",
	"deadbeef",
	"cafebabe",
	"baadf00d",
	"feedface",
	"0123456789abcdef",
	"fedcba9876543210",
	"abcdef0123456789",
	"1234567890abcdef",
	"0123456789",
	"9876543210",
	"00000000",
	"ffffffff",
	"11111111",
	"22222222",
	"aaaaaaaa",
	"12345678",
	"87654321",
	"password",
	"secretkey",
	"test_key",
	"test-key",
	"default_key",
	"default-key",
}

// PeerConfig describes a single configured DirectL3 v1 peer.
type PeerConfig struct {
	ID         string `json:"id"`
	ShortID    string `json:"short_id"`    // 16-char hex (8 bytes) for REALITY ShortId
	TokenHex   string `json:"token_hex"`   // 64-char hex (32 bytes) per-peer secret token
	AssignedIP string `json:"assigned_ip"` // Dedicated tunnel IPv4 address (e.g. "10.88.17.2")
	Revoked    bool   `json:"revoked,omitempty"`
}

// PeerRecord is the validated, pre-parsed representation of a PeerConfig.
type PeerRecord struct {
	ID         string
	ShortID    [8]byte
	ShortIDHex string
	Token      [32]byte
	TokenHex   string
	AssignedIP [4]byte
	Revoked    bool
}

// KeygenResult holds freshly generated cryptographic material for DirectL3 v1.
type KeygenResult struct {
	PrivateKeyHex    string `json:"private_key_hex"`
	PublicKeyHex     string `json:"public_key_hex"`
	PrivateKeyBase64 string `json:"private_key_base64"`
	PublicKeyBase64  string `json:"public_key_base64"`
	ShortIDHex       string `json:"short_id_hex"`
	TokenHex         string `json:"token_hex"`
}

// Keygen generates a fresh X25519 keypair, an 8-byte REALITY ShortID, and a
// 32-byte (64-hex-char) per-peer authentication token using crypto/rand.
func Keygen() (KeygenResult, error) {
	for attempt := 0; attempt < 8; attempt++ {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return KeygenResult{}, fmt.Errorf("x25519 keygen: %w", err)
		}
		privBytes := priv.Bytes()
		pubBytes := priv.PublicKey().Bytes()

		var shortID [8]byte
		if _, err := io.ReadFull(rand.Reader, shortID[:]); err != nil {
			return KeygenResult{}, fmt.Errorf("short_id keygen: %w", err)
		}
		var token [32]byte
		if _, err := io.ReadFull(rand.Reader, token[:]); err != nil {
			return KeygenResult{}, fmt.Errorf("token keygen: %w", err)
		}

		res := KeygenResult{
			PrivateKeyHex:    hex.EncodeToString(privBytes),
			PublicKeyHex:     hex.EncodeToString(pubBytes),
			PrivateKeyBase64: base64.RawURLEncoding.EncodeToString(privBytes),
			PublicKeyBase64:  base64.RawURLEncoding.EncodeToString(pubBytes),
			ShortIDHex:       hex.EncodeToString(shortID[:]),
			TokenHex:         hex.EncodeToString(token[:]),
		}

		// Guarantee generated output itself passes all strict validators.
		if _, err := ParseX25519Key("private_key", res.PrivateKeyHex); err != nil {
			continue
		}
		if _, err := ParseX25519Key("public_key", res.PublicKeyHex); err != nil {
			continue
		}
		if _, err := ParseShortIDHex(res.ShortIDHex); err != nil {
			continue
		}
		if _, err := ParseTokenHex(res.TokenHex); err != nil {
			continue
		}
		return res, nil
	}
	return KeygenResult{}, errors.New("keygen failed to produce high-entropy credentials")
}

// ValidateSecretString rejects empty, too-short, placeholder, or low-entropy secret strings.
func ValidateSecretString(name, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("%s: %w (empty)", name, ErrPlaceholderSecret)
	}
	if len(s) < 8 {
		return fmt.Errorf("%s: %w (length %d < 8)", name, ErrPlaceholderSecret, len(s))
	}
	lower := strings.ToLower(s)
	for _, marker := range placeholderSubstrings {
		if strings.Contains(lower, marker) {
			return fmt.Errorf("%s: %w (contains %q)", name, ErrPlaceholderSecret, marker)
		}
	}
	// Reject strings with too few distinct characters.
	var seen [256]bool
	distinct := 0
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if !seen[c] {
			seen[c] = true
			distinct++
		}
	}
	if distinct < 4 {
		return fmt.Errorf("%s: %w (only %d distinct characters)", name, ErrPlaceholderSecret, distinct)
	}
	return nil
}

// validateKeyEntropyBytes rejects all-identical, short-period repeating,
// monotonic sequential, or low-distinct-byte slices.
func validateKeyEntropyBytes(name string, b []byte, minDistinct int) error {
	if len(b) == 0 {
		return fmt.Errorf("%s: %w (empty bytes)", name, ErrPlaceholderSecret)
	}

	// Count distinct byte values.
	var seen [256]bool
	distinct := 0
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			distinct++
		}
	}
	if distinct < minDistinct {
		return fmt.Errorf("%s: %w (only %d distinct bytes, need >= %d)", name, ErrPlaceholderSecret, distinct, minDistinct)
	}

	// Reject repeating patterns of period 1, 2, or 4 bytes.
	for _, period := range []int{1, 2, 4} {
		if len(b) >= period*2 && isRepeatingPattern(b, period) {
			return fmt.Errorf("%s: %w (repeating %d-byte pattern)", name, ErrPlaceholderSecret, period)
		}
	}

	// Reject strictly arithmetic progressions (e.g. 00 01 02 03... or ff fe fd...).
	if len(b) >= 4 && isArithmeticSequence(b) {
		return fmt.Errorf("%s: %w (sequential byte pattern)", name, ErrPlaceholderSecret)
	}

	return nil
}

func isRepeatingPattern(b []byte, period int) bool {
	for i := period; i < len(b); i++ {
		if b[i] != b[i%period] {
			return false
		}
	}
	return true
}

func isArithmeticSequence(b []byte) bool {
	step := b[1] - b[0]
	for i := 2; i < len(b); i++ {
		if b[i]-b[i-1] != step {
			return false
		}
	}
	return true
}

// ParseShortIDHex validates and decodes a 16-char hex (8-byte) REALITY ShortID.
func ParseShortIDHex(raw string) ([8]byte, error) {
	var out [8]byte
	s := strings.TrimSpace(raw)
	if err := ValidateSecretString("short_id", s); err != nil {
		return out, err
	}
	if len(s) != 16 {
		return out, fmt.Errorf("short_id: %w (must be 16 hex chars / 8 bytes, got %d)", ErrInvalidPeerConfig, len(s))
	}
	decoded, err := hex.DecodeString(s)
	if err != nil || len(decoded) != 8 {
		return out, fmt.Errorf("short_id: %w (invalid hex)", ErrInvalidPeerConfig)
	}
	if err := validateKeyEntropyBytes("short_id", decoded, 4); err != nil {
		return out, err
	}
	copy(out[:], decoded)
	return out, nil
}

// ParseTokenHex validates and decodes a 64-char hex (32-byte) peer authentication token.
func ParseTokenHex(raw string) ([32]byte, error) {
	var out [32]byte
	s := strings.TrimSpace(raw)
	if err := ValidateSecretString("token_hex", s); err != nil {
		return out, err
	}
	if len(s) != 64 {
		return out, fmt.Errorf("token_hex: %w (must be 64 hex chars / 32 bytes, got %d)", ErrInvalidPeerConfig, len(s))
	}
	decoded, err := hex.DecodeString(s)
	if err != nil || len(decoded) != 32 {
		return out, fmt.Errorf("token_hex: %w (invalid hex)", ErrInvalidPeerConfig)
	}
	if err := validateKeyEntropyBytes("token_hex", decoded, 10); err != nil {
		return out, err
	}
	copy(out[:], decoded)
	return out, nil
}

// ParseX25519Key validates and decodes a 32-byte X25519 private or public key
// encoded as either 64-char hex or base64 (RawURL / URL / Std).
func ParseX25519Key(name, raw string) ([32]byte, error) {
	var out [32]byte
	s := strings.TrimSpace(raw)
	if err := ValidateSecretString(name, s); err != nil {
		return out, err
	}

	var decoded []byte
	var err error
	switch {
	case len(s) == 64:
		decoded, err = hex.DecodeString(s)
	case len(s) == 43:
		decoded, err = base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(s)
		}
	case len(s) == 44:
		decoded, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(s)
		}
	default:
		return out, fmt.Errorf("%s: %w (expected 64-char hex or base64 32-byte key)", name, ErrInvalidPeerConfig)
	}
	if err != nil || len(decoded) != 32 {
		return out, fmt.Errorf("%s: %w (invalid 32-byte key encoding)", name, ErrInvalidPeerConfig)
	}
	if err := validateKeyEntropyBytes(name, decoded, 10); err != nil {
		return out, err
	}
	copy(out[:], decoded)
	return out, nil
}

// DeriveX25519PublicKey computes the 32-byte X25519 public key corresponding to privKey.
func DeriveX25519PublicKey(privKey [32]byte) ([32]byte, error) {
	var pub [32]byte
	k, err := ecdh.X25519().NewPrivateKey(privKey[:])
	if err != nil {
		return pub, err
	}
	copy(pub[:], k.PublicKey().Bytes())
	return pub, nil
}

// ParsePeerConfig validates a single PeerConfig and returns its parsed PeerRecord.
func ParsePeerConfig(pc PeerConfig) (PeerRecord, error) {
	id := strings.TrimSpace(pc.ID)
	if id == "" || len(id) > 64 {
		return PeerRecord{}, fmt.Errorf("%w: peer id %q must be 1..64 chars", ErrInvalidPeerConfig, pc.ID)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= 0x20 || c >= 0x7f {
			return PeerRecord{}, fmt.Errorf("%w: peer id %q contains invalid characters", ErrInvalidPeerConfig, pc.ID)
		}
	}

	shortID, err := ParseShortIDHex(pc.ShortID)
	if err != nil {
		return PeerRecord{}, fmt.Errorf("peer %q: %w", id, err)
	}

	token, err := ParseTokenHex(pc.TokenHex)
	if err != nil {
		return PeerRecord{}, fmt.Errorf("peer %q: %w", id, err)
	}

	ipStr := strings.TrimSpace(pc.AssignedIP)
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return PeerRecord{}, fmt.Errorf("peer %q: %w (invalid assigned_ip %q)", id, ErrInvalidPeerConfig, pc.AssignedIP)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return PeerRecord{}, fmt.Errorf("peer %q: %w (assigned_ip %q must be IPv4)", id, ErrInvalidPeerConfig, pc.AssignedIP)
	}
	if ip4.IsUnspecified() || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast) {
		return PeerRecord{}, fmt.Errorf("peer %q: %w (disallowed assigned_ip %q)", id, ErrInvalidPeerConfig, pc.AssignedIP)
	}

	var assigned [4]byte
	copy(assigned[:], ip4)

	return PeerRecord{
		ID:         id,
		ShortID:    shortID,
		ShortIDHex: hex.EncodeToString(shortID[:]),
		Token:      token,
		TokenHex:   hex.EncodeToString(token[:]),
		AssignedIP: assigned,
		Revoked:    pc.Revoked,
	}, nil
}

// VerifyTokenConstantTime compares two tokens in constant time, rejecting empty inputs.
func VerifyTokenConstantTime(expected, provided []byte) bool {
	if len(expected) == 0 || len(expected) != len(provided) {
		return false
	}
	return subtle.ConstantTimeCompare(expected, provided) == 1
}

// ComputePeerAuthMAC computes HMAC-SHA256(token, label || length-prefixed parts...).
func ComputePeerAuthMAC(token [32]byte, label string, parts ...[]byte) [32]byte {
	m := hmac.New(sha256.New, token[:])
	m.Write([]byte(label))
	m.Write([]byte{0x00})
	for _, p := range parts {
		var l [4]byte
		l[0] = byte(len(p) >> 24)
		l[1] = byte(len(p) >> 16)
		l[2] = byte(len(p) >> 8)
		l[3] = byte(len(p))
		m.Write(l[:])
		m.Write(p)
	}
	var sum [32]byte
	copy(sum[:], m.Sum(nil))
	return sum
}

// VerifyPeerAuthMAC verifies an HMAC computed by ComputePeerAuthMAC in constant time.
func VerifyPeerAuthMAC(token [32]byte, provided []byte, label string, parts ...[]byte) bool {
	if len(provided) == 0 || len(provided) > sha256.Size {
		return false
	}
	expected := ComputePeerAuthMAC(token, label, parts...)
	return hmac.Equal(expected[:len(provided)], provided)
}

// PeerStore is a concurrency-safe, dynamically reloadable registry of peers
// supporting constant-time authentication and online revocation notifications.
type PeerStore struct {
	mu           sync.RWMutex
	byID         map[string]PeerRecord
	byShortID    map[[8]byte]string
	byIP         map[[4]byte]string
	order        []string
	revokeHooks  []func(peerID string)
	dummyToken   [32]byte // used for constant-time work on unknown peers
}

// NewPeerStore validates peers and initializes a PeerStore.
func NewPeerStore(peers []PeerConfig) (*PeerStore, error) {
	ps := &PeerStore{}
	_, _ = io.ReadFull(rand.Reader, ps.dummyToken[:])
	if _, err := ps.Reload(peers); err != nil {
		return nil, err
	}
	return ps, nil
}

// OnRevoke registers a listener invoked whenever an active peer is revoked
// via Revoke() or Reload(). Listeners run outside the store lock.
func (s *PeerStore) OnRevoke(fn func(peerID string)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.revokeHooks = append(s.revokeHooks, fn)
	s.mu.Unlock()
}

// Reload atomically validates and swaps the peer set. If any entry in peers is
// invalid or duplicates an ID, ShortID, Token, or AssignedIP, Reload returns an
// error and leaves the existing store unchanged. Returns peer IDs that were
// previously active and are now revoked or removed.
func (s *PeerStore) Reload(peers []PeerConfig) ([]string, error) {
	newByID := make(map[string]PeerRecord, len(peers))
	newByShortID := make(map[[8]byte]string, len(peers))
	newByIP := make(map[[4]byte]string, len(peers))
	seenToken := make(map[[32]byte]string, len(peers))
	newOrder := make([]string, 0, len(peers))

	for _, pc := range peers {
		rec, err := ParsePeerConfig(pc)
		if err != nil {
			return nil, err
		}
		if _, exists := newByID[rec.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate peer id %q", ErrInvalidPeerConfig, rec.ID)
		}
		if prev, exists := newByShortID[rec.ShortID]; exists {
			return nil, fmt.Errorf("%w: duplicate short_id between peers %q and %q", ErrInvalidPeerConfig, prev, rec.ID)
		}
		if prev, exists := newByIP[rec.AssignedIP]; exists {
			return nil, fmt.Errorf("%w: duplicate assigned_ip %s between peers %q and %q", ErrInvalidPeerConfig, net.IP(rec.AssignedIP[:]).String(), prev, rec.ID)
		}
		if prev, exists := seenToken[rec.Token]; exists {
			return nil, fmt.Errorf("%w: duplicate token between peers %q and %q", ErrInvalidPeerConfig, prev, rec.ID)
		}
		newByID[rec.ID] = rec
		newByShortID[rec.ShortID] = rec.ID
		newByIP[rec.AssignedIP] = rec.ID
		seenToken[rec.Token] = rec.ID
		newOrder = append(newOrder, rec.ID)
	}

	s.mu.Lock()
	var revokedIDs []string
	for id, oldRec := range s.byID {
		if oldRec.Revoked {
			continue
		}
		newRec, exists := newByID[id]
		if !exists || newRec.Revoked {
			revokedIDs = append(revokedIDs, id)
		}
	}
	s.byID = newByID
	s.byShortID = newByShortID
	s.byIP = newByIP
	s.order = newOrder
	hooks := append([]func(string){}, s.revokeHooks...)
	s.mu.Unlock()

	for _, id := range revokedIDs {
		for _, h := range hooks {
			h(id)
		}
	}
	return revokedIDs, nil
}

// Revoke immediately revokes peerID online and triggers registered revoke hooks.
// Returns true if the peer existed and was previously active.
func (s *PeerStore) Revoke(peerID string) bool {
	s.mu.Lock()
	rec, ok := s.byID[peerID]
	if !ok || rec.Revoked {
		s.mu.Unlock()
		return false
	}
	rec.Revoked = true
	s.byID[peerID] = rec
	hooks := append([]func(string){}, s.revokeHooks...)
	s.mu.Unlock()

	for _, h := range hooks {
		h(peerID)
	}
	return true
}

// LookupByID returns the PeerRecord for peerID regardless of revocation status.
func (s *PeerStore) LookupByID(peerID string) (PeerRecord, bool) {
	s.mu.RLock()
	rec, ok := s.byID[peerID]
	s.mu.RUnlock()
	return rec, ok
}

// ActiveByID returns the PeerRecord for peerID only if present and not revoked.
func (s *PeerStore) ActiveByID(peerID string) (PeerRecord, bool) {
	s.mu.RLock()
	rec, ok := s.byID[peerID]
	s.mu.RUnlock()
	if !ok || rec.Revoked {
		return PeerRecord{}, false
	}
	return rec, true
}

// ActiveByShortID returns the active PeerRecord matching shortID.
func (s *PeerStore) ActiveByShortID(shortID [8]byte) (PeerRecord, bool) {
	s.mu.RLock()
	id, ok := s.byShortID[shortID]
	if !ok {
		s.mu.RUnlock()
		return PeerRecord{}, false
	}
	rec := s.byID[id]
	s.mu.RUnlock()
	if rec.Revoked {
		return PeerRecord{}, false
	}
	return rec, true
}

// ActiveByIP returns the active PeerRecord owning assignedIP.
func (s *PeerStore) ActiveByIP(assignedIP [4]byte) (PeerRecord, bool) {
	s.mu.RLock()
	id, ok := s.byIP[assignedIP]
	if !ok {
		s.mu.RUnlock()
		return PeerRecord{}, false
	}
	rec := s.byID[id]
	s.mu.RUnlock()
	if rec.Revoked {
		return PeerRecord{}, false
	}
	return rec, true
}

// ActiveShortIDs returns a map of all non-revoked peers' 8-byte ShortIDs
// (ready for direct use as reality.Config.ShortIds).
func (s *PeerStore) ActiveShortIDs() map[[8]byte]bool {
	s.mu.RLock()
	out := make(map[[8]byte]bool, len(s.byID))
	for _, rec := range s.byID {
		if !rec.Revoked {
			out[rec.ShortID] = true
		}
	}
	s.mu.RUnlock()
	return out
}

// ActivePeers returns a deterministic snapshot of all non-revoked peers.
func (s *PeerStore) ActivePeers() []PeerRecord {
	s.mu.RLock()
	out := make([]PeerRecord, 0, len(s.order))
	for _, id := range s.order {
		if rec := s.byID[id]; !rec.Revoked {
			out = append(out, rec)
		}
	}
	s.mu.RUnlock()
	return out
}

// AllPeers returns a deterministic snapshot of all peers (including revoked).
func (s *PeerStore) AllPeers() []PeerRecord {
	s.mu.RLock()
	out := make([]PeerRecord, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.byID[id])
	}
	s.mu.RUnlock()
	return out
}

// VerifyToken checks provided (32-byte raw token) for peerID in constant time.
// Unknown or revoked peers perform a dummy comparison to prevent timing leaks.
func (s *PeerStore) VerifyToken(peerID string, provided []byte) (PeerRecord, bool) {
	s.mu.RLock()
	rec, ok := s.byID[peerID]
	dummy := s.dummyToken
	s.mu.RUnlock()

	target := dummy[:]
	validPeer := ok && !rec.Revoked
	if validPeer {
		target = rec.Token[:]
	}
	match := VerifyTokenConstantTime(target, provided)
	if !validPeer || !match {
		return PeerRecord{}, false
	}
	return rec, true
}

// VerifyTokenHex decodes tokenHex and verifies it against peerID in constant time.
func (s *PeerStore) VerifyTokenHex(peerID, tokenHex string) (PeerRecord, bool) {
	decoded, err := hex.DecodeString(strings.TrimSpace(tokenHex))
	if err != nil || len(decoded) != 32 {
		// Still run dummy compare to equalize timing.
		var zero [32]byte
		_, _ = s.VerifyToken(peerID, zero[:])
		return PeerRecord{}, false
	}
	return s.VerifyToken(peerID, decoded)
}

// AuthenticateByToken scans all registered peers without early exit and returns
// the matching active PeerRecord in constant time with respect to peer order.
func (s *PeerStore) AuthenticateByToken(provided []byte) (PeerRecord, bool) {
	if len(provided) != 32 {
		return PeerRecord{}, false
	}
	s.mu.RLock()
	records := make([]PeerRecord, 0, len(s.order))
	for _, id := range s.order {
		records = append(records, s.byID[id])
	}
	s.mu.RUnlock()

	var matched PeerRecord
	found := 0
	for _, rec := range records {
		eq := subtle.ConstantTimeCompare(rec.Token[:], provided)
		active := 1
		if rec.Revoked {
			active = 0
		}
		if (eq & active) == 1 {
			matched = rec
			found = 1
		}
	}
	if found == 1 {
		return matched, true
	}
	return PeerRecord{}, false
}

// VerifyAuthMAC verifies an HMAC-SHA256 authentication tag for peerID in constant time.
func (s *PeerStore) VerifyAuthMAC(peerID string, providedMAC []byte, label string, parts ...[]byte) (PeerRecord, bool) {
	s.mu.RLock()
	rec, ok := s.byID[peerID]
	dummy := s.dummyToken
	s.mu.RUnlock()

	key := dummy
	validPeer := ok && !rec.Revoked
	if validPeer {
		key = rec.Token
	}
	match := VerifyPeerAuthMAC(key, providedMAC, label, parts...)
	if !validPeer || !match {
		return PeerRecord{}, false
	}
	return rec, true
}
