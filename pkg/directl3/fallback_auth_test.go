package directl3

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustTestKeygen(t *testing.T) KeygenResult {
	t.Helper()
	res, err := Keygen()
	if err != nil {
		t.Fatalf("Keygen() failed: %v", err)
	}
	return res
}

func TestPlaceholderAndRevokedPeerRejected(t *testing.T) {
	// 1. Keygen must generate valid, high-entropy X25519 keypair + ShortID + Token.
	kg1 := mustTestKeygen(t)
	kg2 := mustTestKeygen(t)

	priv, err := ParseX25519Key("private_key", kg1.PrivateKeyHex)
	if err != nil {
		t.Fatalf("ParseX25519Key(hex priv) failed: %v", err)
	}
	pubFromHex, err := ParseX25519Key("public_key", kg1.PublicKeyHex)
	if err != nil {
		t.Fatalf("ParseX25519Key(hex pub) failed: %v", err)
	}
	pubFromB64, err := ParseX25519Key("public_key", kg1.PublicKeyBase64)
	if err != nil {
		t.Fatalf("ParseX25519Key(b64 pub) failed: %v", err)
	}
	derivedPub, err := DeriveX25519PublicKey(priv)
	if err != nil {
		t.Fatalf("DeriveX25519PublicKey failed: %v", err)
	}
	if derivedPub != pubFromHex || derivedPub != pubFromB64 {
		t.Fatalf("derived X25519 public key mismatch")
	}

	// 2. Strict placeholder & low-entropy rejection on tokens, keys, and short IDs.
	badTokens := []struct {
		name string
		val  string
	}{
		{"empty", ""},
		{"replace_with", "REPLACE_WITH_64_HEX_TOKEN_VALUE_HERE_000000000000000000000000000"},
		{"change_me", "CHANGE_ME_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"example", "example_token_1234567890abcdef1234567890abcdef1234567890abcdef12"},
		{"placeholder", "placeholder_secret_value_not_allowed_in_production_configs_12345"},
		{"sequential_hex", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		{"reverse_hex", "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"},
		{"all_zeros", "0000000000000000000000000000000000000000000000000000000000000000"},
		{"all_ff", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
		{"deadbeef", "deadbeef9c4a7f21deadbeef9c4a7f21deadbeef9c4a7f21deadbeef9c4a7f21"},
		{"repeating_2b", "a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3"},
		{"repeating_4b", "9a4f2c819a4f2c819a4f2c819a4f2c819a4f2c819a4f2c819a4f2c819a4f2c81"},
		{"arithmetic_seq", "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"},
		{"low_distinct", "a1b2a1b2c3d4c3d4a1b2c3d4b2a1d4c3a1b2c3d4a1b2c3d4b2a1c3d4a1b2c3d4"},
		{"too_short", "9f4c2a8b1e7d5309"},
	}
	for _, tc := range badTokens {
		if _, err := ParseTokenHex(tc.val); err == nil {
			t.Errorf("ParseTokenHex(%s) unexpectedly succeeded for %q", tc.name, tc.val)
		}
		if _, err := ParseX25519Key("key", tc.val); err == nil {
			t.Errorf("ParseX25519Key(%s) unexpectedly succeeded for %q", tc.name, tc.val)
		}
	}

	badShortIDs := []string{
		"",
		"REPLACE_WITH_SID",
		"0123456789abcdef",
		"0000000000000000",
		"aaaaaaaaaaaaaaaa",
		"a1b2a1b2a1b2a1b2",
		"2021222324252627",
		"deadbeefcafebabe",
		"1234", // wrong length
	}
	for _, sid := range badShortIDs {
		if _, err := ParseShortIDHex(sid); err == nil {
			t.Errorf("ParseShortIDHex(%q) unexpectedly succeeded", sid)
		}
	}

	// Invalid AssignedIP values must be rejected.
	for _, badIP := range []string{"", "not-an-ip", "0.0.0.0", "255.255.255.255", "224.0.0.1", "fe80::1"} {
		_, err := ParsePeerConfig(PeerConfig{
			ID:         "peer-bad-ip",
			ShortID:    kg1.ShortIDHex,
			TokenHex:   kg1.TokenHex,
			AssignedIP: badIP,
		})
		if err == nil {
			t.Errorf("ParsePeerConfig accepted invalid assigned_ip %q", badIP)
		}
	}

	// 3. PeerStore creation, duplicate rejection, constant-time auth, and online revoke/reload.
	p1 := PeerConfig{
		ID:         "peer-alpha",
		ShortID:    kg1.ShortIDHex,
		TokenHex:   kg1.TokenHex,
		AssignedIP: "10.88.17.2",
	}
	p2 := PeerConfig{
		ID:         "peer-beta",
		ShortID:    kg2.ShortIDHex,
		TokenHex:   kg2.TokenHex,
		AssignedIP: "10.88.17.3",
	}

	// Duplicate IP must fail.
	dupIP := p2
	dupIP.AssignedIP = p1.AssignedIP
	if _, err := NewPeerStore([]PeerConfig{p1, dupIP}); err == nil {
		t.Fatalf("NewPeerStore unexpectedly accepted duplicate assigned_ip")
	}

	// Duplicate ShortID must fail.
	dupSID := p2
	dupSID.ShortID = p1.ShortID
	if _, err := NewPeerStore([]PeerConfig{p1, dupSID}); err == nil {
		t.Fatalf("NewPeerStore unexpectedly accepted duplicate short_id")
	}

	store, err := NewPeerStore([]PeerConfig{p1, p2})
	if err != nil {
		t.Fatalf("NewPeerStore failed: %v", err)
	}

	var revokedEvents []string
	var mu sync.Mutex
	store.OnRevoke(func(peerID string) {
		mu.Lock()
		revokedEvents = append(revokedEvents, peerID)
		mu.Unlock()
	})

	// Constant-time token verification for active peers.
	rec1, ok := store.VerifyTokenHex(p1.ID, p1.TokenHex)
	if !ok || rec1.ID != p1.ID {
		t.Fatalf("VerifyTokenHex failed for active peer %s", p1.ID)
	}
	if _, ok := store.VerifyTokenHex(p1.ID, p2.TokenHex); ok {
		t.Fatalf("VerifyTokenHex accepted wrong token")
	}
	tok1Raw, _ := hex.DecodeString(p1.TokenHex)
	if rec, ok := store.AuthenticateByToken(tok1Raw); !ok || rec.ID != p1.ID {
		t.Fatalf("AuthenticateByToken failed for active peer %s", p1.ID)
	}

	// HMAC verification.
	mac := ComputePeerAuthMAC(rec1.Token, "test-ctx", []byte(p1.ID), rec1.ShortID[:])
	if rec, ok := store.VerifyAuthMAC(p1.ID, mac[:], "test-ctx", []byte(p1.ID), rec1.ShortID[:]); !ok || rec.ID != p1.ID {
		t.Fatalf("VerifyAuthMAC failed for active peer")
	}
	badMAC := mac
	badMAC[0] ^= 0xff
	if _, ok := store.VerifyAuthMAC(p1.ID, badMAC[:], "test-ctx", []byte(p1.ID), rec1.ShortID[:]); ok {
		t.Fatalf("VerifyAuthMAC accepted tampered MAC")
	}

	// Both ShortIDs active initially.
	if sids := store.ActiveShortIDs(); len(sids) != 2 {
		t.Fatalf("expected 2 active ShortIDs, got %d", len(sids))
	}

	// Online Revoke(peer-alpha): immediately rejected while peer-beta stays active!
	if !store.Revoke(p1.ID) {
		t.Fatalf("Revoke(%s) returned false", p1.ID)
	}
	if store.Revoke(p1.ID) {
		t.Fatalf("second Revoke(%s) should return false", p1.ID)
	}
	if _, ok := store.VerifyTokenHex(p1.ID, p1.TokenHex); ok {
		t.Fatalf("revoked peer %s still accepted by VerifyTokenHex", p1.ID)
	}
	if _, ok := store.AuthenticateByToken(tok1Raw); ok {
		t.Fatalf("revoked peer %s still accepted by AuthenticateByToken", p1.ID)
	}
	if _, ok := store.VerifyAuthMAC(p1.ID, mac[:], "test-ctx", []byte(p1.ID), rec1.ShortID[:]); ok {
		t.Fatalf("revoked peer %s still accepted by VerifyAuthMAC", p1.ID)
	}
	if _, ok := store.ActiveByShortID(rec1.ShortID); ok {
		t.Fatalf("revoked peer %s still returned by ActiveByShortID", p1.ID)
	}
	if _, ok := store.ActiveByIP(rec1.AssignedIP); ok {
		t.Fatalf("revoked peer %s still returned by ActiveByIP", p1.ID)
	}
	if sids := store.ActiveShortIDs(); len(sids) != 1 {
		t.Fatalf("expected 1 active ShortID after revoke, got %d", len(sids))
	}
	// peer-beta must still work cleanly.
	if rec2, ok := store.VerifyTokenHex(p2.ID, p2.TokenHex); !ok || rec2.ID != p2.ID {
		t.Fatalf("peer-beta disrupted after revoking peer-alpha")
	}

	// Atomic Reload with an invalid placeholder peer MUST fail and leave existing store intact.
	badPeer := PeerConfig{
		ID:         "peer-bad",
		ShortID:    "0123456789abcdef",
		TokenHex:   "REPLACE_WITH_REAL_KEY_000000000000000000000000000000000000000000",
		AssignedIP: "10.88.17.9",
	}
	if _, err := store.Reload([]PeerConfig{badPeer}); err == nil {
		t.Fatalf("Reload accepted placeholder peer")
	}
	if _, ok := store.VerifyTokenHex(p2.ID, p2.TokenHex); !ok {
		t.Fatalf("failed Reload corrupted existing PeerStore state")
	}

	// Valid Reload revoking peer-beta and adding peer-gamma.
	kg3 := mustTestKeygen(t)
	p2Revoked := p2
	p2Revoked.Revoked = true
	p3 := PeerConfig{
		ID:         "peer-gamma",
		ShortID:    kg3.ShortIDHex,
		TokenHex:   kg3.TokenHex,
		AssignedIP: "10.88.17.4",
	}
	revokedIDs, err := store.Reload([]PeerConfig{p2Revoked, p3})
	if err != nil {
		t.Fatalf("valid Reload failed: %v", err)
	}
	if len(revokedIDs) != 1 || revokedIDs[0] != p2.ID {
		t.Fatalf("expected revokedIDs=[%s], got %v", p2.ID, revokedIDs)
	}
	if _, ok := store.VerifyTokenHex(p2.ID, p2.TokenHex); ok {
		t.Fatalf("peer-beta still accepted after Reload marked it revoked")
	}
	if rec3, ok := store.VerifyTokenHex(p3.ID, p3.TokenHex); !ok || rec3.ID != p3.ID {
		t.Fatalf("peer-gamma not active after Reload")
	}

	mu.Lock()
	gotHooks := append([]string(nil), revokedEvents...)
	mu.Unlock()
	if len(gotHooks) != 2 || gotHooks[0] != p1.ID || gotHooks[1] != p2.ID {
		t.Fatalf("unexpected OnRevoke events: %v", gotHooks)
	}
}

func TestPreAuthGuardAndTwoPhaseFallbackUnit(t *testing.T) {
	// 1. Per-IP token bucket limits bursts from one IP without affecting another IP.
	cfg := DefaultFallbackGuardConfig()
	cfg.PerIPRate = 1.0
	cfg.PerIPBurst = 3
	cfg.HandshakePoolCap = 8
	cfg.HandshakeAcquireTimeout = 20 * time.Millisecond
	fg := NewFallbackGuard(cfg)

	ipA := &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 12345}
	ipB := &net.TCPAddr{IP: net.ParseIP("198.51.100.11"), Port: 12346}

	for i := 0; i < 3; i++ {
		rel, err := fg.PreAuth.Acquire(context.Background(), ipA)
		if err != nil {
			t.Fatalf("burst %d for ipA unexpectedly rejected: %v", i, err)
		}
		rel()
	}
	if _, err := fg.PreAuth.Acquire(context.Background(), ipA); !errors.Is(err, ErrPreAuthRateLimited) {
		t.Fatalf("expected ErrPreAuthRateLimited for 4th conn from ipA, got %v", err)
	}
	relB, err := fg.PreAuth.Acquire(context.Background(), ipB)
	if err != nil {
		t.Fatalf("ipB was incorrectly throttled by ipA: %v", err)
	}
	relB()

	// 2. TwoPhaseFallbackConn: Phase 1 fast close never touches MirrorSemaphore;
	// Phase 2 enforces MirrorCap, MaxBytesPerConn, and releases handshake slot on promotion.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Echo/sink loopback target server.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	fgCfg := FallbackGuardConfig{
		DisablePerIPRateLimit:   true,
		HandshakePoolCap:        16,
		HandshakeAcquireTimeout: 50 * time.Millisecond,
		MirrorCap:               2,
		Phase1MaxDuration:       120 * time.Millisecond,
		Phase1MaxBytes:          4096,
		MaxBytesPerConn:         16384,
		IdleTimeout:             2 * time.Second,
		HardDeadline:            5 * time.Second,
		DialTimeout:             2 * time.Second,
	}
	guard := NewFallbackGuard(fgCfg)

	// Fast Phase-1 handshake: transfers 1024B and closes in <10ms -> 0 mirrors used and onAbort NEVER fires!
	var fastAborted atomic.Int32
	fastCtx := ContextWithFallbackAbort(context.Background(), func() {
		fastAborted.Add(1)
	})
	cFast, err := guard.DialContext(fastCtx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("fast DialContext failed: %v", err)
	}
	if _, err := cFast.Write(make([]byte, 1024)); err != nil {
		t.Fatalf("fast Write failed: %v", err)
	}
	if err := cFast.Close(); err != nil {
		t.Fatalf("fast Close failed: %v", err)
	}
	if fastAborted.Load() != 0 {
		t.Fatalf("onAbort must NOT fire on clean Phase-1 Close(), fired %d times", fastAborted.Load())
	}
	sn := guard.Metrics.Snapshot()
	if sn.TargetDials != 1 || sn.FallbackMirrors != 0 || sn.FallbackMirrorActive != 0 {
		t.Fatalf("Phase 1 fast close polluted mirror counters: %+v", sn)
	}

	// Promote 2 connections to Phase 2 via > Phase1MaxBytes (also verify onPhase2 callback fires).
	var releasedCount atomic.Int32
	var phase2Conns []net.Conn
	for i := 0; i < 2; i++ {
		ctx := ContextWithPhase2Release(context.Background(), func() {
			releasedCount.Add(1)
		})
		c, err := guard.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("phase2 dial %d failed: %v", i, err)
		}
		if _, err := c.Write(make([]byte, 5000)); err != nil {
			t.Fatalf("phase2 write %d failed: %v", i, err)
		}
		phase2Conns = append(phase2Conns, c)
	}
	if releasedCount.Load() != 2 {
		t.Fatalf("expected onPhase2 release callback invoked twice, got %d", releasedCount.Load())
	}
	if got := guard.Metrics.FallbackMirrorActive.Load(); got != 2 {
		t.Fatalf("expected 2 active mirrors, got %d", got)
	}

	// 3rd connection crossing Phase1MaxBytes MUST fail with ErrFallbackQuotaExceeded AND fire onAbort!
	var quotaAborted atomic.Int32
	overCtx := ContextWithFallbackAbort(context.Background(), func() {
		quotaAborted.Add(1)
	})
	cOver, err := guard.DialContext(overCtx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("3rd dial failed: %v", err)
	}
	_, wErr := cOver.Write(make([]byte, 5000))
	if !errors.Is(wErr, ErrFallbackQuotaExceeded) {
		t.Fatalf("expected ErrFallbackQuotaExceeded on 3rd mirror, got %v", wErr)
	}
	if quotaAborted.Load() != 1 {
		t.Fatalf("expected onAbort to fire once on ErrFallbackQuotaExceeded, got %d", quotaAborted.Load())
	}
	_ = cOver.Close()
	if guard.Metrics.FallbackQuotaDrops.Load() != 1 {
		t.Fatalf("expected FallbackQuotaDrops=1, got %d", guard.Metrics.FallbackQuotaDrops.Load())
	}

	// Verify MaxBytesPerConn (16384B) enforcement on an active Phase 2 connection.
	payload := make([]byte, 8192)
	_, _ = rand.Read(payload)
	var hitLimit bool
	for i := 0; i < 5; i++ {
		if _, err := phase2Conns[0].Write(payload); errors.Is(err, ErrFallbackByteLimit) {
			hitLimit = true
			break
		}
	}
	if !hitLimit {
		t.Fatalf("Phase 2 connection did not enforce MaxBytesPerConn")
	}

	for _, c := range phase2Conns {
		_ = c.Close()
	}
	if active := guard.Metrics.FallbackMirrorActive.Load(); active != 0 {
		t.Fatalf("mirror active leaked after close: %d", active)
	}

	// 3. Verify timer-driven Phase 1 -> Phase 2 promotion (0 bytes transferred, > Phase1MaxDuration)
	// and Phase 2 IdleTimeout enforcement on an idle slowloris connection.
	idleGuard := NewFallbackGuard(FallbackGuardConfig{
		DisablePerIPRateLimit: true,
		MirrorCap:             4,
		Phase1MaxDuration:     80 * time.Millisecond,
		Phase1MaxBytes:        16384,
		MaxBytesPerConn:       256 * 1024,
		IdleTimeout:           180 * time.Millisecond,
		HardDeadline:          1 * time.Second,
		DialTimeout:           2 * time.Second,
	})
	cIdle, err := idleGuard.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("idle DialContext failed: %v", err)
	}
	tpf := cIdle.(*TwoPhaseFallbackConn)
	if tpf.Phase() != 1 {
		t.Fatalf("expected initial phase 1, got %d", tpf.Phase())
	}
	time.Sleep(130 * time.Millisecond)
	if tpf.Phase() != 2 {
		t.Fatalf("expected timer-driven promotion to phase 2 after Phase1MaxDuration, got %d", tpf.Phase())
	}
	if idleGuard.Metrics.FallbackMirrorActive.Load() != 1 {
		t.Fatalf("expected FallbackMirrorActive=1 after timer promotion, got %d", idleGuard.Metrics.FallbackMirrorActive.Load())
	}
	// Read must time out promptly via IdleTimeout (180ms), NOT block forever!
	startWait := time.Now()
	var one [1]byte
	_, rErr := cIdle.Read(one[:])
	elapsed := time.Since(startWait)
	if rErr == nil {
		t.Fatalf("expected idle timeout read error, got nil")
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("IdleTimeout took too long: %v", elapsed)
	}
	_ = cIdle.Close()
	if idleGuard.Metrics.FallbackMirrorActive.Load() != 0 {
		t.Fatalf("idle mirror active leaked after close: %d", idleGuard.Metrics.FallbackMirrorActive.Load())
	}
}
