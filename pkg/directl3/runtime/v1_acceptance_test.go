package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/mycyg/directl3/pkg/directl3"
	"github.com/mycyg/directl3/pkg/directl3/transport"
)

// --- Shared Test Helpers (100% loopback / RFC 5737 / RFC 1918; zero real IPs/keys) ---

func mustKeygen(t *testing.T) directl3.KeygenResult {
	t.Helper()
	res, err := directl3.Keygen()
	if err != nil {
		t.Fatalf("Keygen failed: %v", err)
	}
	return res
}

func generateTestTLSConfig(t *testing.T, dnsName string, nextProtos []string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: nextProtos,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        cert,
		}},
	}, pool
}

func startLoopbackBorrowTarget(t *testing.T, dnsName string) (addr string, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	tlsCfg, pool := generateTestTLSConfig(t, dnsName, []string{"h2", "http/1.1"})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("borrow target listen: %v", err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhello-borrow!"))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	return ln.Addr().String(), pool, func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

func buildIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq, ack uint32, flags uint8, tos uint8, payload []byte) []byte {
	totalLen := 20 + 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	pkt[1] = tos
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = directl3.ProtoTCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], directl3.IPv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], ack)
	pkt[32] = 0x50 // 20B TCP header
	pkt[33] = flags
	binary.BigEndian.PutUint16(pkt[34:36], 65535) // window
	copy(pkt[40:], payload)
	return pkt
}

func buildIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = directl3.ProtoUDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], directl3.IPv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func buildIPv4ICMP(srcIP, dstIP [4]byte, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = directl3.ProtoICMP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], directl3.IPv4HeaderChecksum(pkt[:20]))
	pkt[20] = 8
	copy(pkt[28:], payload)
	return pkt
}

func swapIPv4TCPEcho(pkt []byte) []byte {
	out := make([]byte, len(pkt))
	copy(out, pkt)
	copy(out[12:16], pkt[16:20])
	copy(out[16:20], pkt[12:16])
	out[10] = 0
	out[11] = 0
	binary.BigEndian.PutUint16(out[10:12], directl3.IPv4HeaderChecksum(out[:20]))
	if len(out) >= 24 && (out[9] == directl3.ProtoTCP || out[9] == directl3.ProtoUDP) {
		copy(out[20:22], pkt[22:24])
		copy(out[22:24], pkt[20:22])
	}
	return out
}

func baseServerConfig(tr string, kg directl3.KeygenResult, dest string, peers []directl3.PeerConfig) directl3.Config {
	cfg := directl3.DefaultConfig()
	cfg.Mode = directl3.ModeServer
	cfg.Transport = tr
	cfg.ListenAddrs = []string{"127.0.0.1:0"}
	cfg.RealityPrivateKey = kg.PrivateKeyHex
	cfg.RealityDest = dest
	cfg.RealityServerNames = []string{"www.example.com"}
	cfg.Peers = peers
	cfg.Lanes = 5
	cfg.StatsInterval = 0
	cfg.FallbackGuard.DisablePerIPRateLimit = true
	cfg.Lifecycle.LazyDialMin = 10 * time.Millisecond
	cfg.Lifecycle.LazyDialMax = 30 * time.Millisecond
	return cfg
}

func baseClientConfig(tr, addr, peerID, tokenHex, shortID, pubKey string) directl3.Config {
	cfg := directl3.DefaultConfig()
	cfg.Mode = directl3.ModeClient
	cfg.Transport = tr
	cfg.PeerID = peerID
	cfg.TokenHex = tokenHex
	cfg.RealityPublicKey = pubKey
	cfg.RealityShortID = shortID
	cfg.RealityServerName = "www.example.com"
	cfg.Entries = []directl3.EntryConfig{{
		Name:       "entry-a",
		Addr:       addr,
		Transport:  tr,
		Priority:   1,
		ServerName: "www.example.com",
		PublicKey:  pubKey,
		ShortID:    shortID,
	}}
	cfg.Lanes = 5
	cfg.StatsInterval = 0
	cfg.Lifecycle.LazyDialMin = 10 * time.Millisecond
	cfg.Lifecycle.LazyDialMax = 30 * time.Millisecond
	return cfg
}

// --- Fault-Injecting TCP Wrapper for Authentic Wire-Level Blackhole & Delay ---

type faultTCPConn struct {
	net.Conn
	dropWrites atomic.Bool
	delayMs    atomic.Int64
}

func (f *faultTCPConn) Write(p []byte) (int, error) {
	if d := f.delayMs.Load(); d > 0 {
		time.Sleep(time.Duration(d) * time.Millisecond)
	}
	if f.dropWrites.Load() {
		// Authentic 1-way blackhole: local Write succeeds, peer receives 0 bytes, socket stays OPEN!
		return len(p), nil
	}
	return f.Conn.Write(p)
}

type laneFaultTracker struct {
	mu       sync.Mutex
	byLane   map[int]*faultTCPConn
	allConns []*faultTCPConn
	onBlock  func(laneID int, dir string, block []byte)
}

func newLaneFaultTracker() *laneFaultTracker {
	return &laneFaultTracker{
		byLane: make(map[int]*faultTCPConn),
	}
}

func (t *laneFaultTracker) dialer(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	fc := &faultTCPConn{Conn: raw}
	t.mu.Lock()
	t.allConns = append(t.allConns, fc)
	t.mu.Unlock()
	return fc, nil
}

func (t *laneFaultTracker) wrapConn(c directl3.TransportConn) directl3.TransportConn {
	return &trackedTransportConn{
		TransportConn: c,
		tracker:       t,
		laneID:        -1,
	}
}

func (t *laneFaultTracker) setLaneBlackhole(laneID int, drop bool) bool {
	t.mu.Lock()
	fc := t.byLane[laneID]
	t.mu.Unlock()
	if fc == nil {
		return false
	}
	fc.dropWrites.Store(drop)
	return true
}

func (t *laneFaultTracker) setAllDelayMs(ms int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, fc := range t.allConns {
		fc.delayMs.Store(ms)
	}
}

type trackedTransportConn struct {
	directl3.TransportConn
	tracker *laneFaultTracker
	mu      sync.Mutex
	laneID  int
}

func (c *trackedTransportConn) WriteBlock(block []byte) (int, error) {
	c.mu.Lock()
	lid := c.laneID
	c.mu.Unlock()

	if lid < 0 {
		// Inspect block #0 for CtrlLaneInit to map this exact TCP conn to its laneID.
		if entries, _, err := directl3.UnpackRawSubEntries(block); err == nil {
			for _, e := range entries {
				if e.SubType == directl3.SubControl {
					if msg, err := directl3.DecodeCtrlLaneInit(e.Payload); err == nil {
						lid = int(msg.LaneID)
						c.mu.Lock()
						c.laneID = lid
						c.mu.Unlock()
						if fc, ok := c.RawConn().(*faultTCPConn); ok {
							c.tracker.mu.Lock()
							c.tracker.byLane[lid] = fc
							c.tracker.mu.Unlock()
						}
					}
				}
			}
		}
	}
	if c.tracker.onBlock != nil {
		cp := append([]byte(nil), block...)
		c.tracker.onBlock(lid, "tx", cp)
	}
	return c.TransportConn.WriteBlock(block)
}

func (c *trackedTransportConn) ReadBlock() ([]byte, error) {
	blk, err := c.TransportConn.ReadBlock()
	if err == nil && c.tracker.onBlock != nil {
		c.mu.Lock()
		lid := c.laneID
		c.mu.Unlock()
		cp := append([]byte(nil), blk...)
		c.tracker.onBlock(lid, "rx", cp)
	}
	return blk, err
}

// ============================================================================
// TEST 01: Client Restart Dedup Exact Reuse & Stale Session Rejection
// ============================================================================

func TestV1_01_ClientRestartDedupExactReuse(t *testing.T) {
	borrowAddr, _, closeBorrow := startLoopbackBorrowTarget(t, "www.example.com")
	defer closeBorrow()

	srvKG := mustKeygen(t)
	peerKG := mustKeygen(t)
	peerIP := [4]byte{10, 88, 17, 2}
	dstIP := [4]byte{198, 51, 100, 10}

	srvCfg := baseServerConfig(directl3.TransportRealityStd, srvKG, borrowAddr, []directl3.PeerConfig{{
		ID:         "peer-restart",
		ShortID:    peerKG.ShortIDHex,
		TokenHex:   peerKG.TokenHex,
		AssignedIP: "10.88.17.2",
	}})
	srvCfg.Lanes = 3
	srvCfg.TFC.Profile = directl3.TFCProfilePerf

	srvTun := directl3.NewPipeTun("srv-tun", 1380, 512)
	srvRT, err := BuildServer(srvCfg, srvTun, nil)
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
	defer func() {
		srvCancel()
		<-srvDone
	}()

	// Collect all packets delivered to server TUN.
	var rxMu sync.Mutex
	s1Delivered := make(map[string]int)
	s2Delivered := make(map[string]int)
	staleDelivered := 0
	go func() {
		for pkt := range srvTun.OutChan() {
			if len(pkt) <= 40 {
				continue
			}
			tag := string(pkt[40:])
			rxMu.Lock()
			switch {
			case strings.HasPrefix(tag, "S1-INIT-"):
				s1Delivered[tag]++
			case strings.HasPrefix(tag, "S2-NEW-"):
				s2Delivered[tag]++
			case strings.HasPrefix(tag, "S1-LATE-"):
				staleDelivered++
			}
			rxMu.Unlock()
		}
	}()

	// --- Session 1: Client 1 with DeterministicDedupZero=true sends dedupID=1..25 ---
	cli1Cfg := baseClientConfig(directl3.TransportRealityStd, ln.Addr().String(), "peer-restart", peerKG.TokenHex, peerKG.ShortIDHex, srvKG.PublicKeyHex)
	cli1Cfg.Lanes = 3
	cli1Cfg.TFC.Profile = directl3.TFCProfilePerf
	cli1Cfg.DeterministicDedupZero = true

	cli1Tun := directl3.NewPipeTun("cli1-tun", 1380, 256)
	cli1RT, err := BuildClient(cli1Cfg, cli1Tun, nil)
	if err != nil {
		t.Fatalf("BuildClient 1: %v", err)
	}
	session1 := cli1RT.Engine.SessionID()

	cli1Ctx, cli1Cancel := context.WithCancel(context.Background())
	cli1Done := make(chan error, 1)
	go func() { cli1Done <- cli1RT.Run(cli1Ctx) }()

	waitFor(t, 5*time.Second, "client 1 lanes up", func() bool {
		return cli1RT.Engine.ActiveLaneCount() == 3 && srvRT.Engine.ActiveLaneCount() == 3
	})

	// Open an auxiliary raw REALITY connection bound to session1 (simulating a delayed
	// old-session socket that remains open in-flight during client restart!).
	rawClient, err := transport.NewRealityClient(transport.RealityClientConfig{
		PeerID:       "peer-restart",
		PublicKeyHex: srvKG.PublicKeyHex,
		ShortIDHex:   peerKG.ShortIDHex,
		TokenHex:     peerKG.TokenHex,
		ServerName:   "www.example.com",
	})
	if err != nil {
		t.Fatalf("raw RealityClient: %v", err)
	}
	defer rawClient.Close()

	staleConn, err := rawClient.Dial(srvCtx, transport.EntryTarget{Name: "primary", Address: ln.Addr().String(), ServerName: "www.example.com"})
	if err != nil {
		t.Fatalf("dial staleConn: %v", err)
	}
	defer staleConn.Close()

	tokRaw, _ := directl3.ParseTokenHex(peerKG.TokenHex)
	perfPacker, err := directl3.NewTFCPacker(directl3.TFCConfig{Profile: directl3.TFCProfilePerf}, nil)
	if err != nil {
		t.Fatal(err)
	}
	initS1, _ := directl3.EncodeCtrlLaneInit(directl3.CtrlLaneInitMsg{
		PeerID:     "peer-restart",
		TokenHMAC:  directl3.ComputeLaneInitMAC(tokRaw, "peer-restart", 2, 3, session1),
		LaneID:     2,
		TotalLanes: 3,
		SessionID:  session1,
	})
	initBlks, _ := perfPacker.PackBatch([]directl3.TFCItem{{SubType: directl3.SubControl, Data: initS1}})
	if _, err := staleConn.WriteBlock(initBlks[0]); err != nil {
		t.Fatalf("staleConn send CtrlLaneInit: %v", err)
	}

	// Send 25 dual-sent TCP SYN packets in Session 1 (exact dedupID = 1..25).
	for i := 1; i <= 25; i++ {
		pkt := buildIPv4TCP(peerIP, dstIP, uint16(40000+i), 443, uint32(i), 0, directl3.TCPFlagSYN, 0, []byte(fmt.Sprintf("S1-INIT-%02d", i)))
		if err := cli1Tun.Inject(pkt); err != nil {
			t.Fatalf("cli1 inject %d: %v", i, err)
		}
	}
	waitFor(t, 5*time.Second, "session 1 25 unique packets", func() bool {
		rxMu.Lock()
		defer rxMu.Unlock()
		return len(s1Delivered) == 25
	})

	// Stop Client 1 (server stays running; staleConn stays open representing delayed old TCP conn!).
	cli1Cancel()
	<-cli1Done

	// --- Session 2: Restart ONLY client with DeterministicDedupZero=true (exact dedupID=1..25 reuse!) ---
	cli2Cfg := cli1Cfg
	cli2Tun := directl3.NewPipeTun("cli2-tun", 1380, 256)
	cli2RT, err := BuildClient(cli2Cfg, cli2Tun, nil)
	if err != nil {
		t.Fatalf("BuildClient 2: %v", err)
	}
	session2 := cli2RT.Engine.SessionID()
	if session2 == session1 {
		t.Fatalf("client restart produced identical sessionID %x", session2)
	}

	cli2Ctx, cli2Cancel := context.WithCancel(context.Background())
	cli2Done := make(chan error, 1)
	go func() { cli2Done <- cli2RT.Run(cli2Ctx) }()
	defer func() {
		cli2Cancel()
		<-cli2Done
	}()

	waitFor(t, 5*time.Second, "client 2 lanes up & server rotated to session2", func() bool {
		pc := srvRT.Engine.PeerTable().ActiveByID("peer-restart")
		return cli2RT.Engine.ActiveLaneCount() == 3 && pc != nil && pc.SessionID() == session2 && pc.ActiveLaneCount() == 3
	})

	// (a) Attempt stale session re-adoption via a brand-new connection sending retired session1!
	reAdoptConn, err := rawClient.Dial(srvCtx, transport.EntryTarget{Name: "primary", Address: ln.Addr().String(), ServerName: "www.example.com"})
	if err != nil {
		t.Fatalf("dial reAdoptConn: %v", err)
	}
	reAdoptInit, _ := directl3.EncodeCtrlLaneInit(directl3.CtrlLaneInitMsg{
		PeerID:     "peer-restart",
		TokenHMAC:  directl3.ComputeLaneInitMAC(tokRaw, "peer-restart", 0, 3, session1),
		LaneID:     0,
		TotalLanes: 3,
		SessionID:  session1,
	})
	reAdoptBlks, _ := perfPacker.PackBatch([]directl3.TFCItem{{SubType: directl3.SubControl, Data: reAdoptInit}})
	_, _ = reAdoptConn.WriteBlock(reAdoptBlks[0])
	_ = reAdoptConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := reAdoptConn.ReadBlock(); err == nil {
		t.Fatalf("stale session re-adoption connection was NOT closed by server")
	}
	_ = reAdoptConn.Close()

	// Verify server kept session2 active!
	if pc := srvRT.Engine.PeerTable().ActiveByID("peer-restart"); pc == nil || pc.SessionID() != session2 {
		t.Fatalf("stale session corrupted active server sessionID")
	}

	// (b) Interleave delayed Session 1 frames (dedupID=1..25) BEFORE each Session 2 dual packet (dedupID=1..25)!
	for i := 1; i <= 25; i++ {
		latePkt := buildIPv4TCP(peerIP, dstIP, uint16(41000+i), 443, uint32(i), 0, directl3.TCPFlagSYN, 0, []byte(fmt.Sprintf("S1-LATE-%02d", i)))
		lateBlks, _ := perfPacker.PackBatch([]directl3.TFCItem{{SubType: directl3.SubDualIP, DedupID: uint16(i), Data: latePkt}})
		_, _ = staleConn.WriteBlock(lateBlks[0])

		newPkt := buildIPv4TCP(peerIP, dstIP, uint16(42000+i), 443, uint32(i), 0, directl3.TCPFlagSYN, 0, []byte(fmt.Sprintf("S2-NEW-%02d", i)))
		if err := cli2Tun.Inject(newPkt); err != nil {
			t.Fatalf("cli2 inject %d: %v", i, err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	waitFor(t, 5*time.Second, "all 25 session 2 packets delivered", func() bool {
		rxMu.Lock()
		defer rxMu.Unlock()
		return len(s2Delivered) == 25
	})
	// Allow any trailing dual copies to arrive and be deduplicated.
	time.Sleep(150 * time.Millisecond)

	rxMu.Lock()
	gotS2Count := len(s2Delivered)
	gotStale := staleDelivered
	for i := 1; i <= 25; i++ {
		key := fmt.Sprintf("S2-NEW-%02d", i)
		if s2Delivered[key] != 1 {
			rxMu.Unlock()
			t.Fatalf("session 2 packet %s delivered %d times, want EXACTLY 1", key, s2Delivered[key])
		}
	}
	rxMu.Unlock()

	if gotS2Count != 25 {
		t.Fatalf("delivered session 2 unique packets = %d, want 25", gotS2Count)
	}
	if gotStale != 0 {
		t.Fatalf("stale session 1 packets leaked to TUN: %d (want 0)", gotStale)
	}

	srvSnap := srvRT.Engine.Snapshot()
	if srvSnap.StaleSessionDrops < 1 {
		t.Fatalf("expected StaleSessionDrops >= 1, got %d", srvSnap.StaleSessionDrops)
	}
	if srvSnap.DedupHits < 25 {
		t.Fatalf("expected DedupHits >= 25, got %d", srvSnap.DedupHits)
	}
	t.Logf("TestV1_01 PASS: s1=25/25 s2=%d/25 (each exactly 1x) stale_leaked=%d stale_drops=%d dedup_hits=%d",
		gotS2Count, gotStale, srvSnap.StaleSessionDrops, srvSnap.DedupHits)
}

// ============================================================================
// TEST 02: Multi-Peer Isolation, Anti-Spoofing & SIGHUP Online Revocation
// ============================================================================

func TestV1_02_MultiPeerIsolationAndOnlineRevoke(t *testing.T) {
	borrowAddr, _, closeBorrow := startLoopbackBorrowTarget(t, "www.example.com")
	defer closeBorrow()

	srvKG := mustKeygen(t)
	kgA := mustKeygen(t)
	kgB := mustKeygen(t)

	ipA := [4]byte{10, 88, 17, 2}
	ipB := [4]byte{10, 88, 17, 3}
	srvIP := [4]byte{10, 88, 17, 1}

	peerA := directl3.PeerConfig{ID: "peer-a", ShortID: kgA.ShortIDHex, TokenHex: kgA.TokenHex, AssignedIP: "10.88.17.2"}
	peerB := directl3.PeerConfig{ID: "peer-b", ShortID: kgB.ShortIDHex, TokenHex: kgB.TokenHex, AssignedIP: "10.88.17.3"}

	srvCfg := baseServerConfig(directl3.TransportRealityStd, srvKG, borrowAddr, []directl3.PeerConfig{peerA, peerB})
	srvCfg.Lanes = 5
	srvCfg.TFC.Profile = directl3.TFCProfilePerf

	srvTun := directl3.NewPipeTun("srv-tun", 1380, 1024)
	srvRT, err := BuildServer(srvCfg, srvTun, nil)
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
	defer func() {
		srvCancel()
		<-srvDone
	}()

	// Server echo loop: echoes any packet received on server TUN back to its srcIP!
	var srvSawSpoof atomic.Int64
	go func() {
		for pkt := range srvTun.OutChan() {
			if len(pkt) > 40 && strings.HasPrefix(string(pkt[40:]), "SPOOF-A-AS-B") {
				srvSawSpoof.Add(1)
			}
			_ = srvTun.Inject(swapIPv4TCPEcho(pkt))
		}
	}()

	startPeerClient := func(id string, kg directl3.KeygenResult) (*ClientRuntime, *directl3.PipeTun, context.CancelFunc, <-chan error) {
		cfg := baseClientConfig(directl3.TransportRealityStd, ln.Addr().String(), id, kg.TokenHex, kg.ShortIDHex, srvKG.PublicKeyHex)
		cfg.Lanes = 5
		cfg.TFC.Profile = directl3.TFCProfilePerf
		tun := directl3.NewPipeTun(id+"-tun", 1380, 512)
		rt, err := BuildClient(cfg, tun, nil)
		if err != nil {
			t.Fatalf("BuildClient %s: %v", id, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- rt.Run(ctx) }()
		return rt, tun, cancel, done
	}

	cliA1, tunA1, cancelA1, doneA1 := startPeerClient("peer-a", kgA)
	cliB, tunB, cancelB, doneB := startPeerClient("peer-b", kgB)
	defer func() {
		cancelB()
		<-doneB
	}()

	waitFor(t, 6*time.Second, "both Peer A and Peer B connect all 5 lanes simultaneously", func() bool {
		return cliA1.Engine.ActiveLaneCount() == 5 && cliB.Engine.ActiveLaneCount() == 5 &&
			srvRT.Engine.PeerTable().ActiveByID("peer-a").ActiveLaneCount() == 5 &&
			srvRT.Engine.PeerTable().ActiveByID("peer-b").ActiveLaneCount() == 5
	})

	// Continuous background streamer on Peer B verifying 0 drops and 0 cross-peer leakage
	// throughout Peer A spoofing, Peer A restart, and Peer A online revocation!
	var (
		peerBLeak     atomic.Int64
		peerBRecv     atomic.Int64
		peerBSent     atomic.Int64
		peerBMissed   atomic.Int64
		stopBStream   = make(chan struct{})
		bStreamWg     sync.WaitGroup
		bPendingMu    sync.Mutex
		bPendingSeqs  = make(map[uint32]bool)
	)
	bStreamWg.Add(1)
	go func() {
		defer bStreamWg.Done()
		for {
			select {
			case <-stopBStream:
				return
			case pkt := <-tunB.OutChan():
				_, dst, ok := directl3.ExtractIPv4SrcDst(pkt)
				if !ok || dst != ipB {
					peerBLeak.Add(1)
					continue
				}
				if len(pkt) >= 28 {
					seq := binary.BigEndian.Uint32(pkt[24:28])
					bPendingMu.Lock()
					delete(bPendingSeqs, seq)
					bPendingMu.Unlock()
					peerBRecv.Add(1)
				}
			}
		}
	}()
	bStreamWg.Add(1)
	go func() {
		defer bStreamWg.Done()
		payload := bytes.Repeat([]byte{'B'}, 400)
		var seq uint32
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopBStream:
				return
			case <-ticker.C:
				seq++
				bPendingMu.Lock()
				bPendingSeqs[seq] = true
				bPendingMu.Unlock()
				pkt := buildIPv4TCP(ipB, srvIP, uint16(30000+(seq%8)), 9000, seq, 1, directl3.TCPFlagACK, 0, payload)
				if err := tunB.Inject(pkt); err == nil {
					peerBSent.Add(1)
				}
			}
		}
	}()

	// 1. Concurrent Peer A traffic -> verify zero cross-peer leakage on Peer A TUN.
	var peerALeak atomic.Int64
	var peerARecv atomic.Int64
	go func() {
		for pkt := range tunA1.OutChan() {
			_, dst, ok := directl3.ExtractIPv4SrcDst(pkt)
			if !ok || dst != ipA {
				peerALeak.Add(1)
			} else {
				peerARecv.Add(1)
			}
		}
	}()
	for i := uint32(1); i <= 20; i++ {
		pkt := buildIPv4TCP(ipA, srvIP, uint16(20000+(i%8)), 9000, i, 1, directl3.TCPFlagACK, 0, bytes.Repeat([]byte{'A'}, 400))
		_ = tunA1.Inject(pkt)
	}
	waitFor(t, 4*time.Second, "Peer A receives 20 echoed packets", func() bool {
		return peerARecv.Load() == 20
	})

	// 2. Spoofing test: Peer A sends 10 packets forging Peer B's srcIP (10.88.17.3)
	// AND 5 raw IPv6 packets (PeerConfig assigns IPv4 only -> must ALSO be dropped as SpoofDrops!).
	for i := uint32(1); i <= 10; i++ {
		spoof := buildIPv4TCP(ipB, srvIP, 45000, 9000, i, 1, directl3.TCPFlagACK, 0, []byte("SPOOF-A-AS-B"))
		_ = tunA1.Inject(spoof)
	}
	for i := 0; i < 5; i++ {
		ipv6Pkt := make([]byte, 56)
		ipv6Pkt[0] = 0x60 // IPv6 version 6
		binary.BigEndian.PutUint16(ipv6Pkt[4:6], 16)
		ipv6Pkt[6] = directl3.ProtoUDP
		ipv6Pkt[7] = 64
		copy(ipv6Pkt[40:], "SPOOF-A-AS-B-V6!")
		_ = tunA1.Inject(ipv6Pkt)
	}
	waitFor(t, 4*time.Second, "server drops all 10 IPv4 + 5 IPv6 spoofed packets", func() bool {
		return srvRT.Engine.Snapshot().SpoofDrops >= 15
	})
	if srvSawSpoof.Load() != 0 {
		t.Fatalf("spoofed packets leaked to server TUN: %d", srvSawSpoof.Load())
	}

	// 3. Restart ONLY Peer A while Peer B keeps streaming continuously!
	cancelA1()
	<-doneA1
	cliA2, tunA2, cancelA2, doneA2 := startPeerClient("peer-a", kgA)
	defer func() {
		cancelA2()
		<-doneA2
	}()
	waitFor(t, 5*time.Second, "restarted Peer A2 connects all 5 lanes", func() bool {
		return cliA2.Engine.ActiveLaneCount() == 5
	})
	var peerA2Recv atomic.Int64
	go func() {
		for pkt := range tunA2.OutChan() {
			_, dst, ok := directl3.ExtractIPv4SrcDst(pkt)
			if ok && dst == ipA {
				peerA2Recv.Add(1)
			}
		}
	}()
	for i := uint32(1); i <= 10; i++ {
		_ = tunA2.Inject(buildIPv4TCP(ipA, srvIP, 21000, 9000, i, 1, directl3.TCPFlagACK, 0, bytes.Repeat([]byte{'A'}, 300)))
	}
	waitFor(t, 4*time.Second, "restarted Peer A2 delivers 10 echoed packets", func() bool {
		return peerA2Recv.Load() == 10
	})

	// 4. Online Revoke Peer A (SIGHUP ReloadPeers path) while Peer B streams continuously!
	peerARevoked := peerA
	peerARevoked.Revoked = true
	revokedIDs, err := srvRT.ReloadPeers([]directl3.PeerConfig{peerARevoked, peerB})
	if err != nil {
		t.Fatalf("ReloadPeers failed: %v", err)
	}
	if len(revokedIDs) != 1 || revokedIDs[0] != "peer-a" {
		t.Fatalf("expected revokedIDs=[peer-a], got %v", revokedIDs)
	}

	// Peer A's active lanes on BOTH server and client must immediately drop to 0!
	waitFor(t, 3*time.Second, "revoked Peer A active connections immediately killed", func() bool {
		return srvRT.Engine.PeerTable().ActiveByID("peer-a") == nil && cliA2.Engine.ActiveLaneCount() == 0
	})

	// Verify fresh reconnect attempts by revoked Peer A are rejected!
	revokedDialer, err := transport.NewRealityClient(transport.RealityClientConfig{
		PeerID:       "peer-a",
		PublicKeyHex: srvKG.PublicKeyHex,
		ShortIDHex:   kgA.ShortIDHex,
		TokenHex:     kgA.TokenHex,
		ServerName:   "www.example.com",
		DialTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer revokedDialer.Close()
	if c, err := revokedDialer.Dial(srvCtx, transport.EntryTarget{Name: "p", Address: ln.Addr().String(), ServerName: "www.example.com"}); err == nil {
		_ = c.Close()
		t.Fatalf("revoked Peer A was unexpectedly allowed to reconnect!")
	}

	// Continue Peer B streaming briefly after revocation to prove zero disruption!
	time.Sleep(300 * time.Millisecond)
	close(stopBStream)
	bStreamWg.Wait()
	// Drain any final in-flight echoes on Peer B.
	drainDeadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(drainDeadline) {
		select {
		case pkt := <-tunB.OutChan():
			if len(pkt) >= 28 {
				seq := binary.BigEndian.Uint32(pkt[24:28])
				bPendingMu.Lock()
				delete(bPendingSeqs, seq)
				bPendingMu.Unlock()
				peerBRecv.Add(1)
			}
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	bPendingMu.Lock()
	peerBMissed.Store(int64(len(bPendingSeqs)))
	bPendingMu.Unlock()

	if peerALeak.Load() != 0 || peerBLeak.Load() != 0 {
		t.Fatalf("cross-peer packet leakage detected: peerA=%d peerB=%d", peerALeak.Load(), peerBLeak.Load())
	}
	if peerBSent.Load() < 20 || peerBMissed.Load() != 0 {
		t.Fatalf("Peer B suffered interruption/drops during Peer A restart & revoke: sent=%d recv=%d missed=%d",
			peerBSent.Load(), peerBRecv.Load(), peerBMissed.Load())
	}
	if srvRT.Engine.PeerTable().ActiveByID("peer-b").ActiveLaneCount() != 5 {
		t.Fatalf("Peer B lost active lanes after revoking Peer A")
	}
	t.Logf("TestV1_02 PASS: spoof_drops=%d peerB_stream=%d/%d (0 missed, 0 leakage) peerA_revoked_immediately=true",
		srvRT.Engine.Snapshot().SpoofDrops, peerBRecv.Load(), peerBSent.Load())
}

// ============================================================================
// TEST 03: Active-TX 1-Way Blackhole (<=10s) + 3 Negative Controls (0 False Kills)
// ============================================================================

func TestV1_03_OneWayBlackholeAndNoFalseKill(t *testing.T) {
	// --- Part A: Positive 1-Way Blackhole Detection with REAL Rev-2 Defaults (3s + 2*2.5s = 8.0s <= 10s) ---
	t.Run("A_ActiveTX_OneWayBlackhole_Default8s", func(t *testing.T) {
		srvKG := mustKeygen(t)
		peerKG := mustKeygen(t)
		peerIP := [4]byte{10, 88, 17, 2}
		srvIP := [4]byte{10, 88, 17, 1}

		srvCfg := baseServerConfig(directl3.TransportLowEntropy, srvKG, "", []directl3.PeerConfig{{
			ID: "peer-bh", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
		}})
		srvCfg.Lanes = 5
		srvCfg.TFC.Profile = directl3.TFCProfilePerf
		// Explicit REAL Rev-2 production defaults: TxSilenceProbe=3s, PongTimeout=2.5s, MaxMissedPongs=2!
		srvCfg.Health = directl3.DefaultHealthConfig()

		srvTun := directl3.NewPipeTun("srv-bh", 1380, 512)
		srvRT, err := BuildServer(srvCfg, srvTun, nil)
		if err != nil {
			t.Fatalf("BuildServer: %v", err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srvCtx, srvCancel := context.WithCancel(context.Background())
		defer srvCancel()
		srvDone := make(chan error, 1)
		go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
		defer func() { srvCancel(); <-srvDone }()

		// Server TUN echoes packets back to client.
		go func() {
			for pkt := range srvTun.OutChan() {
				_ = srvTun.Inject(swapIPv4TCPEcho(pkt))
			}
		}()

		tracker := newLaneFaultTracker()
		var rerouteAt atomic.Int64
		var blackholeStart atomic.Int64
		var blackholedLane, baselineTX, baselineRX atomic.Int32
		blackholedLane.Store(-1)

		tracker.onBlock = func(laneID int, dir string, block []byte) {
			if blackholeStart.Load() == 0 && bytes.Contains(block, []byte("BH-PROBE-FLOW")) {
				if dir == "tx" {
					baselineTX.Store(int32(laneID))
				} else {
					baselineRX.Store(int32(laneID))
				}
			}
			if dir != "tx" {
				return
			}
			bhStart := blackholeStart.Load()
			bhLane := int(blackholedLane.Load())
			if bhStart > 0 && bhLane >= 0 && laneID >= 0 && laneID != bhLane {
				if bytes.Contains(block, []byte("BH-PROBE-FLOW")) {
					rerouteAt.CompareAndSwap(0, time.Now().UnixNano())
				}
			}
		}

		cliCfg := baseClientConfig(directl3.TransportLowEntropy, ln.Addr().String(), "peer-bh", peerKG.TokenHex, peerKG.ShortIDHex, "")
		cliCfg.Lanes = 5
		cliCfg.TFC.Profile = directl3.TFCProfilePerf
		cliCfg.Health = directl3.DefaultHealthConfig()

		cliTun := directl3.NewPipeTun("cli-bh", 1380, 512)
		cliRT, err := BuildClient(cliCfg, cliTun, &Options{
			Dialer:   tracker.dialer,
			ConnWrap: tracker.wrapConn,
		})
		if err != nil {
			t.Fatalf("BuildClient: %v", err)
		}
		cliCtx, cliCancel := context.WithCancel(context.Background())
		cliDone := make(chan error, 1)
		go func() { cliDone <- cliRT.Run(cliCtx) }()
		defer func() { cliCancel(); <-cliDone }()

		waitFor(t, 5*time.Second, "all 5 lanes connected", func() bool {
			return cliRT.Engine.ActiveLaneCount() == 5 && srvRT.Engine.ActiveLaneCount() == 5
		})

		// Observe the actual coherent TCP binding on the wire.
		basePayload := append([]byte("BH-PROBE-FLOW-"), bytes.Repeat([]byte{'X'}, 600)...)
		probePkt := buildIPv4TCP(peerIP, srvIP, 42001, 443, 1, 1, directl3.TCPFlagACK, 0, basePayload)
		// Verify baseline echo succeeds before blackhole injection.
		if err := cliTun.Inject(probePkt); err != nil {
			t.Fatal(err)
		}
		select {
		case <-cliTun.OutChan():
		case <-time.After(3 * time.Second):
			t.Fatal("baseline echo failed before blackhole")
		}

		// Both sides probe unacknowledged writes. Let the Exit confirm its
		// baseline echo first, or its timer can close the connection before
		// the client detector under test. The initial Pong is #1 on each lane.
		pinnedLane := int(baselineRX.Load())
		if pinnedLane < 1 || pinnedLane > 4 || baselineTX.Load() < 1 {
			t.Fatalf("missing baseline Bulk traffic tx=%d rx=%d", baselineTX.Load(), pinnedLane)
		}
		waitFor(t, 5*time.Second, "baseline writes confirmed in both directions", func() bool {
			return srvRT.Engine.Snapshot().Peers[0].Lanes[pinnedLane].PongsReceived >= 2 &&
				cliRT.Engine.Snapshot().Lanes[baselineTX.Load()].PongsReceived >= 2
		})

		// Inject 100% 1-way blackhole on pinnedLane's TCP connection!
		t0 := time.Now()
		blackholedLane.Store(int32(pinnedLane))
		blackholeStart.Store(t0.UnixNano())
		if !tracker.setLaneBlackhole(pinnedLane, true) {
			t.Fatalf("failed to attach 1-way blackhole on lane %d", pinnedLane)
		}

		// Keep sending active-TX bulk packets on that exact flow every 200ms and time detection/reroute/response.
		var tDetect, tReroute, tFirstResp time.Duration
		stopSend := make(chan struct{})
		go func() {
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			var seq uint32 = 100
			for {
				select {
				case <-stopSend:
					return
				case <-ticker.C:
					seq++
					pkt := buildIPv4TCP(peerIP, srvIP, 42001, 443, seq, 1, directl3.TCPFlagACK, 0, basePayload)
					_ = cliTun.Inject(pkt)
				}
			}
		}()

		// Monitor detection & first post-blackhole app echo response (seq >= 101).
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if tDetect == 0 && cliRT.Engine.Snapshot().Lanes[pinnedLane].BlackholeCount > 0 {
				tDetect = time.Since(t0)
			}
			select {
			case pkt := <-cliTun.OutChan():
				if len(pkt) >= 28 {
					seq := binary.BigEndian.Uint32(pkt[24:28])
					if seq >= 101 && tFirstResp == 0 {
						tFirstResp = time.Since(t0)
						if tDetect == 0 && cliRT.Engine.Snapshot().Lanes[pinnedLane].BlackholeCount > 0 {
							tDetect = tFirstResp
						}
					}
				}
			default:
				time.Sleep(20 * time.Millisecond)
			}
			if tDetect > 0 && tFirstResp > 0 {
				break
			}
		}
		close(stopSend)

		if ns := rerouteAt.Load(); ns > 0 {
			tReroute = time.Unix(0, ns).Sub(t0)
		} else {
			tReroute = tFirstResp
		}

		if tDetect == 0 || tDetect > 10*time.Second {
			t.Fatalf("1-way blackhole t_detect=%v (want <= 10s)", tDetect)
		}
		if tFirstResp == 0 || tFirstResp > 10*time.Second {
			t.Fatalf("1-way blackhole t_first_app_response=%v (want <= 10s)", tFirstResp)
		}
		t.Logf("TestV1_03 Part A PASS (pinned_lane=%d): t_detect=%v t_reroute=%v t_first_app_response=%v (all <= 10s)",
			pinnedLane, tDetect.Round(time.Millisecond), tReroute.Round(time.Millisecond), tFirstResp.Round(time.Millisecond))
	})

	// --- Part B: 3 Mandatory Negative Controls (0 False Blackhole Kills!) ---
	t.Run("B_NegativeControls_ZeroFalseKills", func(t *testing.T) {
		srvKG := mustKeygen(t)
		peerKG := mustKeygen(t)
		peerIP := [4]byte{10, 88, 17, 2}
		srvIP := [4]byte{10, 88, 17, 1}

		fastHealth := directl3.HealthConfig{
			ActiveTxWindow:      400 * time.Millisecond,
			TxSilenceProbe:      350 * time.Millisecond,
			PongTimeout:         500 * time.Millisecond,
			MaxMissedPongs:      2,
			IdleKeepaliveMin:    600 * time.Millisecond,
			IdleKeepaliveMax:    900 * time.Millisecond,
			DormantKeepaliveMin: 2 * time.Second,
			DormantKeepaliveMax: 3 * time.Second,
			SojournDegradeMs:    150,
			SojournRecoverMs:    100,
			SojournWindowSize:   64,
			RTTAlpha:            0.25,
		}

		srvCfg := baseServerConfig(directl3.TransportLowEntropy, srvKG, "", []directl3.PeerConfig{{
			ID: "peer-neg", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
		}})
		srvCfg.Lanes = 5
		srvCfg.TFC.Profile = directl3.TFCProfilePerf
		srvCfg.Health = fastHealth

		srvTun := directl3.NewPipeTun("srv-neg", 1380, 1024)
		srvRT, err := BuildServer(srvCfg, srvTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srvCtx, srvCancel := context.WithCancel(context.Background())
		defer srvCancel()
		srvDone := make(chan error, 1)
		go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
		defer func() { srvCancel(); <-srvDone }()

		tracker := newLaneFaultTracker()
		var downloadLane atomic.Int32
		tracker.onBlock = func(id int, dir string, block []byte) {
			if dir == "rx" && bytes.Contains(block, []byte("DL-PROBE")) {
				downloadLane.Store(int32(id))
			}
		}
		cliCfg := baseClientConfig(directl3.TransportLowEntropy, ln.Addr().String(), "peer-neg", peerKG.TokenHex, peerKG.ShortIDHex, "")
		cliCfg.Lanes = 5
		cliCfg.TFC.Profile = directl3.TFCProfilePerf
		cliCfg.Health = fastHealth
		cliCfg.Lifecycle.DormantAfter = 30 * time.Second

		cliTun := directl3.NewPipeTun("cli-neg", 1380, 1024)
		cliRT, err := BuildClient(cliCfg, cliTun, &Options{
			Dialer:   tracker.dialer,
			ConnWrap: tracker.wrapConn,
		})
		if err != nil {
			t.Fatal(err)
		}
		cliCtx, cliCancel := context.WithCancel(context.Background())
		cliDone := make(chan error, 1)
		go func() { cliDone <- cliRT.Run(cliCtx) }()
		defer func() { cliCancel(); <-cliDone }()

		waitFor(t, 5*time.Second, "negative-control 5 lanes up", func() bool {
			return cliRT.Engine.ActiveLaneCount() == 5 && srvRT.Engine.ActiveLaneCount() == 5
		})

		// Drain server TUN in background.
		go func() {
			for range srvTun.OutChan() {
			}
		}()

		// Negative Control (a): Sustained Asymmetric Download
		// Server blasts continuous 1100B bulk packets down pinned bulk lane L;
		// Only small ACKs travel back. They cannot acknowledge server writes.
		stopClientACK := make(chan struct{})
		var cliDlRecv atomic.Int64
		go func() {
			for {
				select {
				case <-stopClientACK:
					return
				case pkt := <-cliTun.OutChan():
					cliDlRecv.Add(1)
					if len(pkt) >= 28 {
						ack := buildIPv4TCP(peerIP, srvIP, 50001, 443, 1, binary.BigEndian.Uint32(pkt[24:28])+1, directl3.TCPFlagACK, 0, nil)
						_ = cliTun.Inject(ack)
					}
				}
			}
		}()

		dlPayload := append([]byte("DL-PROBE"), bytes.Repeat([]byte{'D'}, 1092)...)
		dlEnd := time.Now().Add(2200 * time.Millisecond) // > 6x TxSilenceProbe (350ms)!
		var dlSeq uint32
		for time.Now().Before(dlEnd) {
			dlSeq++
			pkt := buildIPv4TCP(srvIP, peerIP, 443, 50001, dlSeq, 1, directl3.TCPFlagACK, 0, dlPayload)
			_ = srvTun.Inject(pkt)
			time.Sleep(15 * time.Millisecond)
		}
		close(stopClientACK)

		// Verify directed pings & pongs happened on the active bulk download lane with 0 blackholes!
		dlLane := int(downloadLane.Load())
		if dlLane < 1 || cliDlRecv.Load() == 0 {
			t.Fatal("missing download on Bulk")
		}
		srvSnapA := srvRT.Engine.Snapshot()
		cliSnapA := cliRT.Engine.Snapshot()
		if srvSnapA.BlackholeDetections != 0 || cliSnapA.BlackholeDetections != 0 || cliSnapA.LaneReconnects != 0 {
			t.Fatalf("Negative Control (a) Asymmetric Download false kill! srv_bh=%d cli_bh=%d reconnects=%d",
				srvSnapA.BlackholeDetections, cliSnapA.BlackholeDetections, cliSnapA.LaneReconnects)
		}
		if len(srvSnapA.Peers) == 0 || srvSnapA.Peers[0].Lanes[dlLane].PongsReceived < 2 {
			t.Fatalf("Negative Control (a) expected directed CtrlPing/CtrlPong on download lane %d, got %+v", dlLane, srvSnapA.Peers[0].Lanes[dlLane])
		}

		// Negative Control (b): Idle Silence Period (2.0s > 2x IdleKeepaliveMax) -> 0 false kills!
		time.Sleep(2000 * time.Millisecond)
		srvSnapB := srvRT.Engine.Snapshot()
		cliSnapB := cliRT.Engine.Snapshot()
		if srvSnapB.BlackholeDetections != 0 || cliSnapB.BlackholeDetections != 0 || cliSnapB.LaneReconnects != 0 {
			t.Fatalf("Negative Control (b) Idle Silence false kill! srv_bh=%d cli_bh=%d reconnects=%d",
				srvSnapB.BlackholeDetections, cliSnapB.BlackholeDetections, cliSnapB.LaneReconnects)
		}

		// Negative Control (c): Moderate Congestion (60ms added RTT latency + bidirectional bursts) -> 0 false kills!
		tracker.setAllDelayMs(60)
		congEnd := time.Now().Add(1800 * time.Millisecond)
		var cSeq uint32
		for time.Now().Before(congEnd) {
			cSeq++
			_ = cliTun.Inject(buildIPv4TCP(peerIP, srvIP, 51000+uint16(cSeq%4), 443, cSeq, 1, directl3.TCPFlagACK, 0, bytes.Repeat([]byte{'C'}, 900)))
			time.Sleep(30 * time.Millisecond)
		}
		tracker.setAllDelayMs(0)

		srvSnapC := srvRT.Engine.Snapshot()
		cliSnapC := cliRT.Engine.Snapshot()
		if srvSnapC.BlackholeDetections != 0 || cliSnapC.BlackholeDetections != 0 || cliSnapC.LaneReconnects != 0 {
			t.Fatalf("Negative Control (c) Moderate Congestion false kill! srv_bh=%d cli_bh=%d reconnects=%d",
				srvSnapC.BlackholeDetections, cliSnapC.BlackholeDetections, cliSnapC.LaneReconnects)
		}
		t.Logf("TestV1_03 Part B PASS: 0 false kills across (a) asymmetric_dl(lane=%d pongs=%d rx=%d), (b) idle, (c) moderate_congestion(60ms)",
			dlLane, srvSnapA.Peers[0].Lanes[dlLane].PongsReceived, cliDlRecv.Load())
	})

	// --- Part C: Continuous Peer TFC-CBR Chaff MUST NOT Mask Active-TX 1-Way Blackhole ---
	t.Run("C_CBRChaffDoesNotMaskOneWayBlackhole", func(t *testing.T) {
		srvKG := mustKeygen(t)
		peerKG := mustKeygen(t)
		peerIP := [4]byte{10, 88, 17, 2}
		srvIP := [4]byte{10, 88, 17, 1}

		fastHealth := directl3.HealthConfig{
			ActiveTxWindow:      400 * time.Millisecond,
			TxSilenceProbe:      350 * time.Millisecond,
			PongTimeout:         400 * time.Millisecond,
			MaxMissedPongs:      2,
			IdleKeepaliveMin:    5 * time.Second,
			IdleKeepaliveMax:    6 * time.Second,
			DormantKeepaliveMin: 10 * time.Second,
			DormantKeepaliveMax: 12 * time.Second,
			SojournDegradeMs:    150,
			SojournRecoverMs:    100,
			SojournWindowSize:   64,
			RTTAlpha:            0.25,
		}
		cbrTFC := directl3.DefaultTFCConfig()
		cbrTFC.Profile = directl3.TFCProfileCBR
		cbrTFC.CBRRatesBytesPerSec = []int{64 * 1024, 256 * 1024} // Continuous chaff every ~20ms!

		srvCfg := baseServerConfig(directl3.TransportLowEntropy, srvKG, "", []directl3.PeerConfig{{
			ID: "peer-cbr-bh", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
		}})
		srvCfg.Lanes = 3
		srvCfg.TFC = cbrTFC
		srvCfg.Health = fastHealth

		srvTun := directl3.NewPipeTun("srv-cbr-bh", 1380, 256)
		srvRT, err := BuildServer(srvCfg, srvTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srvCtx, srvCancel := context.WithCancel(context.Background())
		defer srvCancel()
		srvDone := make(chan error, 1)
		go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
		defer func() { srvCancel(); <-srvDone }()

		go func() {
			for range srvTun.OutChan() {
			}
		}()

		tracker := newLaneFaultTracker()
		var observed atomic.Int32
		tracker.onBlock = func(id int, dir string, b []byte) {
			if dir == "tx" && bytes.Contains(b, []byte("CBR-PROBE")) {
				observed.Store(int32(id))
			}
		}
		cliCfg := baseClientConfig(directl3.TransportLowEntropy, ln.Addr().String(), "peer-cbr-bh", peerKG.TokenHex, peerKG.ShortIDHex, "")
		cliCfg.Lanes = 3
		cliCfg.TFC = cbrTFC
		cliCfg.Health = fastHealth
		cliCfg.Lifecycle.DormantAfter = 30 * time.Second

		cliTun := directl3.NewPipeTun("cli-cbr-bh", 1380, 256)
		cliRT, err := BuildClient(cliCfg, cliTun, &Options{
			Dialer:   tracker.dialer,
			ConnWrap: tracker.wrapConn,
		})
		if err != nil {
			t.Fatal(err)
		}
		cliCtx, cliCancel := context.WithCancel(context.Background())
		cliDone := make(chan error, 1)
		go func() { cliDone <- cliRT.Run(cliCtx) }()
		defer func() { cliCancel(); <-cliDone }()

		waitFor(t, 5*time.Second, "cbr lanes connected", func() bool {
			return cliRT.Engine.ActiveLaneCount() == 3 && srvRT.Engine.ActiveLaneCount() == 3
		})

		pktSample := buildIPv4TCP(peerIP, srvIP, 44441, 443, 1, 1, directl3.TCPFlagACK, 0, append([]byte("CBR-PROBE"), bytes.Repeat([]byte{'Z'}, 600)...))
		if err := cliTun.Inject(pktSample); err != nil {
			t.Fatal(err)
		}
		waitFor(t, time.Second, "observe CBR Bulk binding", func() bool { return observed.Load() > 0 })
		pinnedLane := int(observed.Load())
		chaff := srvRT.Engine.Snapshot().TFCChaffBytes

		// Inject 1-way C->S blackhole on pinnedLane while S->C CBR chaff keeps arriving every ~20ms!
		if !tracker.setLaneBlackhole(pinnedLane, true) {
			t.Fatalf("failed to set 1-way blackhole on lane %d", pinnedLane)
		}

		t0 := time.Now()
		stopSend := make(chan struct{})
		go func() {
			tk := time.NewTicker(80 * time.Millisecond)
			defer tk.Stop()
			var seq uint32
			for {
				select {
				case <-stopSend:
					return
				case <-tk.C:
					seq++
					_ = cliTun.Inject(buildIPv4TCP(peerIP, srvIP, 44441, 443, seq, 1, directl3.TCPFlagACK, 0, bytes.Repeat([]byte{'Z'}, 600)))
				}
			}
		}()

		waitFor(t, 4*time.Second, "active-TX blackhole detected despite continuous server CBR chaff", func() bool {
			return cliRT.Engine.Snapshot().Lanes[pinnedLane].BlackholeCount >= 1 && srvRT.Engine.Snapshot().TFCChaffBytes > chaff
		})
		close(stopSend)
		t.Logf("TestV1_03 Part C PASS: 1-way blackhole on CBR lane=%d detected in %v despite continuous server chaff (srv_chaff_bytes=%d)",
			pinnedLane, time.Since(t0).Round(time.Millisecond), srvRT.Engine.Snapshot().TFCChaffBytes)
	})
}

// ============================================================================
// TEST 04: Two-Phase FallbackGuard Under 200-Probe Flood (Runtime REALITY-Std)
// ============================================================================

func TestV1_04_TwoPhaseFallbackGuardUnderProbeFlood(t *testing.T) {
	borrowAddr, _, closeBorrow := startLoopbackBorrowTarget(t, "www.example.com")
	defer closeBorrow()

	srvKG := mustKeygen(t)
	peerKG := mustKeygen(t)

	srvCfg := baseServerConfig(directl3.TransportRealityStd, srvKG, borrowAddr, []directl3.PeerConfig{{
		ID: "peer-flood-legit", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
	}})
	srvCfg.Lanes = 2
	srvCfg.FallbackGuard = directl3.FallbackGuardConfig{
		DisablePerIPRateLimit:   true,
		HandshakePoolCap:        128,
		HandshakeAcquireTimeout: 500 * time.Millisecond,
		MirrorCap:               32,
		Phase1MaxDuration:       120 * time.Millisecond,
		Phase1MaxBytes:          16 * 1024,
		MaxBytesPerConn:         256 * 1024,
		IdleTimeout:             1200 * time.Millisecond,
		HardDeadline:            2500 * time.Millisecond,
		DialTimeout:             3 * time.Second,
	}

	srvTun := directl3.NewPipeTun("srv-flood", 1380, 256)
	srvRT, err := BuildServer(srvCfg, srvTun, nil)
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
	defer func() { srvCancel(); <-srvDone }()

	legitCli, err := transport.NewRealityClient(transport.RealityClientConfig{
		PeerID:           "peer-flood-legit",
		PublicKeyHex:     srvKG.PublicKeyHex,
		ShortIDHex:       peerKG.ShortIDHex,
		TokenHex:         peerKG.TokenHex,
		ServerName:       "www.example.com",
		DialTimeout:      5 * time.Second,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer legitCli.Close()

	// 1. Baseline: 10 legitimate handshakes under zero load.
	var baseLat []time.Duration
	for i := 0; i < 10; i++ {
		start := time.Now()
		c, err := legitCli.Dial(srvCtx, transport.EntryTarget{Name: "p", Address: ln.Addr().String(), ServerName: "www.example.com"})
		if err != nil {
			t.Fatalf("baseline legit handshake %d failed: %v", i, err)
		}
		baseLat = append(baseLat, time.Since(start))
		_ = c.Close()
	}

	// 2. Launch 200 concurrent slow unauthenticated TLS probes saturating MirrorCap=32!
	const totalProbes = 200
	var probeWG sync.WaitGroup
	releaseProbes := make(chan struct{})
	for i := 0; i < totalProbes; i++ {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
				ServerName:         "www.example.com",
				InsecureSkipVerify: true,
			})
			if err != nil {
				return
			}
			defer tc.Close()
			_, _ = tc.Write([]byte("GET /slow-probe HTTP/1.1\r\nHost: www.example.com\r\n\r\n"))
			select {
			case <-releaseProbes:
			case <-time.After(1500 * time.Millisecond):
			}
		}()
	}

	// Wait until MirrorCap saturation is visibly active.
	waitFor(t, 4*time.Second, "fallback mirrors active under 200-probe flood", func() bool {
		fm := srvRT.FallbackGuard().Metrics.Snapshot()
		return fm.FallbackMirrorPeak >= 16 || fm.FallbackQuotaDrops > 0
	})

	// 3. During peak 200-probe flood, execute 20 concurrent legitimate DirectL3 handshakes!
	const legitUnderFlood = 20
	var floodLatMu sync.Mutex
	var floodLat []time.Duration
	var legitOK atomic.Int32
	var legitWG sync.WaitGroup
	for i := 0; i < legitUnderFlood; i++ {
		legitWG.Add(1)
		go func(idx int) {
			defer legitWG.Done()
			start := time.Now()
			c, err := legitCli.Dial(srvCtx, transport.EntryTarget{Name: "p", Address: ln.Addr().String(), ServerName: "www.example.com"})
			if err != nil {
				t.Errorf("legit handshake %d failed under 200-probe flood: %v", idx, err)
				return
			}
			d := time.Since(start)
			_ = c.Close()
			legitOK.Add(1)
			floodLatMu.Lock()
			floodLat = append(floodLat, d)
			floodLatMu.Unlock()
		}(i)
	}
	legitWG.Wait()
	close(releaseProbes)
	probeWG.Wait()

	// Wait for all fallback mirror slots & handshake slots to drain back to 0.
	waitFor(t, 5*time.Second, "fallback mirrors and handshake pool drain to 0", func() bool {
		fm := srvRT.FallbackGuard().Metrics.Snapshot()
		return fm.FallbackMirrorActive == 0 && fm.HandshakePoolActive == 0
	})

	snap := srvRT.Engine.Snapshot()
	if snap.FallbackMetrics == nil {
		t.Fatalf("Engine.Snapshot().FallbackMetrics is nil on reality-std server")
	}
	fm := *snap.FallbackMetrics
	if legitOK.Load() != legitUnderFlood {
		t.Fatalf("legit handshakes under flood = %d/%d, want 100%%", legitOK.Load(), legitUnderFlood)
	}
	if fm.FallbackMirrorPeak > 32 {
		t.Fatalf("FallbackMirrorPeak = %d, exceeded cap 32!", fm.FallbackMirrorPeak)
	}
	if fm.FallbackQuotaDrops == 0 {
		t.Fatalf("expected FallbackQuotaDrops > 0 under 200 slow probes, got 0")
	}

	sort.Slice(baseLat, func(i, j int) bool { return baseLat[i] < baseLat[j] })
	sort.Slice(floodLat, func(i, j int) bool { return floodLat[i] < floodLat[j] })
	t.Logf("TestV1_04 PASS: legit=%d/%d baseline_p50=%v flood_p50=%v flood_p95=%v peak_mirrors=%d/32 quota_drops=%d target_dials=%d authed=%d active_after=%d",
		legitOK.Load(), legitUnderFlood,
		baseLat[len(baseLat)/2].Round(time.Millisecond),
		floodLat[len(floodLat)/2].Round(time.Millisecond),
		floodLat[(len(floodLat)*95)/100].Round(time.Millisecond),
		fm.FallbackMirrorPeak, fm.FallbackQuotaDrops, fm.TargetDials, fm.AuthedHandshakes, fm.FallbackMirrorActive)
}

// ============================================================================
// TEST 05: REALITY Auth Identity, Revoked/Invalid Rejection & Dest Unreachable
// ============================================================================

func TestV1_05_RealityAuthIdentityAndDestUnreachable(t *testing.T) {
	borrowAddr, _, closeBorrow := startLoopbackBorrowTarget(t, "www.example.com")
	defer closeBorrow()

	srvKG := mustKeygen(t)
	kgAuth := mustKeygen(t)
	kgRevoked := mustKeygen(t)
	kgWrong := mustKeygen(t)

	// 1 & 2: Authorized peer identity match + invalid/revoked rejection.
	srvCfg := baseServerConfig(directl3.TransportRealityStd, srvKG, borrowAddr, []directl3.PeerConfig{
		{ID: "peer-authorized", ShortID: kgAuth.ShortIDHex, TokenHex: kgAuth.TokenHex, AssignedIP: "10.88.17.2"},
		{ID: "peer-revoked", ShortID: kgRevoked.ShortIDHex, TokenHex: kgRevoked.TokenHex, AssignedIP: "10.88.17.3", Revoked: true},
	})
	srvCfg.Lanes = 2
	srvCfg.TFC.Profile = directl3.TFCProfilePerf

	var authedMu sync.Mutex
	var authedPeers []string
	srvTun := directl3.NewPipeTun("srv-auth", 1380, 128)
	srvRT, err := BuildServer(srvCfg, srvTun, &Options{
		AuthCallback: func(_ context.Context, info transport.AuthInfo) error {
			authedMu.Lock()
			authedPeers = append(authedPeers, info.PeerID)
			authedMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()

	// Authorized client connects via runtime and exchanges an IP packet.
	cliCfg := baseClientConfig(directl3.TransportRealityStd, ln.Addr().String(), "peer-authorized", kgAuth.TokenHex, kgAuth.ShortIDHex, srvKG.PublicKeyHex)
	cliCfg.Lanes = 2
	cliCfg.TFC.Profile = directl3.TFCProfilePerf
	cliTun := directl3.NewPipeTun("cli-auth", 1380, 128)
	cliRT, err := BuildClient(cliCfg, cliTun, nil)
	if err != nil {
		t.Fatal(err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := make(chan error, 1)
	go func() { cliDone <- cliRT.Run(cliCtx) }()

	waitFor(t, 5*time.Second, "authorized peer connected", func() bool {
		return cliRT.Engine.ActiveLaneCount() == 2 && srvRT.Engine.PeerTable().ActiveByID("peer-authorized").ActiveLaneCount() == 2
	})

	authedMu.Lock()
	if len(authedPeers) < 2 {
		authedMu.Unlock()
		t.Fatalf("expected >=2 AuthCallback invocations, got %v", authedPeers)
	}
	for _, pid := range authedPeers {
		if pid != "peer-authorized" {
			authedMu.Unlock()
			t.Fatalf("unexpected server-verified PeerID %q, want peer-authorized", pid)
		}
	}
	authedMu.Unlock()

	// Invalid token (valid ShortID, wrong TokenHex) -> MUST fail Stage-2 auth!
	wrongTokCli, err := transport.NewRealityClient(transport.RealityClientConfig{
		PeerID: "peer-authorized", PublicKeyHex: srvKG.PublicKeyHex, ShortIDHex: kgAuth.ShortIDHex, TokenHex: kgWrong.TokenHex, ServerName: "www.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wrongTokCli.Close()
	if c, err := wrongTokCli.Dial(srvCtx, transport.EntryTarget{Name: "p", Address: ln.Addr().String(), ServerName: "www.example.com"}); err == nil {
		_ = c.Close()
		t.Fatalf("wrong-token client unexpectedly succeeded")
	}

	// Revoked peer -> MUST fail & fall back to borrow site!
	revokedCli, err := transport.NewRealityClient(transport.RealityClientConfig{
		PeerID: "peer-revoked", PublicKeyHex: srvKG.PublicKeyHex, ShortIDHex: kgRevoked.ShortIDHex, TokenHex: kgRevoked.TokenHex, ServerName: "www.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer revokedCli.Close()
	if c, err := revokedCli.Dial(srvCtx, transport.EntryTarget{Name: "p", Address: ln.Addr().String(), ServerName: "www.example.com"}); err == nil {
		_ = c.Close()
		t.Fatalf("revoked peer unexpectedly succeeded")
	}

	cliCancel()
	<-cliDone
	srvCancel()
	<-srvDone

	// 3. Unreachable RealityDest -> cleanly bounded failure, exact TargetDialFailures, 0 goroutine leaks!
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadDestAddr := closedLn.Addr().String()
	_ = closedLn.Close() // Guaranteed immediately refused loopback port!

	deadCfg := baseServerConfig(directl3.TransportRealityStd, srvKG, deadDestAddr, []directl3.PeerConfig{
		{ID: "peer-authorized", ShortID: kgAuth.ShortIDHex, TokenHex: kgAuth.TokenHex, AssignedIP: "10.88.17.2"},
	})
	deadCfg.Lanes = 1
	deadCfg.FallbackGuard.DialTimeout = 500 * time.Millisecond

	deadTun := directl3.NewPipeTun("srv-dead-dest", 1380, 64)
	deadSrvRT, err := BuildServer(deadCfg, deadTun, nil)
	if err != nil {
		t.Fatal(err)
	}
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadCtx, deadCancel := context.WithCancel(context.Background())
	deadDone := make(chan error, 1)
	go func() { deadDone <- deadSrvRT.ServeListeners(deadCtx, []net.Listener{deadLn}) }()

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	goodCli, err := transport.NewRealityClient(transport.RealityClientConfig{
		PeerID: "peer-authorized", PublicKeyHex: srvKG.PublicKeyHex, ShortIDHex: kgAuth.ShortIDHex, TokenHex: kgAuth.TokenHex, ServerName: "www.example.com",
		DialTimeout: 2 * time.Second, HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer goodCli.Close()

	const attempts = 10
	for i := 0; i < attempts; i++ {
		if c, err := goodCli.Dial(deadCtx, transport.EntryTarget{Name: "p", Address: deadLn.Addr().String(), ServerName: "www.example.com"}); err == nil {
			_ = c.Close()
			t.Fatalf("attempt %d unexpectedly succeeded with unreachable Dest", i)
		}
	}

	waitFor(t, 3*time.Second, "unreachable dest pools settle to 0", func() bool {
		fm := deadSrvRT.FallbackGuard().Metrics.Snapshot()
		return fm.TargetDialFailures == attempts && fm.FallbackMirrorActive == 0 && fm.HandshakePoolActive == 0
	})

	deadCancel()
	<-deadDone

	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+6 {
		t.Fatalf("goroutine leak after unreachable Dest test: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
	fm := deadSrvRT.FallbackGuard().Metrics.Snapshot()
	t.Logf("TestV1_05 PASS: authed_peer=peer-authorized wrong_token/revoked=rejected unreachable_dest_dial_fails=%d/%d active_mirrors=%d goroutines(before=%d,after=%d)",
		fm.TargetDialFailures, attempts, fm.FallbackMirrorActive, baseGoroutines, afterGoroutines)
}

// ============================================================================
// TEST 06: Pure RFC 9484 CONNECT-IP Compliance (Context ID 0x00 Purity)
// ============================================================================

func TestV1_06_RFC9484ConnectIPCompliance(t *testing.T) {
	srvKG := mustKeygen(t)
	peerKG := mustKeygen(t)
	peerIP := [4]byte{10, 88, 17, 2}
	srvIP := [4]byte{10, 88, 17, 1}

	srvTLS, certPool := generateTestTLSConfig(t, "www.example.com", []string{"h2"})
	cliTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "www.example.com",
		RootCAs:    certPool,
		NextProtos: []string{"h2"},
	}

	srvCfg := baseServerConfig(directl3.TransportConnectIP, srvKG, "", []directl3.PeerConfig{{
		ID: "peer-rfc9484", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
	}})
	srvCfg.Lanes = 1
	// Deliberately configure stealth-bucket TFC to PROVE connect-ip mode strictly bypasses TFC/chaff!
	srvCfg.TFC.Profile = directl3.TFCProfileStealthBucket

	srvTun := directl3.NewPipeTun("srv-cip", 1380, 256)
	var wireViolations atomic.Int64
	var wireBlocksChecked atomic.Int64
	auditWrap := func(c directl3.TransportConn) directl3.TransportConn {
		return &connectIPAuditConn{
			TransportConn: c,
			violations:    &wireViolations,
			checked:       &wireBlocksChecked,
		}
	}

	srvRT, err := BuildServer(srvCfg, srvTun, &Options{
		TLSConfig: srvTLS,
		ConnWrap:  auditWrap,
	})
	if err != nil {
		t.Fatalf("BuildServer connect-ip: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
	defer func() { srvCancel(); <-srvDone }()

	// Part A: Full runtime Client <-> runtime Server E2E verification.
	cliCfg := baseClientConfig(directl3.TransportConnectIP, ln.Addr().String(), "peer-rfc9484", peerKG.TokenHex, peerKG.ShortIDHex, "")
	cliCfg.Lanes = 1
	cliCfg.TFC.Profile = directl3.TFCProfileStealthBucket

	cliTun := directl3.NewPipeTun("cli-cip", 1380, 256)
	cliRT, err := BuildClient(cliCfg, cliTun, &Options{
		TLSConfig: cliTLS,
		ConnWrap:  auditWrap,
	})
	if err != nil {
		t.Fatalf("BuildClient connect-ip: %v", err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := make(chan error, 1)
	go func() { cliDone <- cliRT.Run(cliCtx) }()

	waitFor(t, 5*time.Second, "connect-ip client & server connected", func() bool {
		return cliRT.Engine.ActiveLaneCount() == 1 && srvRT.Engine.ActiveLaneCount() == 1
	})

	// Send diverse packet types (TCP SYN, DNS, small ACK, 1380B bulk, ICMP) client -> server -> client.
	testPkts := [][]byte{
		buildIPv4TCP(peerIP, srvIP, 41001, 443, 1, 0, directl3.TCPFlagSYN, 0, nil),
		buildIPv4UDP(peerIP, srvIP, 53001, 53, []byte("dns-query-payload-12345678")),
		buildIPv4TCP(peerIP, srvIP, 41001, 443, 2, 1, directl3.TCPFlagACK, 0, nil),
		buildIPv4TCP(peerIP, srvIP, 41001, 443, 3, 1, directl3.TCPFlagACK, 0, bytes.Repeat([]byte{0x5c}, 1340)),
		buildIPv4ICMP(peerIP, srvIP, bytes.Repeat([]byte{0x77}, 120)),
	}
	for i, pkt := range testPkts {
		if err := cliTun.Inject(pkt); err != nil {
			t.Fatalf("inject pkt %d: %v", i, err)
		}
		select {
		case got := <-srvTun.OutChan():
			if !bytes.Equal(got, pkt) {
				t.Fatalf("c2s pkt %d modified on wire (len got=%d want=%d)", i, len(got), len(pkt))
			}
			// Echo back server -> client.
			reply := swapIPv4TCPEcho(got)
			if err := srvTun.Inject(reply); err != nil {
				t.Fatalf("srv inject reply %d: %v", i, err)
			}
			select {
			case gotReply := <-cliTun.OutChan():
				if !bytes.Equal(gotReply, reply) {
					t.Fatalf("s2c reply %d modified on wire", i)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for s2c reply %d", i)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for c2s pkt %d", i)
		}
	}
	cliCancel()
	<-cliDone

	// Part B: Independent raw HTTP/2 + RFC 9297/9484 CapsuleParser audit directly against live runtime server!
	rawTLS, err := tls.Dial("tcp", ln.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("independent TLS dial: %v", err)
	}
	defer rawTLS.Close()
	if _, err := rawTLS.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(rawTLS)
	bw := bufio.NewWriter(rawTLS)
	fr := http2.NewFramer(bw, br)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

	_ = fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
	var hbuf bytes.Buffer
	henc := hpack.NewEncoder(&hbuf)
	for _, kv := range [][2]string{
		{":method", "CONNECT"},
		{":protocol", "connect-ip"},
		{":scheme", "https"},
		{":authority", "www.example.com"},
		{":path", "/.well-known/masque/ip/*/*/"},
		{"capsule-protocol", "?1"},
		{"authorization", "Bearer " + peerKG.TokenHex},
		{"x-directl3-peer", "peer-rfc9484"},
	} {
		_ = henc.WriteField(hpack.HeaderField{Name: kv[0], Value: kv[1]})
	}
	_ = fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hbuf.Bytes(),
		EndStream:     false,
		EndHeaders:    true,
	})
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}

	// Read until 200 OK headers arrive.
	got200 := false
	for !got200 {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("independent h2 handshake read: %v", err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
				_ = bw.Flush()
			}
		case *http2.MetaHeadersFrame:
			if f.PseudoValue("status") != "200" {
				t.Fatalf("expected 200 status, got %q", f.PseudoValue("status"))
			}
			got200 = true
		}
	}

	// Inject 3 raw IPv4 packets into live server TUN and parse raw HTTP/2 DATA bytes via independent CapsuleParser!
	var dataWire bytes.Buffer
	expectedSrvPkts := [][]byte{
		buildIPv4TCP(srvIP, peerIP, 443, 52000, 10, 1, directl3.TCPFlagSYN|directl3.TCPFlagACK, 0, nil),
		buildIPv4UDP(srvIP, peerIP, 53, 52001, []byte("independent-capsule-audit-dns")),
		buildIPv4TCP(srvIP, peerIP, 443, 52000, 11, 2, directl3.TCPFlagACK, 0, bytes.Repeat([]byte{0x42}, 1000)),
	}
	for _, p := range expectedSrvPkts {
		if err := srvTun.Inject(p); err != nil {
			t.Fatal(err)
		}
	}

	_ = rawTLS.SetReadDeadline(time.Now().Add(3 * time.Second))
	parser := transport.NewCapsuleParser(&dataWire)
	parsed := 0
	for parsed < len(expectedSrvPkts) {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("read h2 DATA frame: %v", err)
		}
		df, ok := f.(*http2.DataFrame)
		if !ok {
			continue
		}
		dataWire.Write(df.Data())
		for dataWire.Len() > 0 && parsed < len(expectedSrvPkts) {
			capFrame, err := parser.NextCapsule()
			if err != nil {
				break
			}
			if capFrame.Type != transport.CapsuleTypeDatagram {
				t.Fatalf("unexpected non-DATAGRAM capsule type 0x%x", capFrame.Type)
			}
			ctxID, ipPkt, err := transport.DecodeIPDatagramCapsule(capFrame)
			if err != nil {
				t.Fatalf("RFC 9484 capsule validation failed: %v", err)
			}
			if ctxID != transport.ConnectIPContextIDRawIP {
				t.Fatalf("unexpected Context ID 0x%x (want 0x00)", ctxID)
			}
			if !bytes.Equal(ipPkt, expectedSrvPkts[parsed]) {
				t.Fatalf("capsule %d IP payload mismatch", parsed)
			}
			parsed++
		}
	}

	if wireViolations.Load() != 0 {
		t.Fatalf("detected %d non-raw-IP violations in connect-ip mode", wireViolations.Load())
	}
	t.Logf("TestV1_06 PASS: runtime_checked_blocks=%d violations=0 independent_h2_capsules_verified=%d/%d (strict Context ID 0x00 raw IP)",
		wireBlocksChecked.Load(), parsed, len(expectedSrvPkts))
}

type connectIPAuditConn struct {
	directl3.TransportConn
	violations *atomic.Int64
	checked    *atomic.Int64
}

func (a *connectIPAuditConn) WriteBlock(block []byte) (int, error) {
	a.checked.Add(1)
	if err := transport.ValidateRawIPPacket(block); err != nil {
		a.violations.Add(1)
	}
	return a.TransportConn.WriteBlock(block)
}

func (a *connectIPAuditConn) ReadBlock() ([]byte, error) {
	blk, err := a.TransportConn.ReadBlock()
	if err == nil {
		a.checked.Add(1)
		if vErr := transport.ValidateRawIPPacket(blk); vErr != nil {
			a.violations.Add(1)
		}
	}
	return blk, err
}

// ============================================================================
// TEST 07: TFC Shaping (stealth-bucket & tfc-cbr) + Dormant Modes (keep_lane0 & close_all)
// ============================================================================

func TestV1_07_TFCShapingAndDormantModes(t *testing.T) {
	// --- Part A: TFC stealth-bucket & tfc-cbr strict wire block invariants + lossless reassembly ---
	for _, tc := range []struct {
		name           string
		profile        string
		allowedBuckets map[int]bool
		pktCount       int
	}{
		{
			name:           "A1_StealthBucket",
			profile:        directl3.TFCProfileStealthBucket,
			allowedBuckets: map[int]bool{256: true, 512: true, 1024: true, 1424: true},
			pktCount:       50,
		},
		{
			name:           "A2_TFCCBR_Fixed1424",
			profile:        directl3.TFCProfileCBR,
			allowedBuckets: map[int]bool{1424: true},
			pktCount:       30,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvKG := mustKeygen(t)
			peerKG := mustKeygen(t)
			peerIP := [4]byte{10, 88, 17, 2}
			srvIP := [4]byte{10, 88, 17, 1}

			tfcCfg := directl3.DefaultTFCConfig()
			tfcCfg.Profile = tc.profile
			tfcCfg.CBRRatesBytesPerSec = []int{128 * 1024, 512 * 1024}
			tfcCfg.CBRStepIntervalMin = 5 * time.Second
			tfcCfg.CBRStepIntervalMax = 10 * time.Second

			srvCfg := baseServerConfig(directl3.TransportLowEntropy, srvKG, "", []directl3.PeerConfig{{
				ID: "peer-tfc", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
			}})
			srvCfg.Lanes = 3
			srvCfg.TFC = tfcCfg

			srvTun := directl3.NewPipeTun("srv-tfc", 1380, 512)
			srvRT, err := BuildServer(srvCfg, srvTun, nil)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srvCtx, srvCancel := context.WithCancel(context.Background())
			defer srvCancel()
			srvDone := make(chan error, 1)
			go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
			defer func() { srvCancel(); <-srvDone }()

			var (
				blkMu          sync.Mutex
				totalBlocks    int
				badBlockSizes  []int
			)
			tracker := newLaneFaultTracker()
			tracker.onBlock = func(_ int, dir string, blk []byte) {
				if dir != "tx" {
					return
				}
				blkMu.Lock()
				totalBlocks++
				if !tc.allowedBuckets[len(blk)] {
					badBlockSizes = append(badBlockSizes, len(blk))
				}
				blkMu.Unlock()
			}

			cliCfg := baseClientConfig(directl3.TransportLowEntropy, ln.Addr().String(), "peer-tfc", peerKG.TokenHex, peerKG.ShortIDHex, "")
			cliCfg.Lanes = 3
			cliCfg.TFC = tfcCfg
			cliTun := directl3.NewPipeTun("cli-tfc", 1380, 512)
			cliRT, err := BuildClient(cliCfg, cliTun, &Options{ConnWrap: tracker.wrapConn})
			if err != nil {
				t.Fatal(err)
			}
			cliCtx, cliCancel := context.WithCancel(context.Background())
			cliDone := make(chan error, 1)
			go func() { cliDone <- cliRT.Run(cliCtx) }()
			defer func() { cliCancel(); <-cliDone }()

			waitFor(t, 5*time.Second, "tfc lanes connected", func() bool {
				return cliRT.Engine.ActiveLaneCount() == 3 && srvRT.Engine.ActiveLaneCount() == 3
			})

			// Send varied IPv4 sizes (40B .. 1380B, including cross-block fragmented packets!).
			expected := make(map[uint32][]byte, tc.pktCount)
			sizes := []int{0, 12, 80, 210, 480, 900, 1340} // +40B IP/TCP hdr = 40..1380B
			for i := 1; i <= tc.pktCount; i++ {
				pLen := sizes[i%len(sizes)]
				payload := make([]byte, pLen)
				for j := range payload {
					payload[j] = byte((i*31 + j) & 0xff)
				}
				pkt := buildIPv4TCP(peerIP, srvIP, uint16(43000+(i%5)), 443, uint32(i), 1, directl3.TCPFlagACK, 0, payload)
				expected[uint32(i)] = pkt
				if err := cliTun.Inject(pkt); err != nil {
					t.Fatal(err)
				}
			}

			gotMap := make(map[uint32][]byte, tc.pktCount)
			deadline := time.After(6 * time.Second)
			for len(gotMap) < tc.pktCount {
				select {
				case pkt := <-srvTun.OutChan():
					if len(pkt) < 28 {
						t.Fatalf("corrupt short packet len=%d", len(pkt))
					}
					seq := binary.BigEndian.Uint32(pkt[24:28])
					if !bytes.Equal(pkt, expected[seq]) {
						t.Fatalf("packet seq=%d reassembly corruption! got len=%d want len=%d", seq, len(pkt), len(expected[seq]))
					}
					gotMap[seq] = pkt
				case <-deadline:
					t.Fatalf("timed out waiting for TFC packets: got %d/%d", len(gotMap), tc.pktCount)
				}
			}

			blkMu.Lock()
			tb := totalBlocks
			bad := append([]int(nil), badBlockSizes...)
			blkMu.Unlock()
			if len(bad) > 0 {
				t.Fatalf("profile %s emitted disallowed wire block sizes: %v", tc.profile, bad)
			}
			sn := cliRT.Engine.Snapshot()
			t.Logf("TestV1_07 %s PASS: pkts=%d/%d (0 corruption) wire_blocks=%d payload=%dB chaff=%dB expansion=%.2fx",
				tc.name, len(gotMap), tc.pktCount, tb, sn.TFCPayloadBytes, sn.TFCChaffBytes, sn.TFCExpansionRatio)
		})
	}

	// --- Part B1: Dormant Mode "keep_lane0" (Bidirectional Client + Server Wake + 24h Overhead) ---
	t.Run("B1_Dormant_KeepLane0_BidirWake", func(t *testing.T) {
		srvKG := mustKeygen(t)
		peerKG := mustKeygen(t)
		peerIP := [4]byte{10, 88, 17, 2}
		srvIP := [4]byte{10, 88, 17, 1}

		srvCfg := baseServerConfig(directl3.TransportLowEntropy, srvKG, "", []directl3.PeerConfig{{
			ID: "peer-d1", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
		}})
		srvCfg.Lanes = 3
		srvCfg.TFC.Profile = directl3.TFCProfileStealthBucket

		srvTun := directl3.NewPipeTun("srv-d1", 1380, 128)
		srvRT, err := BuildServer(srvCfg, srvTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srvCtx, srvCancel := context.WithCancel(context.Background())
		defer srvCancel()
		srvDone := make(chan error, 1)
		go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
		defer func() { srvCancel(); <-srvDone }()

		cliCfg := baseClientConfig(directl3.TransportLowEntropy, ln.Addr().String(), "peer-d1", peerKG.TokenHex, peerKG.ShortIDHex, "")
		cliCfg.Lanes = 3
		cliCfg.TFC.Profile = directl3.TFCProfileStealthBucket
		cliCfg.Lifecycle.DormantMode = directl3.DormantModeKeepLane0
		cliCfg.Lifecycle.DormantAfter = 350 * time.Millisecond
		cliCfg.Lifecycle.DormantKeepaliveMin = 200 * time.Millisecond
		cliCfg.Lifecycle.DormantKeepaliveMax = 300 * time.Millisecond
		cliCfg.Health.DormantKeepaliveMin = 200 * time.Millisecond
		cliCfg.Health.DormantKeepaliveMax = 300 * time.Millisecond

		cliTun := directl3.NewPipeTun("cli-d1", 1380, 128)
		cliRT, err := BuildClient(cliCfg, cliTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		cliCtx, cliCancel := context.WithCancel(context.Background())
		cliDone := make(chan error, 1)
		go func() { cliDone <- cliRT.Run(cliCtx) }()
		defer func() { cliCancel(); <-cliDone }()

		waitFor(t, 4*time.Second, "keep_lane0 enters dormant with Lane 0 open and bulk lanes closed", func() bool {
			sn := cliRT.Engine.Snapshot()
			return sn.DormantActive && sn.ActiveLanes == 1 && !cliRT.Engine.DormantController().StandbyProbesAllowed()
		})

		// 1. Server-initiated wake: inject packet from SERVER TUN while client is dormant!
		srvWakePkt := buildIPv4TCP(srvIP, peerIP, 443, 55001, 1, 1, directl3.TCPFlagACK, 0, []byte("SERVER-WAKE-PAYLOAD"))
		if err := srvTun.Inject(srvWakePkt); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-cliTun.OutChan():
			if !bytes.Equal(got, srvWakePkt) {
				t.Fatalf("server-wake packet mismatch")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("keep_lane0 failed server-initiated wake!")
		}
		waitFor(t, 4*time.Second, "client wakes & redials bulk lanes after server-initiated wake", func() bool {
			sn := cliRT.Engine.Snapshot()
			return !sn.DormantActive && sn.ActiveLanes == 3
		})

		// Wait to re-enter dormant, then verify Client-initiated wake too!
		waitFor(t, 4*time.Second, "re-enter keep_lane0 dormant", func() bool {
			sn := cliRT.Engine.Snapshot()
			return sn.DormantActive && sn.ActiveLanes == 1
		})
		cliWakePkt := buildIPv4TCP(peerIP, srvIP, 55001, 443, 2, 2, directl3.TCPFlagACK, 0, []byte("CLIENT-WAKE-PAYLOAD"))
		if err := cliTun.Inject(cliWakePkt); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-srvTun.OutChan():
			if !bytes.Equal(got, cliWakePkt) {
				t.Fatalf("client-wake packet mismatch")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("keep_lane0 failed client-initiated wake!")
		}

		proj24h := directl3.EstimateDormant24hBytes(directl3.DormantModeKeepLane0, 75*time.Second, 256+22, 256+22)
		t.Logf("TestV1_07 B1 PASS (keep_lane0): server_wake=OK client_wake=OK projected_24h_bidir_bytes=%d (%.2f KiB/day)",
			proj24h, float64(proj24h)/1024.0)
	})

	// --- Part B2: Dormant Mode "close_all" (0 B/s Idle + Client Cold Wake) ---
	t.Run("B2_Dormant_CloseAll_ClientColdWake", func(t *testing.T) {
		srvKG := mustKeygen(t)
		peerKG := mustKeygen(t)
		peerIP := [4]byte{10, 88, 17, 2}
		srvIP := [4]byte{10, 88, 17, 1}

		srvCfg := baseServerConfig(directl3.TransportLowEntropy, srvKG, "", []directl3.PeerConfig{{
			ID: "peer-d2", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
		}})
		srvCfg.Lanes = 3
		srvCfg.TFC.Profile = directl3.TFCProfileStealthBucket

		srvTun := directl3.NewPipeTun("srv-d2", 1380, 128)
		srvRT, err := BuildServer(srvCfg, srvTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srvCtx, srvCancel := context.WithCancel(context.Background())
		defer srvCancel()
		srvDone := make(chan error, 1)
		go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{ln}) }()
		defer func() { srvCancel(); <-srvDone }()

		cliCfg := baseClientConfig(directl3.TransportLowEntropy, ln.Addr().String(), "peer-d2", peerKG.TokenHex, peerKG.ShortIDHex, "")
		cliCfg.Lanes = 3
		cliCfg.TFC.Profile = directl3.TFCProfileStealthBucket
		cliCfg.Lifecycle.DormantMode = directl3.DormantModeCloseAll
		cliCfg.Lifecycle.DormantAfter = 350 * time.Millisecond

		cliTun := directl3.NewPipeTun("cli-d2", 1380, 128)
		cliRT, err := BuildClient(cliCfg, cliTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		cliCtx, cliCancel := context.WithCancel(context.Background())
		cliDone := make(chan error, 1)
		go func() { cliDone <- cliRT.Run(cliCtx) }()
		defer func() { cliCancel(); <-cliDone }()

		waitFor(t, 4*time.Second, "close_all enters dormant with 0 active lanes", func() bool {
			sn := cliRT.Engine.Snapshot()
			return sn.DormantActive && sn.ActiveLanes == 0 && srvRT.Engine.PeerTable().ActiveByID("peer-d2").ActiveLaneCount() == 0
		})

		// Server-initiated packet during close_all sleep cannot wake (expected & documented).
		_ = srvTun.Inject(buildIPv4TCP(srvIP, peerIP, 443, 55002, 1, 1, directl3.TCPFlagACK, 0, []byte("DROPPED-IN-CLOSE-ALL")))
		waitFor(t, 2*time.Second, "server records NoHealthyConnDrops while peer in close_all sleep", func() bool {
			return srvRT.Engine.Snapshot().NoHealthyConnDrops >= 1
		})

		// Client cold wake: inject packet on CLIENT TUN -> cold-dials Lane 0 & delivers cleanly!
		coldWakePkt := buildIPv4TCP(peerIP, srvIP, 55002, 443, 2, 1, directl3.TCPFlagACK, 0, []byte("CLIENT-COLD-WAKE-OK"))
		if err := cliTun.Inject(coldWakePkt); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-srvTun.OutChan():
			if !bytes.Equal(got, coldWakePkt) {
				t.Fatalf("client cold-wake packet mismatch")
			}
		case <-time.After(4 * time.Second):
			t.Fatal("close_all failed client-initiated cold wake!")
		}
		waitFor(t, 4*time.Second, "client exited dormant and reconnected lanes", func() bool {
			sn := cliRT.Engine.Snapshot()
			return !sn.DormantActive && sn.ActiveLanes >= 1
		})

		proj24h := directl3.EstimateDormant24hBytes(directl3.DormantModeCloseAll, 75*time.Second, 278, 278)
		if proj24h != 0 {
			t.Fatalf("close_all 24h bytes = %d, want 0", proj24h)
		}
		t.Logf("TestV1_07 B2 PASS (close_all): idle_active_lanes=0 client_cold_wake=OK projected_24h_bytes=0")
	})
}

// ============================================================================
// TEST 08: Multi-Entry Failover Raw Single-Stream TCP Continuity (0 Auto-Reconnect)
// ============================================================================

// killableListener wraps a net.Listener so tests can simulate a sudden hard-cut
// of an entry endpoint (immediately closing all accepted connections AND refusing new dials).
type killableListener struct {
	net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func newKillableListener(t *testing.T) *killableListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &killableListener{
		Listener: ln,
		conns:    make(map[net.Conn]struct{}),
	}
}

func (k *killableListener) Accept() (net.Conn, error) {
	c, err := k.Listener.Accept()
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.conns[c] = struct{}{}
	k.mu.Unlock()
	return c, nil
}

func (k *killableListener) HardCut() {
	_ = k.Listener.Close()
	k.mu.Lock()
	for c := range k.conns {
		_ = c.Close()
	}
	k.conns = make(map[net.Conn]struct{})
	k.mu.Unlock()
}

// rawSingleTCPClient & rawSingleTCPServer implement an RFC 793 in-memory single-stream
// TCP endpoint over PipeTun with RTO retransmission and ZERO auto-reconnect!
// Any duplicate SYN or RST after handshake immediately fails the test.
type rawTCPEchoServer struct {
	t               *testing.T
	tun             *directl3.PipeTun
	srvIP           [4]byte
	cliIP           [4]byte
	srvPort         uint16
	cliPort         uint16
	established     atomic.Bool
	unexpected      atomic.Int32
	expectedSeq     uint32
	sendSeq         uint32
	lastEchoSeq     uint32
	lastEchoPayload []byte
}

func (s *rawTCPEchoServer) run(ctx context.Context) {
	s.sendSeq = 50000
	for {
		select {
		case <-ctx.Done():
			return
		case pkt := <-s.tun.OutChan():
			if len(pkt) < 40 || pkt[9] != directl3.ProtoTCP {
				continue
			}
			src, dst, ok := directl3.ExtractIPv4SrcDst(pkt)
			if !ok || src != s.cliIP || dst != s.srvIP {
				continue
			}
			sport := binary.BigEndian.Uint16(pkt[20:22])
			dport := binary.BigEndian.Uint16(pkt[22:24])
			if sport != s.cliPort || dport != s.srvPort {
				continue
			}
			seq := binary.BigEndian.Uint32(pkt[24:28])
			flags := pkt[33]
			payload := pkt[40:]

			if (flags & directl3.TCPFlagRST) != 0 {
				s.unexpected.Add(1)
				return
			}
			if (flags & directl3.TCPFlagSYN) != 0 {
				if s.established.Load() {
					// Auto-reconnect is strictly forbidden!
					s.unexpected.Add(1)
					return
				}
				s.expectedSeq = seq + 1
				synAck := buildIPv4TCP(s.srvIP, s.cliIP, s.srvPort, s.cliPort, s.sendSeq, s.expectedSeq, directl3.TCPFlagSYN|directl3.TCPFlagACK, 0, nil)
				s.sendSeq++
				_ = s.tun.Inject(synAck)
				continue
			}
			if !s.established.Load() && (flags&directl3.TCPFlagACK) != 0 && len(payload) == 0 {
				s.established.Store(true)
				continue
			}
			if len(payload) == 0 {
				continue
			}
			// In-order segment delivery vs duplicate retransmission handling.
			if seq == s.expectedSeq {
				s.expectedSeq += uint32(len(payload))
				// Echo exact payload back on server's single TCP stream!
				s.lastEchoSeq = s.sendSeq
				s.lastEchoPayload = append([]byte(nil), payload...)
				echoSeg := buildIPv4TCP(s.srvIP, s.cliIP, s.srvPort, s.cliPort, s.sendSeq, s.expectedSeq, directl3.TCPFlagPSH|directl3.TCPFlagACK, 0, payload)
				s.sendSeq += uint32(len(payload))
				_ = s.tun.Inject(echoSeg)
			} else if seq < s.expectedSeq && len(s.lastEchoPayload) > 0 {
				// Client retransmitted because our echo reply was lost in-flight during hard-cut:
				// retransmit the exact same server TCP segment with its original sequence number!
				reEcho := buildIPv4TCP(s.srvIP, s.cliIP, s.srvPort, s.cliPort, s.lastEchoSeq, s.expectedSeq, directl3.TCPFlagPSH|directl3.TCPFlagACK, 0, s.lastEchoPayload)
				_ = s.tun.Inject(reEcho)
			}
		}
	}
}

type rawTCPClient struct {
	tun         *directl3.PipeTun
	cliIP       [4]byte
	srvIP       [4]byte
	cliPort     uint16
	srvPort     uint16
	nextSeq     uint32
	expectedSrv uint32
}

func (c *rawTCPClient) handshake(t *testing.T) {
	t.Helper()
	c.nextSeq = 1000
	syn := buildIPv4TCP(c.cliIP, c.srvIP, c.cliPort, c.srvPort, c.nextSeq, 0, directl3.TCPFlagSYN, 0, nil)
	if err := c.tun.Inject(syn); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(4 * time.Second)
	for {
		select {
		case pkt := <-c.tun.OutChan():
			if len(pkt) < 40 || pkt[9] != directl3.ProtoTCP {
				continue
			}
			flags := pkt[33]
			if (flags & (directl3.TCPFlagSYN | directl3.TCPFlagACK)) == (directl3.TCPFlagSYN | directl3.TCPFlagACK) {
				srvSeq := binary.BigEndian.Uint32(pkt[24:28])
				c.nextSeq++
				c.expectedSrv = srvSeq + 1
				ack := buildIPv4TCP(c.cliIP, c.srvIP, c.cliPort, c.srvPort, c.nextSeq, c.expectedSrv, directl3.TCPFlagACK, 0, nil)
				if err := c.tun.Inject(ack); err != nil {
					t.Fatal(err)
				}
				return
			}
		case <-deadline:
			t.Fatal("raw TCP 3-way handshake timed out")
		}
	}
}

// sendAndVerifyEcho sends one ordered chunk on the single established raw TCP
// stream, retransmitting via RTO on in-flight packet loss (NO reconnect!), and
// returns the observed round-trip / stall duration.
func (c *rawTCPClient) sendAndVerifyEcho(t *testing.T, chunk []byte, maxWait time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	segSeq := c.nextSeq
	seg := buildIPv4TCP(c.cliIP, c.srvIP, c.cliPort, c.srvPort, segSeq, c.expectedSrv, directl3.TCPFlagPSH|directl3.TCPFlagACK, 0, chunk)
	if err := c.tun.Inject(seg); err != nil {
		t.Fatal(err)
	}

	rto := time.NewTicker(180 * time.Millisecond)
	defer rto.Stop()
	deadline := time.After(maxWait)

	for {
		select {
		case pkt := <-c.tun.OutChan():
			if len(pkt) < 40 || pkt[9] != directl3.ProtoTCP {
				continue
			}
			src, dst, ok := directl3.ExtractIPv4SrcDst(pkt)
			if !ok || src != c.srvIP || dst != c.cliIP {
				continue
			}
			if binary.BigEndian.Uint16(pkt[20:22]) != c.srvPort || binary.BigEndian.Uint16(pkt[22:24]) != c.cliPort {
				continue
			}
			if (pkt[33]&directl3.TCPFlagRST) != 0 || (pkt[33]&directl3.TCPFlagSYN) != 0 {
				t.Fatalf("unexpected TCP RST/SYN on single stream!")
			}
			payload := pkt[40:]
			srvSeq := binary.BigEndian.Uint32(pkt[24:28])

			if len(payload) > 0 && srvSeq == c.expectedSrv {
				if !bytes.Equal(payload, chunk) {
					t.Fatalf("raw TCP echo byte mismatch on seq=%d", segSeq)
				}
				c.expectedSrv += uint32(len(payload))
				c.nextSeq += uint32(len(chunk))
				// Send pure TCP ACK back (40B -> Lane 0!).
				ackPkt := buildIPv4TCP(c.cliIP, c.srvIP, c.cliPort, c.srvPort, c.nextSeq, c.expectedSrv, directl3.TCPFlagACK, 0, nil)
				_ = c.tun.Inject(ackPkt)
				return time.Since(start)
			}
		case <-rto.C:
			// Standard RFC 793 RTO retransmission of exact same sequence number (NO new SYN!).
			_ = c.tun.Inject(seg)
		case <-deadline:
			t.Fatalf("raw single-stream TCP stalled > %v without recovery on seq=%d", maxWait, segSeq)
		}
	}
}

func TestV1_08_MultiEntryFailoverRawTCPContinuity(t *testing.T) {
	borrowAddr, _, closeBorrow := startLoopbackBorrowTarget(t, "www.example.com")
	defer closeBorrow()

	srvKG := mustKeygen(t)
	peerKG := mustKeygen(t)
	cliIP := [4]byte{10, 88, 17, 2}
	srvIP := [4]byte{10, 88, 17, 1}

	// Single exit server listening on TWO independent listeners (Entry A + Entry B),
	// sharing ONE PeerTable and ONE server TUN!
	lnA := newKillableListener(t)
	lnB := newKillableListener(t)
	defer lnA.HardCut()
	defer lnB.HardCut()

	srvCfg := baseServerConfig(directl3.TransportRealityStd, srvKG, borrowAddr, []directl3.PeerConfig{{
		ID: "peer-failover", ShortID: peerKG.ShortIDHex, TokenHex: peerKG.TokenHex, AssignedIP: "10.88.17.2",
	}})
	srvCfg.Lanes = 3
	srvCfg.TFC.Profile = directl3.TFCProfileStealthBucket
	srvCfg.DrainIdle = directl3.Duration(200 * time.Millisecond)
	srvCfg.DrainMax = directl3.Duration(500 * time.Millisecond)

	srvTun := directl3.NewPipeTun("srv-exit", 1380, 512)
	srvRT, err := BuildServer(srvCfg, srvTun, nil)
	if err != nil {
		t.Fatalf("BuildServer multi-entry: %v", err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvRT.ServeListeners(srvCtx, []net.Listener{lnA, lnB}) }()
	defer func() { srvCancel(); <-srvDone }()

	// Client configured with Priority 1 = Entry A, Priority 2 = Entry B.
	cliCfg := baseClientConfig(directl3.TransportRealityStd, lnA.Addr().String(), "peer-failover", peerKG.TokenHex, peerKG.ShortIDHex, srvKG.PublicKeyHex)
	cliCfg.Lanes = 3
	cliCfg.TFC.Profile = directl3.TFCProfileStealthBucket
	cliCfg.DrainIdle = directl3.Duration(200 * time.Millisecond)
	cliCfg.DrainMax = directl3.Duration(500 * time.Millisecond)
	cliCfg.Entries = []directl3.EntryConfig{
		{
			Name: "entry-a", Addr: lnA.Addr().String(), Transport: directl3.TransportRealityStd,
			Priority: 1, ServerName: "www.example.com", PublicKey: srvKG.PublicKeyHex, ShortID: peerKG.ShortIDHex,
		},
		{
			Name: "entry-b", Addr: lnB.Addr().String(), Transport: directl3.TransportRealityStd,
			Priority: 2, ServerName: "www.example.com", PublicKey: srvKG.PublicKeyHex, ShortID: peerKG.ShortIDHex,
		},
	}

	cliTun := directl3.NewPipeTun("cli-entry", 1380, 512)
	cliRT, err := BuildClient(cliCfg, cliTun, nil)
	if err != nil {
		t.Fatalf("BuildClient multi-entry: %v", err)
	}
	cliRT.Engine.EntryManager().SetSwitchCooldown(0)

	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := make(chan error, 1)
	go func() { cliDone <- cliRT.Run(cliCtx) }()
	defer func() { cliCancel(); <-cliDone }()

	waitFor(t, 6*time.Second, "client connected on entry-a (all 3 lanes)", func() bool {
		return cliRT.Engine.ActiveLaneCount() == 3 && cliRT.Engine.ActiveEntry().Name == "entry-a"
	})
	origSessionID := cliRT.Engine.SessionID()

	// Start in-memory raw RFC 793 single-stream TCP echo server (auto-reconnect DISABLED).
	tcpSrv := &rawTCPEchoServer{
		t: t, tun: srvTun, srvIP: srvIP, cliIP: cliIP, srvPort: 9000, cliPort: 41234,
	}
	go tcpSrv.run(srvCtx)

	tcpCli := &rawTCPClient{
		tun: cliTun, cliIP: cliIP, srvIP: srvIP, cliPort: 41234, srvPort: 9000,
	}
	tcpCli.handshake(t)
	waitFor(t, 2*time.Second, "raw TCP server reached ESTABLISHED", func() bool {
		return tcpSrv.established.Load()
	})

	makeChunk := func(idx int) []byte {
		// Full 1380B MTU IPv4+TCP packet (40B headers + 1340B payload = 1380B > TFC.MaxBlock 1360B),
		// forcing EVERY SINGLE chunk to fragment across 2 TFC blocks (SubIPFragStart + SubIPFragEnd)
		// to verify fragment-chain pinning across planned MBB rolls & entry failover!
		b := make([]byte, 1340)
		prefix := "RAW-TCP-STREAM-MTU1380-CHUNK-" + strconv.Itoa(idx) + ":"
		copy(b, prefix)
		for i := len(prefix); i < len(b); i++ {
			b[i] = byte((idx*17 + i) & 0xff)
		}
		return b
	}

	// Phase 1: Baseline stream on Entry A.
	for i := 1; i <= 8; i++ {
		tcpCli.sendAndVerifyEcho(t, makeChunk(i), 3*time.Second)
	}

	// Phase 2 (a): Planned MBB Roll (all 3 lanes) + Planned Entry Switch (Entry A -> Entry B)
	// while actively streaming full 1380B fragmented MTU chunks!
	var maxStallPlanned time.Duration
	for i := 9; i <= 20; i++ {
		if i == 10 || i == 12 {
			// Planned MBB rolls across Express + Bulk lanes mid-fragment stream.
			cliRT.Engine.TriggerPlannedRoll(cliCtx, 0)
			cliRT.Engine.TriggerPlannedRoll(cliCtx, 1)
			cliRT.Engine.TriggerPlannedRoll(cliCtx, 2)
		}
		if i == 14 {
			// Planned MBB failover from Entry A -> Entry B keeping SAME peerID & sessionID!
			newEntry, switched := cliRT.Engine.ForceFailover(cliCtx)
			if !switched || newEntry.Name != "entry-b" {
				t.Fatalf("planned ForceFailover expected entry-b, got (%q, %v)", newEntry.Name, switched)
			}
		}
		d := tcpCli.sendAndVerifyEcho(t, makeChunk(i), 5*time.Second)
		if d > maxStallPlanned {
			maxStallPlanned = d
		}
	}
	if cliRT.Engine.ActiveEntry().Name != "entry-b" {
		t.Fatalf("expected active entry-b after planned switch, got %q", cliRT.Engine.ActiveEntry().Name)
	}
	// Assert zero framing errors across all planned MBB rolls & planned failover with 1380B MTU fragmentation!
	if fe := cliRT.Engine.Snapshot().FramingErrors; fe != 0 {
		t.Fatalf("client FramingErrors=%d after planned MBB rolls with 1380B MTU packets (want 0)", fe)
	}
	if fe := srvRT.Engine.Snapshot().FramingErrors; fe != 0 {
		t.Fatalf("server FramingErrors=%d after planned MBB rolls with 1380B MTU packets (want 0)", fe)
	}

	// Phase 3 (b): Sudden HARD-CUT of active Entry B (immediate socket kill + refuse new dials)!
	// DirectL3 must fail over back to Entry A keeping the EXACT SAME sessionID, and our single
	// raw inner TCP connection must survive via RTO retransmission with 0 disconnects!
	var maxStallHardCut time.Duration
	for i := 21; i <= 32; i++ {
		if i == 23 {
			lnB.HardCut()
		}
		d := tcpCli.sendAndVerifyEcho(t, makeChunk(i), 8*time.Second)
		if d > maxStallHardCut {
			maxStallHardCut = d
		}
	}

	if tcpSrv.unexpected.Load() != 0 {
		t.Fatalf("raw inner TCP experienced unexpected SYN/RST (reconnect forbidden): %d", tcpSrv.unexpected.Load())
	}
	if cliRT.Engine.SessionID() != origSessionID {
		t.Fatalf("sessionID changed across multi-entry failover: %x -> %x", origSessionID, cliRT.Engine.SessionID())
	}
	if pc := srvRT.Engine.PeerTable().ActiveByID("peer-failover"); pc == nil || pc.SessionID() != origSessionID {
		t.Fatalf("server PeerContext sessionID changed across multi-entry failover")
	}
	if cliRT.Engine.ActiveEntry().Name != "entry-a" {
		t.Fatalf("expected automatic failover back to entry-a after entry-b hard-cut, got %q", cliRT.Engine.ActiveEntry().Name)
	}

	cliSnap := cliRT.Engine.Snapshot()
	srvSnap := srvRT.Engine.Snapshot()
	if cliSnap.EntrySwitches < 2 {
		t.Fatalf("expected EntrySwitches >= 2, got %d", cliSnap.EntrySwitches)
	}
	t.Logf("TestV1_08 PASS: single_raw_tcp_mtu1380_survival=100%% (32/32 chunks, 0 reconnects, same_sessionID=%x) entry_switches=%d lane_rolls=%d framing_errs(cli=%d,srv=%d) max_stall_planned=%dms max_stall_hardcut=%dms",
		origSessionID, cliSnap.EntrySwitches, cliSnap.LaneRolls, cliSnap.FramingErrors, srvSnap.FramingErrors, maxStallPlanned.Milliseconds(), maxStallHardCut.Milliseconds())

	// Phase 4: Dedicated TFC-CBR full-1380B-MTU fragmentation across rapid planned MBB rolls
	// (where SubIPFragStart and SubIPFragEnd are emitted on SEPARATE CBR pacing ticks!).
	t.Run("TFCCBR_FullMTU1380_AcrossPlannedMBBRolls", func(t *testing.T) {
		cbrSrvKG := mustKeygen(t)
		cbrPeerKG := mustKeygen(t)
		cbrTFC := directl3.DefaultTFCConfig()
		cbrTFC.Profile = directl3.TFCProfileCBR
		cbrTFC.CBRRatesBytesPerSec = []int{128 * 1024, 512 * 1024}

		cSrvCfg := baseServerConfig(directl3.TransportLowEntropy, cbrSrvKG, "", []directl3.PeerConfig{{
			ID: "peer-cbr-roll", ShortID: cbrPeerKG.ShortIDHex, TokenHex: cbrPeerKG.TokenHex, AssignedIP: "10.88.17.2",
		}})
		cSrvCfg.Lanes = 2
		cSrvCfg.TFC = cbrTFC
		cSrvCfg.DrainIdle = directl3.Duration(300 * time.Millisecond)
		cSrvCfg.DrainMax = directl3.Duration(800 * time.Millisecond)

		cSrvTun := directl3.NewPipeTun("srv-cbr-roll", 1380, 256)
		cSrvRT, err := BuildServer(cSrvCfg, cSrvTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		cLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cSrvCtx, cSrvCancel := context.WithCancel(context.Background())
		defer cSrvCancel()
		cSrvDone := make(chan error, 1)
		go func() { cSrvDone <- cSrvRT.ServeListeners(cSrvCtx, []net.Listener{cLn}) }()
		defer func() { cSrvCancel(); <-cSrvDone }()

		cCliCfg := baseClientConfig(directl3.TransportLowEntropy, cLn.Addr().String(), "peer-cbr-roll", cbrPeerKG.TokenHex, cbrPeerKG.ShortIDHex, "")
		cCliCfg.Lanes = 2
		cCliCfg.TFC = cbrTFC
		cCliCfg.DrainIdle = directl3.Duration(300 * time.Millisecond)
		cCliCfg.DrainMax = directl3.Duration(800 * time.Millisecond)

		cCliTun := directl3.NewPipeTun("cli-cbr-roll", 1380, 256)
		cCliRT, err := BuildClient(cCliCfg, cCliTun, nil)
		if err != nil {
			t.Fatal(err)
		}
		cCliCtx, cCliCancel := context.WithCancel(context.Background())
		cCliDone := make(chan error, 1)
		go func() { cCliDone <- cCliRT.Run(cCliCtx) }()
		defer func() { cCliCancel(); <-cCliDone }()

		waitFor(t, 4*time.Second, "cbr roll lanes up", func() bool {
			return cCliRT.Engine.ActiveLaneCount() == 2 && cSrvRT.Engine.ActiveLaneCount() == 2
		})

		const totalPkts = 30
		expected := make(map[uint32][]byte, totalPkts)
		for i := uint32(1); i <= totalPkts; i++ {
			payload := make([]byte, 1340) // 1380B full MTU -> splits across 2 CBR ticks!
			for j := range payload {
				payload[j] = byte((int(i)*29 + j) & 0xff)
			}
			pkt := buildIPv4TCP(cliIP, srvIP, 48001, 443, i, 1, directl3.TCPFlagACK, 0, payload)
			expected[i] = pkt
			if err := cCliTun.Inject(pkt); err != nil {
				t.Fatal(err)
			}
			if i == 5 || i == 12 || i == 20 {
				// Trigger planned MBB rolls RIGHT IN THE MIDDLE of continuous 2-tick CBR fragments!
				cCliRT.Engine.TriggerPlannedRoll(cCliCtx, 1)
			}
			time.Sleep(15 * time.Millisecond)
		}

		gotCount := 0
		deadline := time.After(6 * time.Second)
		for gotCount < totalPkts {
			select {
			case pkt := <-cSrvTun.OutChan():
				seq := binary.BigEndian.Uint32(pkt[24:28])
				if !bytes.Equal(pkt, expected[seq]) {
					t.Fatalf("CBR MTU1380 packet seq=%d corrupted across planned MBB roll", seq)
				}
				gotCount++
			case <-deadline:
				t.Fatalf("timed out waiting for CBR MTU1380 packets: got %d/%d", gotCount, totalPkts)
			}
		}

		if fe := cSrvRT.Engine.Snapshot().FramingErrors; fe != 0 {
			t.Fatalf("CBR server FramingErrors=%d across planned MBB rolls (want 0)", fe)
		}
		if fe := cCliRT.Engine.Snapshot().FramingErrors; fe != 0 {
			t.Fatalf("CBR client FramingErrors=%d across planned MBB rolls (want 0)", fe)
		}
		if rolls := cCliRT.Engine.Snapshot().LaneRolls; rolls < 2 {
			t.Fatalf("expected >=2 planned CBR lane rolls, got %d", rolls)
		}
		t.Logf("TestV1_08 CBR_MTU1380_MBBRoll PASS: pkts=%d/%d rolls=%d framing_errs(cli=0,srv=0)",
			gotCount, totalPkts, cCliRT.Engine.Snapshot().LaneRolls)
	})
}
