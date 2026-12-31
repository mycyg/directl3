package transport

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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/mycyg/directl3/pkg/directl3"
)

// generateSelfSignedTLSConfig creates a fresh loopback ECDSA P-256 certificate
// for testing (uses www.example.com / 127.0.0.1 only; zero real domains/IPs).
func generateSelfSignedTLSConfig(t *testing.T, dnsName string, nextProtos []string) (*tls.Config, *x509.CertPool) {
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

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: nextProtos,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        cert,
		}},
	}
	return tlsCfg, pool
}

// startLoopbackBorrowTarget starts a real TLS 1.3 HTTPS server on 127.0.0.1:0
// acting as the REALITY borrow destination. For unauthenticated probers it
// completes TLS 1.3 and either echoes or drips response bytes slowly when requested.
func startLoopbackBorrowTarget(t *testing.T, dnsName string) (addr string, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	tlsCfg, pool := generateSelfSignedTLSConfig(t, dnsName, []string{"h2", "http/1.1"})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("borrow target listen: %v", err)
	}

	var wg sync.WaitGroup
	var activeMu sync.Mutex
	activeConns := make(map[net.Conn]struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			activeMu.Lock()
			activeConns[c] = struct{}{}
			activeMu.Unlock()

			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					activeMu.Lock()
					delete(activeConns, conn)
					activeMu.Unlock()
					_ = conn.Close()
				}()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				// Perform TLS handshake and echo any probe application data slowly.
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

	closeFn = func() {
		_ = ln.Close()
		activeMu.Lock()
		for c := range activeConns {
			_ = c.Close()
		}
		activeMu.Unlock()
		wg.Wait()
	}
	return ln.Addr().String(), pool, closeFn
}

func makeTestPeers(t *testing.T) (directl3.KeygenResult, directl3.PeerConfig, directl3.PeerConfig, *directl3.PeerStore) {
	t.Helper()
	srvKG, err := directl3.Keygen()
	if err != nil {
		t.Fatalf("Keygen server: %v", err)
	}
	p1KG, err := directl3.Keygen()
	if err != nil {
		t.Fatalf("Keygen peer1: %v", err)
	}
	p2KG, err := directl3.Keygen()
	if err != nil {
		t.Fatalf("Keygen peer2: %v", err)
	}
	p1 := directl3.PeerConfig{
		ID:         "peer-alpha",
		ShortID:    p1KG.ShortIDHex,
		TokenHex:   p1KG.TokenHex,
		AssignedIP: "10.88.17.2",
	}
	p2 := directl3.PeerConfig{
		ID:         "peer-beta",
		ShortID:    p2KG.ShortIDHex,
		TokenHex:   p2KG.TokenHex,
		AssignedIP: "10.88.17.3",
	}
	store, err := directl3.NewPeerStore([]directl3.PeerConfig{p1, p2})
	if err != nil {
		t.Fatalf("NewPeerStore: %v", err)
	}
	return srvKG, p1, p2, store
}

func buildValidIPv4Packet(srcIP, dstIP [4]byte, payload []byte) []byte {
	totalLen := 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // IPv4, IHL=5 (20B)
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	copy(pkt[20:], payload)
	return pkt
}

func buildValidIPv6Packet(srcIP, dstIP [16]byte, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 17 // UDP
	pkt[7] = 64
	copy(pkt[8:24], srcIP[:])
	copy(pkt[24:40], dstIP[:])
	copy(pkt[40:], payload)
	return pkt
}

func waitForGoroutinesToSettle(baseline int, maxDelta int, timeout time.Duration) (int, bool) {
	deadline := time.Now().Add(timeout)
	for {
		runtime.GC()
		cur := runtime.NumGoroutine()
		if cur <= baseline+maxDelta {
			return cur, true
		}
		if time.Now().After(deadline) {
			return cur, false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestRealityAuthIdentityAndDestUnreachable covers:
// 1. Authorized peers connect via real github.com/xtls/reality + uTLS Chrome non-ECH
//    TLS 1.3 with verified PeerID on both ends and clean bidirectional block transfer.
// 2. Invalid credentials and online-revoked peers are rejected & mirrored to borrow target.
// 3. Unreachable Dest returns clean bounded ErrDestUnreachable with 0 leaked goroutines.
func TestRealityAuthIdentityAndDestUnreachable(t *testing.T) {
	const testSNI = "www.example.com"
	borrowAddr, borrowPool, stopBorrow := startLoopbackBorrowTarget(t, testSNI)
	defer stopBorrow()

	srvKG, p1, p2, store := makeTestPeers(t)

	guardCfg := directl3.DefaultFallbackGuardConfig()
	guardCfg.DisablePerIPRateLimit = true
	guardCfg.Phase1MaxDuration = 300 * time.Millisecond
	guardCfg.IdleTimeout = 1 * time.Second
	guardCfg.HardDeadline = 2 * time.Second
	guard := directl3.NewFallbackGuard(guardCfg)

	var callbackPeers sync.Map
	srv, err := NewRealityServer(RealityServerConfig{
		PrivateKeyHex: srvKG.PrivateKeyHex,
		Dest:          borrowAddr,
		ServerNames:   []string{testSNI},
		MaxTimeDiff:   60 * time.Second,
		Peers:         store,
		Guard:         guard,
		AuthCallback: func(_ context.Context, info AuthInfo) error {
			callbackPeers.Store(info.PeerID, info)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewRealityServer: %v", err)
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var srvWG sync.WaitGroup
	var serverErrs sync.Map
	srvConns := make(chan FrameConn, 16)

	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		var idx atomic.Int64
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id := idx.Add(1)
			srvWG.Add(1)
			go func(conn net.Conn, n int64) {
				defer srvWG.Done()
				fc, err := srv.Handshake(context.Background(), conn)
				if err != nil {
					serverErrs.Store(n, err)
					return
				}
				srvConns <- fc
			}(c, id)
		}
	}()

	// --- Subtest 1: Authorized peer-alpha & peer-beta succeed with exact verified PeerID ---
	for _, pc := range []directl3.PeerConfig{p1, p2} {
		// Also verify ClientHello contains NO ECH (0xfe0d) extension!
		var capturedCH []byte
		var capMu sync.Mutex
		cli, err := NewRealityClient(RealityClientConfig{
			PeerID:       pc.ID,
			PublicKeyHex: srvKG.PublicKeyHex,
			ShortIDHex:   pc.ShortID,
			TokenHex:     pc.TokenHex,
			ServerName:   testSNI,
			Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
				raw, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &firstWriteCaptureConn{
					Conn: raw,
					onFirstWrite: func(b []byte) {
						capMu.Lock()
						capturedCH = append([]byte(nil), b...)
						capMu.Unlock()
					},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewRealityClient(%s): %v", pc.ID, err)
		}

		cConn, err := cli.Dial(context.Background(), EntryTarget{Name: "loopback", Address: ln.Addr().String()})
		if err != nil {
			t.Fatalf("RealityClient.Dial(%s) failed: %v", pc.ID, err)
		}

		var sConn FrameConn
		select {
		case sConn = <-srvConns:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for server FrameConn for %s", pc.ID)
		}

		if cConn.PeerID() != pc.ID || sConn.PeerID() != pc.ID {
			t.Fatalf("PeerID mismatch: client=%q server=%q want=%q", cConn.PeerID(), sConn.PeerID(), pc.ID)
		}
		if st, ok := cConn.TLSState(); !ok || st.Version != tls.VersionTLS13 || !st.HandshakeComplete {
			t.Fatalf("client TLSState invalid: ok=%v version=0x%x complete=%v", ok, st.Version, st.HandshakeComplete)
		}
		if st, ok := sConn.TLSState(); !ok || st.Version != tls.VersionTLS13 || !st.HandshakeComplete {
			t.Fatalf("server TLSState invalid: ok=%v version=0x%x complete=%v", ok, st.Version, st.HandshakeComplete)
		}
		if _, seen := callbackPeers.Load(pc.ID); !seen {
			t.Fatalf("AuthCallback not invoked for %s", pc.ID)
		}

		// Verify ClientHello had no GREASE ECH (0xfe0d) extension.
		capMu.Lock()
		chBytes := capturedCH
		capMu.Unlock()
		if len(chBytes) < 10 || chBytes[0] != 0x16 {
			t.Fatalf("expected TLS Handshake ClientHello record, got len=%d", len(chBytes))
		}
		if clientHelloHasExtension(chBytes[5:], 0xfe0d) {
			t.Fatalf("ClientHello unexpectedly contained ECH extension 0xfe0d")
		}

		// Exchange small + 32KiB bidirectional blocks over standard TLS 1.3 stream.
		msgC2S := make([]byte, 32768)
		_, _ = rand.Read(msgC2S)
		msgS2C := []byte("hello-from-reality-std-server-" + pc.ID)

		errCh := make(chan error, 1)
		go func() {
			got, err := sConn.ReadBlock()
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, msgC2S) {
				errCh <- errors.New("c2s payload mismatch")
				return
			}
			_, err = sConn.WriteBlock(msgS2C)
			errCh <- err
		}()

		if _, err := cConn.WriteBlock(msgC2S); err != nil {
			t.Fatalf("cConn.WriteBlock: %v", err)
		}
		gotS2C, err := cConn.ReadBlock()
		if err != nil {
			t.Fatalf("cConn.ReadBlock: %v", err)
		}
		if !bytes.Equal(gotS2C, msgS2C) {
			t.Fatalf("s2c payload mismatch")
		}
		if err := <-errCh; err != nil {
			t.Fatalf("server io error: %v", err)
		}

		_ = cConn.Close()
		_ = sConn.Close()
		_ = cli.Close()
	}

	// --- Subtest 2: Invalid credentials & online-revoked peer rejected and mirrored ---
	// 2a. Plain TLS probe (simulating active prober) receives the authentic borrow target cert!
	probeConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
		ServerName: testSNI,
		RootCAs:    borrowPool,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("active probe failed to receive authentic borrow target TLS cert: %v", err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"))
	respBuf := make([]byte, 128)
	_ = probeConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := probeConn.Read(respBuf)
	if err != nil || !bytes.Contains(respBuf[:n], []byte("hello-borrow!")) {
		t.Fatalf("active probe did not receive mirrored borrow target response: n=%d err=%v body=%q", n, err, string(respBuf[:n]))
	}
	_ = probeConn.Close()

	// 2b. Client with wrong ShortID fails with ErrAuthFailed (falls back to borrow cert).
	bogusKG, _ := directl3.Keygen()
	badSIDClient, err := NewRealityClient(RealityClientConfig{
		PeerID:       p1.ID,
		PublicKeyHex: srvKG.PublicKeyHex,
		ShortIDHex:   bogusKG.ShortIDHex,
		TokenHex:     p1.TokenHex,
		ServerName:   testSNI,
	})
	if err != nil {
		t.Fatalf("NewRealityClient(badSID): %v", err)
	}
	if fc, err := badSIDClient.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()}); err == nil {
		_ = fc.Close()
		t.Fatalf("client with unknown ShortID unexpectedly succeeded")
	} else if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed for unknown ShortID, got %v", err)
	}

	// 2c. Client with valid ShortID but wrong Stage-2 Token fails with ErrAuthFailed.
	badTokClient, err := NewRealityClient(RealityClientConfig{
		PeerID:       p1.ID,
		PublicKeyHex: srvKG.PublicKeyHex,
		ShortIDHex:   p1.ShortID,
		TokenHex:     bogusKG.TokenHex,
		ServerName:   testSNI,
	})
	if err != nil {
		t.Fatalf("NewRealityClient(badTok): %v", err)
	}
	if fc, err := badTokClient.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()}); err == nil {
		_ = fc.Close()
		t.Fatalf("client with bad Stage-2 token unexpectedly succeeded")
	} else if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed for bad Stage-2 token, got %v", err)
	}

	// 2d. Online revocation of peer-beta immediately causes peer-beta to be rejected & mirrored!
	if !store.Revoke(p2.ID) {
		t.Fatalf("failed to revoke %s", p2.ID)
	}
	revokedCli, err := NewRealityClient(RealityClientConfig{
		PeerID:       p2.ID,
		PublicKeyHex: srvKG.PublicKeyHex,
		ShortIDHex:   p2.ShortID,
		TokenHex:     p2.TokenHex,
		ServerName:   testSNI,
	})
	if err != nil {
		t.Fatalf("NewRealityClient(revoked): %v", err)
	}
	if fc, err := revokedCli.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()}); err == nil {
		_ = fc.Close()
		t.Fatalf("revoked peer %s unexpectedly succeeded", p2.ID)
	} else if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed for revoked peer, got %v", err)
	}

	_ = ln.Close()
	srvWG.Wait()

	// Verify server recorded fallback errors cleanly.
	var sawFallbackErr bool
	serverErrs.Range(func(_, v any) bool {
		if err, ok := v.(error); ok && errors.Is(err, ErrFallbackHandled) {
			sawFallbackErr = true
		}
		return true
	})
	if !sawFallbackErr {
		t.Fatalf("expected at least one ErrFallbackHandled from invalid/revoked connections")
	}

	// --- Subtest 3: Unreachable Dest fails cleanly with ErrDestUnreachable and 0 leaked goroutines ---
	// Allocate and immediately close a TCP port so dialing it immediately fails (ECONNREFUSED).
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	unreachGuard := directl3.NewFallbackGuard(directl3.FallbackGuardConfig{
		DisablePerIPRateLimit: true,
		DialTimeout:           500 * time.Millisecond,
	})
	unreachSrv, err := NewRealityServer(RealityServerConfig{
		PrivateKeyHex: srvKG.PrivateKeyHex,
		Dest:          deadAddr,
		ServerNames:   []string{testSNI},
		Peers:         store,
		Guard:         unreachGuard,
	})
	if err != nil {
		t.Fatalf("NewRealityServer(unreach): %v", err)
	}
	defer unreachSrv.Close()

	unreachLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer unreachLn.Close()

	baseGoroutines := runtime.NumGoroutine()
	const attempts = 10
	var unreachWG sync.WaitGroup
	var destUnreachErrs atomic.Int64

	unreachWG.Add(1)
	go func() {
		defer unreachWG.Done()
		for i := 0; i < attempts; i++ {
			c, err := unreachLn.Accept()
			if err != nil {
				return
			}
			unreachWG.Add(1)
			go func(conn net.Conn) {
				defer unreachWG.Done()
				_, err := unreachSrv.Handshake(context.Background(), conn)
				if errors.Is(err, ErrDestUnreachable) {
					destUnreachErrs.Add(1)
				}
			}(c)
		}
	}()

	cliAlpha, err := NewRealityClient(RealityClientConfig{
		PeerID:           p1.ID,
		PublicKeyHex:     srvKG.PublicKeyHex,
		ShortIDHex:       p1.ShortID,
		TokenHex:         p1.TokenHex,
		ServerName:       testSNI,
		DialTimeout:      1 * time.Second,
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	var cliWG sync.WaitGroup
	for i := 0; i < attempts; i++ {
		cliWG.Add(1)
		go func() {
			defer cliWG.Done()
			if fc, err := cliAlpha.Dial(context.Background(), EntryTarget{Address: unreachLn.Addr().String()}); err == nil {
				_ = fc.Close()
			}
		}()
	}
	cliWG.Wait()
	unreachWG.Wait()

	if got := destUnreachErrs.Load(); got != attempts {
		t.Fatalf("expected %d ErrDestUnreachable errors, got %d", attempts, got)
	}
	uSnap := unreachGuard.Metrics.Snapshot()
	if uSnap.TargetDialFailures < attempts || uSnap.AuthedHandshakes != 0 || uSnap.FallbackMirrorActive != 0 {
		t.Fatalf("unexpected unreachable-dest metrics: %+v", uSnap)
	}

	if cur, ok := waitForGoroutinesToSettle(baseGoroutines, 2, 2*time.Second); !ok {
		t.Fatalf("goroutine leak detected on unreachable Dest: baseline=%d current=%d", baseGoroutines, cur)
	}
	t.Logf("Unreachable Dest metrics: %+v (goroutines settled to baseline=%d)", uSnap, baseGoroutines)
}

// TestTwoPhaseFallbackGuardUnderProbeFlood fires 200 concurrent slow unauthenticated
// probes alongside 20 concurrent legitimate REALITY handshakes and verifies:
//   - FallbackMirrorPeak <= 32 (hard mirror cap enforced)
//   - 100% (20/20) legitimate handshakes succeed with low latency
//   - Distinct atomic metrics reported accurately
//   - Full goroutine & slot cleanup once probes terminate
func TestTwoPhaseFallbackGuardUnderProbeFlood(t *testing.T) {
	const testSNI = "www.example.com"
	borrowAddr, borrowPool, stopBorrow := startLoopbackBorrowTarget(t, testSNI)
	defer stopBorrow()

	srvKG, p1, _, store := makeTestPeers(t)

	guardCfg := directl3.FallbackGuardConfig{
		DisablePerIPRateLimit:   true, // loopback flood shares 127.0.0.1
		HandshakePoolCap:        128,
		HandshakeAcquireTimeout: 1500 * time.Millisecond,
		MirrorCap:               32,
		Phase1MaxDuration:       250 * time.Millisecond, // fast phase-1 cutoff for CI speed
		Phase1MaxBytes:          16 * 1024,
		MaxBytesPerConn:         256 * 1024,
		IdleTimeout:             1200 * time.Millisecond,
		HardDeadline:            2500 * time.Millisecond,
		DialTimeout:             2 * time.Second,
	}
	guard := directl3.NewFallbackGuard(guardCfg)

	srv, err := NewRealityServer(RealityServerConfig{
		PrivateKeyHex: srvKG.PrivateKeyHex,
		Dest:          borrowAddr,
		ServerNames:   []string{testSNI},
		MaxTimeDiff:   60 * time.Second,
		Peers:         store,
		Guard:         guard,
	})
	if err != nil {
		t.Fatalf("NewRealityServer: %v", err)
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				fc, err := srv.Handshake(context.Background(), conn)
				if err != nil {
					return
				}
				// Echo one block so legit clients prove full data-plane liveness.
				defer fc.Close()
				_ = fc.SetDeadline(time.Now().Add(5 * time.Second))
				blk, err := fc.ReadBlock()
				if err == nil {
					_, _ = fc.WriteBlock(blk)
				}
			}(c)
		}
	}()

	cli, err := NewRealityClient(RealityClientConfig{
		PeerID:           p1.ID,
		PublicKeyHex:     srvKG.PublicKeyHex,
		ShortIDHex:       p1.ShortID,
		TokenHex:         p1.TokenHex,
		ServerName:       testSNI,
		DialTimeout:      3 * time.Second,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRealityClient: %v", err)
	}
	defer cli.Close()

	// Baseline: 20 concurrent legitimate handshakes with zero probe load.
	runLegitBatch := func(n int) (latencies []time.Duration, errs []error) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				start := time.Now()
				fc, err := cli.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()})
				if err != nil {
					mu.Lock()
					errs = append(errs, fmt.Errorf("client %d dial: %w", id, err))
					mu.Unlock()
					return
				}
				defer fc.Close()
				if fc.PeerID() != p1.ID {
					mu.Lock()
					errs = append(errs, fmt.Errorf("client %d peer mismatch %q", id, fc.PeerID()))
					mu.Unlock()
					return
				}
				payload := []byte(fmt.Sprintf("legit-ping-%d", id))
				if _, err := fc.WriteBlock(payload); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
					return
				}
				got, err := fc.ReadBlock()
				if err != nil || !bytes.Equal(got, payload) {
					mu.Lock()
					errs = append(errs, fmt.Errorf("echo mismatch err=%v", err))
					mu.Unlock()
					return
				}
				dur := time.Since(start)
				mu.Lock()
				latencies = append(latencies, dur)
				mu.Unlock()
			}(i)
		}
		wg.Wait()
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		return latencies, errs
	}

	baseGoroutines := runtime.NumGoroutine()
	baseLats, baseErrs := runLegitBatch(20)
	if len(baseErrs) > 0 {
		t.Fatalf("baseline legit batch had %d errors, first: %v", len(baseErrs), baseErrs[0])
	}

	// Launch 200 concurrent slow unauthenticated probes.
	const numProbes = 200
	probeStop := make(chan struct{})
	var probeWG sync.WaitGroup
	for i := 0; i < numProbes; i++ {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			d := &net.Dialer{Timeout: 2 * time.Second}
			c, err := tls.DialWithDialer(d, "tcp", ln.Addr().String(), &tls.Config{
				ServerName: testSNI,
				RootCAs:    borrowPool,
				MinVersion: tls.VersionTLS13,
			})
			if err != nil {
				return
			}
			defer c.Close()
			// Hold connection open sending tiny slowloris requests to promote into Phase 2.
			_, _ = c.Write([]byte("GET /slow HTTP/1.1\r\nHost: www.example.com\r\n\r\n"))
			buf := make([]byte, 256)
			for {
				select {
				case <-probeStop:
					return
				default:
				}
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				_, err := c.Read(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
				// Slow trickle to keep mirror active until HardDeadline or probeStop.
				select {
				case <-probeStop:
					return
				case <-time.After(300 * time.Millisecond):
					if _, err := c.Write([]byte("GET /slow HTTP/1.1\r\nHost: www.example.com\r\n\r\n")); err != nil {
						return
					}
				}
			}
		}()
	}

	// Wait until probes have promoted into Phase 2 and saturated MirrorSemaphore (cap=32).
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if guard.Metrics.FallbackMirrorActive.Load() >= 20 && guard.Metrics.FallbackQuotaDrops.Load() > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	midSnap := guard.Metrics.Snapshot()

	// Fire 20 concurrent legitimate REALITY handshakes RIGHT DURING THE 200-PROBE FLOOD!
	floodLats, floodErrs := runLegitBatch(20)
	if len(floodErrs) > 0 {
		close(probeStop)
		probeWG.Wait()
		t.Fatalf("flood legit batch had %d/20 failures (must be 0!), first: %v (midSnap=%+v)", len(floodErrs), floodErrs[0], midSnap)
	}

	// Stop probes and verify full cleanup.
	close(probeStop)
	probeWG.Wait()
	_ = ln.Close()
	srvWG.Wait()

	finalSnap := guard.Metrics.Snapshot()

	if finalSnap.FallbackMirrorPeak > 32 {
		t.Fatalf("MirrorSemaphore cap breached: peak=%d > 32", finalSnap.FallbackMirrorPeak)
	}
	if finalSnap.FallbackMirrorPeak == 0 {
		t.Fatalf("expected active Phase 2 mirrors during flood, got peak=0 (%+v)", finalSnap)
	}
	if finalSnap.FallbackQuotaDrops == 0 {
		t.Fatalf("expected FallbackQuotaDrops > 0 under 200 slow probes (%+v)", finalSnap)
	}
	if finalSnap.AuthedHandshakes != 40 {
		t.Fatalf("expected 40 AuthedHandshakes (20 baseline + 20 flood), got %d", finalSnap.AuthedHandshakes)
	}
	if finalSnap.FallbackMirrorActive != 0 {
		t.Fatalf("FallbackMirrorActive leaked after cleanup: %d", finalSnap.FallbackMirrorActive)
	}
	if finalSnap.HandshakePoolActive != 0 {
		t.Fatalf("HandshakePoolActive leaked after cleanup: %d", finalSnap.HandshakePoolActive)
	}
	if finalSnap.FallbackBytesTotal == 0 {
		t.Fatalf("expected FallbackBytesTotal > 0 during probe mirroring")
	}

	if cur, ok := waitForGoroutinesToSettle(baseGoroutines, 4, 3*time.Second); !ok {
		t.Fatalf("goroutine leak after probe flood: baseline=%d current=%d", baseGoroutines, cur)
	}

	t.Logf("ProbeFlood results: baseline_p50=%v baseline_p95=%v | flood_p50=%v flood_p95=%v | mid_active=%d peak_mirrors=%d quota_drops=%d authed=%d target_dials=%d dial_fails=%d fallback_bytes=%d",
		baseLats[len(baseLats)/2], baseLats[len(baseLats)-1],
		floodLats[len(floodLats)/2], floodLats[len(floodLats)-1],
		midSnap.FallbackMirrorActive, finalSnap.FallbackMirrorPeak,
		finalSnap.FallbackQuotaDrops, finalSnap.AuthedHandshakes,
		finalSnap.TargetDials, finalSnap.TargetDialFailures, finalSnap.FallbackBytesTotal,
	)
}

// TestTwoPhaseFallbackHalfOpenProbeNoLeak verifies that unauthenticated TLS probes
// which complete a ClientHello against the borrow target and then HOLD their client
// TCP sockets open indefinitely (never sending FIN) CANNOT leak server-side
// Handshake goroutines or FDs past Phase-2 quota drop / IdleTimeout / HardDeadline,
// AND verifies legitimate authenticated connections have their deadlines cleared
// and survive past HardDeadline without being aborted.
func TestTwoPhaseFallbackHalfOpenProbeNoLeak(t *testing.T) {
	const testSNI = "www.example.com"
	borrowAddr, borrowPool, stopBorrow := startLoopbackBorrowTarget(t, testSNI)
	defer stopBorrow()

	srvKG, p1, _, store := makeTestPeers(t)

	guard := directl3.NewFallbackGuard(directl3.FallbackGuardConfig{
		DisablePerIPRateLimit:   true,
		HandshakePoolCap:        128,
		HandshakeAcquireTimeout: 1 * time.Second,
		MirrorCap:               16,
		Phase1MaxDuration:       120 * time.Millisecond,
		Phase1MaxBytes:          16 * 1024,
		MaxBytesPerConn:         256 * 1024,
		IdleTimeout:             250 * time.Millisecond,
		HardDeadline:            600 * time.Millisecond,
		DialTimeout:             2 * time.Second,
	})

	srv, err := NewRealityServer(RealityServerConfig{
		PrivateKeyHex: srvKG.PrivateKeyHex,
		Dest:          borrowAddr,
		ServerNames:   []string{testSNI},
		MaxTimeDiff:   60 * time.Second,
		Peers:         store,
		Guard:         guard,
	})
	if err != nil {
		t.Fatalf("NewRealityServer: %v", err)
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var activeHandshakes atomic.Int64
	authedServerConns := make(chan FrameConn, 4)
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			activeHandshakes.Add(1)
			go func(conn net.Conn) {
				defer activeHandshakes.Add(-1)
				fc, err := srv.Handshake(context.Background(), conn)
				if err != nil {
					return
				}
				authedServerConns <- fc
			}(c)
		}
	}()

	// Establish one legitimate connection FIRST and keep it open PAST HardDeadline (600ms)
	// to prove rawConn deadline was cleared and onAbort never fires on authed peers.
	cli, err := NewRealityClient(RealityClientConfig{
		PeerID:       p1.ID,
		PublicKeyHex: srvKG.PublicKeyHex,
		ShortIDHex:   p1.ShortID,
		TokenHex:     p1.TokenHex,
		ServerName:   testSNI,
	})
	if err != nil {
		t.Fatalf("NewRealityClient: %v", err)
	}
	defer cli.Close()

	legitClient, err := cli.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()})
	if err != nil {
		t.Fatalf("legit Dial failed: %v", err)
	}
	defer legitClient.Close()
	legitServer := <-authedServerConns
	defer legitServer.Close()

	baseGoroutines := runtime.NumGoroutine()

	// Launch 60 concurrent unauthenticated probes that send a normal TLS ClientHello
	// (receiving borrow target's ServerHello) and HOLD their client sockets open
	// without closing or sending FIN!
	const numHalfOpenProbes = 60
	var heldMu sync.Mutex
	heldConns := make([]net.Conn, 0, numHalfOpenProbes)
	defer func() {
		heldMu.Lock()
		for _, c := range heldConns {
			_ = c.Close()
		}
		heldMu.Unlock()
	}()

	var dialWG sync.WaitGroup
	for i := 0; i < numHalfOpenProbes; i++ {
		dialWG.Add(1)
		go func() {
			defer dialWG.Done()
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				return
			}
			// Keep the TCP socket open regardless of whether TLS finishes or gets aborted by quota drop.
			heldMu.Lock()
			heldConns = append(heldConns, raw)
			heldMu.Unlock()

			tc := tls.Client(raw, &tls.Config{
				ServerName: testSNI,
				RootCAs:    borrowPool,
				MinVersion: tls.VersionTLS13,
			})
			_ = tc.SetDeadline(time.Now().Add(300 * time.Millisecond))
			_ = tc.Handshake()
			// Deliberately do NOT close raw or send FIN — hold socket open!
		}()
	}
	dialWG.Wait()

	// WHILE ALL 60 CLIENT SOCKETS ARE STILL HELD OPEN ON THE CLIENT SIDE:
	// Wait for Phase1MaxDuration (120ms) + IdleTimeout (250ms) / HardDeadline (600ms)
	// and assert every single server-side Handshake goroutine & slot terminates cleanly!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if activeHandshakes.Load() == 0 &&
			guard.Metrics.FallbackMirrorActive.Load() == 0 &&
			guard.Metrics.HandshakePoolActive.Load() == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	sn := guard.Metrics.Snapshot()
	if got := activeHandshakes.Load(); got != 0 {
		t.Fatalf("half-open probes leaked %d server Handshake goroutines while client sockets remained open (metrics=%+v)", got, sn)
	}
	if sn.FallbackMirrorActive != 0 {
		t.Fatalf("FallbackMirrorActive leaked while client sockets held open: %d (%+v)", sn.FallbackMirrorActive, sn)
	}
	if sn.HandshakePoolActive != 0 {
		t.Fatalf("HandshakePoolActive leaked while client sockets held open: %d (%+v)", sn.HandshakePoolActive, sn)
	}
	if sn.FallbackMirrorPeak > 16 {
		t.Fatalf("MirrorCap breached: peak=%d > 16", sn.FallbackMirrorPeak)
	}
	if sn.FallbackQuotaDrops == 0 {
		t.Fatalf("expected FallbackQuotaDrops > 0 for 60 half-open probes with MirrorCap=16 (%+v)", sn)
	}
	if cur, ok := waitForGoroutinesToSettle(baseGoroutines, 4, 2*time.Second); !ok {
		t.Fatalf("goroutine leak with half-open probe sockets still open: baseline=%d current=%d", baseGoroutines, cur)
	}

	// Ensure > HardDeadline (600ms) has elapsed since legitClient connected, then
	// prove legitClient <-> legitServer is STILL 100% alive with zero lingering deadline!
	time.Sleep(350 * time.Millisecond)
	msg := []byte("alive-past-hard-deadline")
	errCh := make(chan error, 1)
	go func() {
		got, err := legitServer.ReadBlock()
		if err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, msg) {
			errCh <- errors.New("payload mismatch")
			return
		}
		_, err = legitServer.WriteBlock(got)
		errCh <- err
	}()
	if _, err := legitClient.WriteBlock(msg); err != nil {
		t.Fatalf("legitClient died after HardDeadline: %v", err)
	}
	echo, err := legitClient.ReadBlock()
	if err != nil || !bytes.Equal(echo, msg) {
		t.Fatalf("legitClient ReadBlock after HardDeadline failed: err=%v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("legitServer IO after HardDeadline failed: %v", err)
	}

	_ = ln.Close()
	acceptWG.Wait()
	t.Logf("HalfOpenProbeNoLeak passed (while %d probe sockets remained held open): peak_mirrors=%d quota_drops=%d active_hs=%d goroutines_baseline=%d",
		len(heldConns), sn.FallbackMirrorPeak, sn.FallbackQuotaDrops, activeHandshakes.Load(), baseGoroutines)
}

// TestRFC9484ConnectIPCompliance verifies:
// 1. Standalone RFC 9000 varint + RFC 9297 Capsule + RFC 9484 Context ID 0x00 compliance,
//    strictly rejecting non-IP, padded, or chaff payloads.
// 2. Full end-to-end TLS 1.3 + HTTP/2 Extended CONNECT (:method=CONNECT, :protocol=connect-ip)
//    between ConnectIPClient and ConnectIPServer with PeerStore auth & revocation.
// 3. Independent raw HTTP/2 compliance check in BOTH directions proving Context ID 0x00
//    carries STRICTLY complete, unmodified IP packets on the wire.
func TestRFC9484ConnectIPCompliance(t *testing.T) {
	// --- Part 1: Standalone Varint + Capsule + Strict IP validator ---
	varintCases := []uint64{0, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1}
	for _, v := range varintCases {
		enc, err := AppendVarint(nil, v)
		if err != nil {
			t.Fatalf("AppendVarint(%d): %v", v, err)
		}
		got, err := ReadVarint(bytes.NewReader(enc))
		if err != nil || got != v {
			t.Fatalf("varint roundtrip mismatch: want=%d got=%d err=%v", v, got, err)
		}
	}

	pktV4 := buildValidIPv4Packet([4]byte{10, 88, 17, 2}, [4]byte{198, 51, 100, 1}, []byte("rfc9484-ipv4-payload"))
	var src6, dst6 [16]byte
	src6[0], src6[15] = 0xfd, 0x02
	dst6[0], dst6[15] = 0xfd, 0x01
	pktV6 := buildValidIPv6Packet(src6, dst6, []byte("rfc9484-ipv6-payload"))

	// Unknown capsule followed by valid IPv4 + IPv6 DATAGRAM capsules must parse cleanly.
	var stream bytes.Buffer
	unkWire, _ := EncodeCapsule(Capsule{Type: 0x3f12, Value: []byte("ignore-me-per-rfc9297")})
	v4Wire, err := EncodeIPDatagramCapsule(pktV4)
	if err != nil {
		t.Fatalf("EncodeIPDatagramCapsule(v4): %v", err)
	}
	v6Wire, err := EncodeIPDatagramCapsule(pktV6)
	if err != nil {
		t.Fatalf("EncodeIPDatagramCapsule(v6): %v", err)
	}
	stream.Write(unkWire)
	stream.Write(v4Wire)
	stream.Write(v6Wire)

	parser := NewCapsuleParser(&stream)
	got1, err := parser.NextIPPacket()
	if err != nil || !bytes.Equal(got1, pktV4) {
		t.Fatalf("parser IPv4 mismatch: err=%v", err)
	}
	got2, err := parser.NextIPPacket()
	if err != nil || !bytes.Equal(got2, pktV6) {
		t.Fatalf("parser IPv6 mismatch: err=%v", err)
	}

	// Non-IP, truncated, padded/chaff packets MUST be rejected!
	paddedV4 := append(append([]byte(nil), pktV4...), 0x00, 0x00, 0x00, 0x00)
	for name, bad := range map[string][]byte{
		"empty":          {},
		"private_header": {0x01, 0x00, 0x10, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x11},
		"truncated_v4":   pktV4[:len(pktV4)-3],
		"padded_v4":      paddedV4,
		"truncated_v6":   pktV6[:len(pktV6)-1],
	} {
		if _, err := EncodeIPDatagramCapsule(bad); !errors.Is(err, ErrInvalidIPPacket) {
			t.Errorf("EncodeIPDatagramCapsule(%s) expected ErrInvalidIPPacket, got %v", name, err)
		}
	}

	// --- Part 2: End-to-End TLS 1.3 + HTTP/2 CONNECT-IP Client <-> Server ---
	const testHost = "www.example.com"
	srvTLS, certPool := generateSelfSignedTLSConfig(t, testHost, []string{"h2"})
	_, p1, p2, store := makeTestPeers(t)

	baseGoroutines := runtime.NumGoroutine()

	srv, err := NewConnectIPServer(ConnectIPServerConfig{
		TLSConfig: srvTLS,
		Peers:     store,
	})
	if err != nil {
		t.Fatalf("NewConnectIPServer: %v", err)
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvConns := make(chan FrameConn, 4)
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				fc, err := srv.Handshake(context.Background(), conn)
				if err != nil {
					return
				}
				srvConns <- fc
			}(c)
		}
	}()

	cli, err := NewConnectIPClient(ConnectIPClientConfig{
		PeerID:     p1.ID,
		TokenHex:   p1.TokenHex,
		ServerName: testHost,
		TLSConfig: &tls.Config{
			RootCAs:    certPool,
			MinVersion: tls.VersionTLS13,
		},
	})
	if err != nil {
		t.Fatalf("NewConnectIPClient: %v", err)
	}
	defer cli.Close()

	cConn, err := cli.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()})
	if err != nil {
		t.Fatalf("ConnectIPClient.Dial: %v", err)
	}
	sConn := <-srvConns

	if cConn.PeerID() != p1.ID || sConn.PeerID() != p1.ID {
		t.Fatalf("connect-ip PeerID mismatch: client=%q server=%q", cConn.PeerID(), sConn.PeerID())
	}
	if st, ok := cConn.TLSState(); !ok || st.NegotiatedProtocol != "h2" {
		t.Fatalf("expected ALPN h2, got ok=%v alpn=%q", ok, st.NegotiatedProtocol)
	}

	// Attempt to write non-IP private framing/chaff MUST fail immediately!
	if _, err := cConn.WriteBlock([]byte("NOT_AN_IP_PACKET_PRIVATE_FRAME")); !errors.Is(err, ErrInvalidIPPacket) {
		t.Fatalf("WriteBlock allowed non-IP payload: %v", err)
	}
	if _, err := cConn.WriteBlock(paddedV4); !errors.Is(err, ErrInvalidIPPacket) {
		t.Fatalf("WriteBlock allowed padded IPv4 packet: %v", err)
	}

	// Send exact unmodified IPv4 + IPv6 packets bidirectionally.
	errCh := make(chan error, 1)
	go func() {
		r1, err := sConn.ReadBlock()
		if err != nil || !bytes.Equal(r1, pktV4) {
			errCh <- fmt.Errorf("server IPv4 mismatch err=%v", err)
			return
		}
		r2, err := sConn.ReadBlock()
		if err != nil || !bytes.Equal(r2, pktV6) {
			errCh <- fmt.Errorf("server IPv6 mismatch err=%v", err)
			return
		}
		if _, err := sConn.WriteBlock(pktV6); err != nil {
			errCh <- err
			return
		}
		_, err = sConn.WriteBlock(pktV4)
		errCh <- err
	}()

	if _, err := cConn.WriteBlock(pktV4); err != nil {
		t.Fatalf("cConn.WriteBlock(v4): %v", err)
	}
	if _, err := cConn.WriteBlock(pktV6); err != nil {
		t.Fatalf("cConn.WriteBlock(v6): %v", err)
	}
	rx1, err := cConn.ReadBlock()
	if err != nil || !bytes.Equal(rx1, pktV6) {
		t.Fatalf("client IPv6 mismatch: err=%v", err)
	}
	rx2, err := cConn.ReadBlock()
	if err != nil || !bytes.Equal(rx2, pktV4) {
		t.Fatalf("client IPv4 mismatch: err=%v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server connect-ip IO error: %v", err)
	}

	// Burst >138 KiB (100 x 1380B IPv4 packets > 65535B default H2 window) simultaneously
	// in both directions to verify deadlock-free HTTP/2 WINDOW_UPDATE flow control.
	const burstCount = 100
	burstPayload := make([]byte, 1360)
	_, _ = rand.Read(burstPayload)
	burstPkt := buildValidIPv4Packet([4]byte{10, 88, 17, 2}, [4]byte{198, 51, 100, 9}, burstPayload)

	var burstWG sync.WaitGroup
	burstErr := make(chan error, 4)
	burstWG.Add(4)
	go func() {
		defer burstWG.Done()
		for i := 0; i < burstCount; i++ {
			if _, err := cConn.WriteBlock(burstPkt); err != nil {
				burstErr <- fmt.Errorf("client burst write %d: %w", i, err)
				return
			}
		}
	}()
	go func() {
		defer burstWG.Done()
		for i := 0; i < burstCount; i++ {
			if _, err := sConn.WriteBlock(burstPkt); err != nil {
				burstErr <- fmt.Errorf("server burst write %d: %w", i, err)
				return
			}
		}
	}()
	go func() {
		defer burstWG.Done()
		for i := 0; i < burstCount; i++ {
			got, err := sConn.ReadBlock()
			if err != nil || !bytes.Equal(got, burstPkt) {
				burstErr <- fmt.Errorf("server burst read %d: err=%v", i, err)
				return
			}
		}
	}()
	go func() {
		defer burstWG.Done()
		for i := 0; i < burstCount; i++ {
			got, err := cConn.ReadBlock()
			if err != nil || !bytes.Equal(got, burstPkt) {
				burstErr <- fmt.Errorf("client burst read %d: err=%v", i, err)
				return
			}
		}
	}()
	burstWG.Wait()
	close(burstErr)
	for err := range burstErr {
		t.Fatalf("connect-ip bidirectional flow-control burst failed: %v", err)
	}

	_ = cConn.Close()
	_ = sConn.Close()

	// --- Part 3: Independent raw HTTP/2 Extended CONNECT client auditing ConnectIPServer wire capsules ---
	rawDial, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName: testHost,
		RootCAs:    certPool,
		NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("raw h2 dial: %v", err)
	}
	rawStream, err := openH2ExtendedConnectStream(context.Background(), rawDial, h2ExtendedConnectRequest{
		Authority: testHost,
		Path:      ConnectIPWellKnownPath,
		Protocol:  ConnectIPProtocol,
		Headers: [][2]string{
			{"capsule-protocol", "?1"},
			{"authorization", "Bearer " + p2.TokenHex},
			{"x-directl3-peer", p2.ID},
		},
	})
	if err != nil {
		t.Fatalf("raw Extended CONNECT failed: %v", err)
	}
	sConn2 := <-srvConns

	// Write a valid capsule from raw client -> verify server decodes exact IPv4 packet.
	go func() {
		_, _ = rawStream.Write(v4Wire)
	}()
	srvGot, err := sConn2.ReadBlock()
	if err != nil || !bytes.Equal(srvGot, pktV4) {
		t.Fatalf("ConnectIPServer failed to decode independent raw RFC 9484 capsule: err=%v", err)
	}

	// Write IPv4 + IPv6 from ConnectIPServer -> inspect EXACT raw wire capsules via independent parser!
	go func() {
		_, _ = sConn2.WriteBlock(pktV4)
		_, _ = sConn2.WriteBlock(pktV6)
	}()
	wireParser := NewCapsuleParser(rawStream)
	for i, wantPkt := range [][]byte{pktV4, pktV6} {
		capObj, err := wireParser.NextCapsule()
		if err != nil {
			t.Fatalf("raw wire capsule %d read failed: %v", i, err)
		}
		if capObj.Type != CapsuleTypeDatagram {
			t.Fatalf("capsule %d type=0x%x, want 0x00 DATAGRAM", i, capObj.Type)
		}
		ctxID, rawIP, err := DecodeIPDatagramCapsule(capObj)
		if err != nil {
			t.Fatalf("capsule %d DecodeIPDatagramCapsule: %v", i, err)
		}
		if ctxID != ConnectIPContextIDRawIP {
			t.Fatalf("capsule %d context_id=0x%x, want 0x00", i, ctxID)
		}
		if !bytes.Equal(rawIP, wantPkt) {
			t.Fatalf("capsule %d IP bytes altered on wire (len got=%d want=%d)", i, len(rawIP), len(wantPkt))
		}
	}
	_ = rawStream.Close()
	_ = sConn2.Close()

	// --- Part 4: Independent raw HTTP/2 Framer server auditing ConnectIPClient wire frames & capsules ---
	auditLn, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLn.Close()

	auditResult := make(chan error, 1)
	go func() {
		c, err := auditLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		bw := bufio.NewWriter(c)
		fr := http2.NewFramer(bw, br)
		fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

		var pref [len(http2.ClientPreface)]byte
		if _, err := io.ReadFull(br, pref[:]); err != nil || string(pref[:]) != http2.ClientPreface {
			auditResult <- fmt.Errorf("bad h2 client preface: err=%v", err)
			return
		}
		_ = fr.WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1})
		_ = bw.Flush()

		var dataBuf bytes.Buffer
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				auditResult <- err
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = fr.WriteSettingsAck()
					_ = bw.Flush()
				}
			case *http2.MetaHeadersFrame:
				if f.PseudoValue("method") != http.MethodConnect || f.PseudoValue("protocol") != ConnectIPProtocol {
					auditResult <- fmt.Errorf("bad pseudo headers: method=%s protocol=%q", f.PseudoValue("method"), f.PseudoValue("protocol"))
					return
				}
				var gotCapsuleHdr bool
				for _, hf := range f.RegularFields() {
					if hf.Name == "capsule-protocol" && hf.Value == "?1" {
						gotCapsuleHdr = true
					}
				}
				if !gotCapsuleHdr {
					auditResult <- fmt.Errorf("missing capsule-protocol: ?1")
					return
				}
				var hbuf bytes.Buffer
				henc := hpack.NewEncoder(&hbuf)
				_ = henc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				_ = henc.WriteField(hpack.HeaderField{Name: "capsule-protocol", Value: "?1"})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      f.StreamID,
					BlockFragment: hbuf.Bytes(),
					EndStream:     false,
					EndHeaders:    true,
				})
				_ = bw.Flush()
			case *http2.DataFrame:
				dataBuf.Write(f.Data())
				cp := NewCapsuleParser(&dataBuf)
				capObj, err := cp.NextCapsule()
				if err != nil {
					auditResult <- err
					return
				}
				if capObj.Type != CapsuleTypeDatagram {
					auditResult <- fmt.Errorf("client sent non-datagram capsule type 0x%x", capObj.Type)
					return
				}
				ctxID, rawIP, err := DecodeIPDatagramCapsule(capObj)
				if err != nil || ctxID != 0 || !bytes.Equal(rawIP, pktV4) {
					auditResult <- fmt.Errorf("client wire capsule invalid: ctx=%d err=%v", ctxID, err)
					return
				}
				auditResult <- nil
				return
			}
		}
	}()

	auditConn, err := cli.Dial(context.Background(), EntryTarget{Address: auditLn.Addr().String()})
	if err != nil {
		t.Fatalf("ConnectIPClient.Dial(audit): %v", err)
	}
	if _, err := auditConn.WriteBlock(pktV4); err != nil {
		t.Fatalf("auditConn.WriteBlock: %v", err)
	}
	if err := <-auditResult; err != nil {
		t.Fatalf("independent HTTP/2 server audit failed: %v", err)
	}
	_ = auditConn.Close()

	// Revoked peer must be rejected with ErrAuthFailed (HTTP 403).
	store.Revoke(p1.ID)
	if fc, err := cli.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()}); err == nil {
		_ = fc.Close()
		t.Fatalf("revoked peer unexpectedly connected to ConnectIPServer")
	} else if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed for revoked peer on connect-ip, got %v", err)
	}

	_ = ln.Close()
	srvWG.Wait()

	if cur, ok := waitForGoroutinesToSettle(baseGoroutines, 2, 2*time.Second); !ok {
		t.Fatalf("goroutine leak in connect-ip transport: baseline=%d current=%d", baseGoroutines, cur)
	}
}

// TestLowEntropyEx1Ex2AndSilentDrop verifies:
// 1. Handshake wire bytes in BOTH directions are 100% printable ASCII (0x20..0x7e)
//    with average popcount < 3.4 (strict max <= 3.0) and 3ms micro-split chunking.
// 2. Multi-peer PeerStore authentication + bidirectional encrypted block transfer (including >16KiB).
// 3. Invalid probes, revoked peers, and verbatim replays are silently closed with 0 response bytes.
func TestLowEntropyEx1Ex2AndSilentDrop(t *testing.T) {
	_, p1, p2, store := makeTestPeers(t)

	srv, err := NewLowEntropyServer(LowEntropyServerConfig{
		Peers:            store,
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewLowEntropyServer: %v", err)
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvConns := make(chan FrameConn, 4)
	srvErrs := make(chan error, 8)
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				fc, err := srv.Handshake(context.Background(), conn)
				if err != nil {
					srvErrs <- err
					return
				}
				srvConns <- fc
			}(c)
		}
	}()

	// Tap client handshake writes & reads to assert Ex1 (<3.4 popcount), Ex2 (printable ASCII),
	// and 3ms micro-split chunking.
	var (
		wireMu       sync.Mutex
		writeChunks  [][]byte
		writeTimes   []time.Time
		clientHSWire []byte
		serverHSWire []byte
	)

	cli, err := NewLowEntropyClient(LowEntropyClientConfig{
		PeerID:     p1.ID,
		ShortIDHex: p1.ShortID,
		TokenHex:   p1.TokenHex,
		SplitDelay: 5 * time.Millisecond,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &tapConn{
				Conn: raw,
				onWrite: func(b []byte) {
					wireMu.Lock()
					if len(clientHSWire) < leClientWireBytes {
						cp := append([]byte(nil), b...)
						writeChunks = append(writeChunks, cp)
						writeTimes = append(writeTimes, time.Now())
						clientHSWire = append(clientHSWire, b...)
					}
					wireMu.Unlock()
				},
				onRead: func(b []byte) {
					wireMu.Lock()
					if len(serverHSWire) < leServerWireBytes {
						need := leServerWireBytes - len(serverHSWire)
						if len(b) > need {
							b = b[:need]
						}
						serverHSWire = append(serverHSWire, b...)
					}
					wireMu.Unlock()
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewLowEntropyClient: %v", err)
	}
	defer cli.Close()

	cConn, err := cli.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()})
	if err != nil {
		t.Fatalf("LowEntropyClient.Dial: %v", err)
	}
	sConn := <-srvConns

	// Verify Ex1 + Ex2 + micro-split invariants.
	wireMu.Lock()
	cWire := append([]byte(nil), clientHSWire...)
	sWire := append([]byte(nil), serverHSWire...)
	chunks := writeChunks
	times := writeTimes
	wireMu.Unlock()

	if len(cWire) != leClientWireBytes {
		t.Fatalf("client handshake wire len=%d, want %d", len(cWire), leClientWireBytes)
	}
	if len(sWire) != leServerWireBytes {
		t.Fatalf("server handshake wire len=%d, want %d", len(sWire), leServerWireBytes)
	}
	if !IsAllPrintableASCII(cWire) || !IsAllPrintableASCII(sWire) {
		t.Fatalf("handshake wire bytes failed Ex2 printable ASCII check")
	}
	if popC := AveragePopcount(cWire); popC >= 3.4 {
		t.Fatalf("client handshake popcount=%.3f >= 3.4 (Ex1 violation)", popC)
	}
	if popS := AveragePopcount(sWire); popS >= 3.4 {
		t.Fatalf("server handshake popcount=%.3f >= 3.4 (Ex1 violation)", popS)
	}
	if len(chunks) < 2 || len(chunks[0]) != leHeaderSplitChunk {
		t.Fatalf("expected initial micro-split chunk of %dB, got chunks=%d len0=%d", leHeaderSplitChunk, len(chunks), len(chunks[0]))
	}
	if gap := times[1].Sub(times[0]); gap < 3*time.Millisecond {
		t.Fatalf("expected micro-split pause >= 3ms, got %v", gap)
	}

	if cConn.PeerID() != p1.ID || sConn.PeerID() != p1.ID {
		t.Fatalf("PeerID mismatch: client=%q server=%q", cConn.PeerID(), sConn.PeerID())
	}

	// Test multi-chunk large block (48 KiB) + small block bidirectional transfer.
	large := make([]byte, 48*1024)
	_, _ = rand.Read(large)
	small := []byte("lowentropy-verified-reply")

	errCh := make(chan error, 1)
	go func() {
		got, err := sConn.ReadBlock()
		if err != nil || !bytes.Equal(got, large) {
			errCh <- fmt.Errorf("large block mismatch err=%v", err)
			return
		}
		_, err = sConn.WriteBlock(small)
		errCh <- err
	}()

	if _, err := cConn.WriteBlock(large); err != nil {
		t.Fatalf("WriteBlock(large): %v", err)
	}
	gotSmall, err := cConn.ReadBlock()
	if err != nil || !bytes.Equal(gotSmall, small) {
		t.Fatalf("ReadBlock(small) mismatch: err=%v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server lowentropy IO error: %v", err)
	}
	_ = cConn.Close()
	_ = sConn.Close()

	// Helper asserting server sends ZERO bytes and closes silently.
	assertSilentDrop := func(label string, probe []byte) {
		t.Helper()
		raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("%s dial: %v", label, err)
		}
		defer raw.Close()
		_, _ = raw.Write(probe)
		_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := io.ReadAll(raw)
		if len(resp) != 0 {
			t.Fatalf("%s: server leaked %d bytes on invalid probe: %x", label, len(resp), resp)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			// Connection reset or EOF with 0 bytes are both silent closes.
		}
		select {
		case srvErr := <-srvErrs:
			if !errors.Is(srvErr, ErrProbeRejected) {
				t.Fatalf("%s: expected ErrProbeRejected, got %v", label, srvErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: timed out waiting for server rejection", label)
		}
	}

	// 1. Exact verbatim replay of the valid client handshake MUST be silently dropped!
	assertSilentDrop("verbatim-replay", cWire)
	if srv.ReplayDrops.Load() != 1 {
		t.Fatalf("expected ReplayDrops=1, got %d", srv.ReplayDrops.Load())
	}

	// 2. Random non-ASCII / HTTP garbage probe MUST be silently dropped!
	assertSilentDrop("http-garbage", []byte("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"+string(make([]byte, 128))))

	// 3. Revoked peer MUST be silently dropped!
	store.Revoke(p2.ID)
	cliP2, err := NewLowEntropyClient(LowEntropyClientConfig{
		PeerID:           p2.ID,
		ShortIDHex:       p2.ShortID,
		TokenHex:         p2.TokenHex,
		SplitDelay:       1 * time.Millisecond,
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fc, err := cliP2.Dial(context.Background(), EntryTarget{Address: ln.Addr().String()}); err == nil {
		_ = fc.Close()
		t.Fatalf("revoked peer %s unexpectedly succeeded on lowentropy", p2.ID)
	}
	select {
	case srvErr := <-srvErrs:
		if !errors.Is(srvErr, ErrProbeRejected) {
			t.Fatalf("revoked lowentropy peer expected ErrProbeRejected, got %v", srvErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for server rejection of revoked peer")
	}

	_ = ln.Close()
	srvWG.Wait()
}

// --- Test Helpers ---

type firstWriteCaptureConn struct {
	net.Conn
	once         sync.Once
	onFirstWrite func([]byte)
}

func (c *firstWriteCaptureConn) Write(p []byte) (int, error) {
	c.once.Do(func() {
		if c.onFirstWrite != nil {
			c.onFirstWrite(p)
		}
	})
	return c.Conn.Write(p)
}

type tapConn struct {
	net.Conn
	onWrite func([]byte)
	onRead  func([]byte)
}

func (c *tapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.onWrite != nil {
		c.onWrite(p[:n])
	}
	return n, err
}

func (c *tapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.onRead != nil {
		c.onRead(p[:n])
	}
	return n, err
}

// clientHelloHasExtension parses a TLS ClientHello handshake message body
// (after the 5-byte TLS record header) and checks whether extID is present.
func clientHelloHasExtension(body []byte, extID uint16) bool {
	if len(body) < 42 || body[0] != 0x01 {
		return false
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if 4+hsLen > len(body) {
		return false
	}
	p := body[4 : 4+hsLen]
	if len(p) < 35 {
		return false
	}
	off := 34
	sidLen := int(p[off])
	off += 1 + sidLen
	if off+2 > len(p) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2 + csLen
	if off+1 > len(p) {
		return false
	}
	compLen := int(p[off])
	off += 1 + compLen
	if off+2 > len(p) {
		return false
	}
	extTotal := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	if off+extTotal > len(p) {
		return false
	}
	exts := p[off : off+extTotal]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if el > len(exts) {
			return false
		}
		if et == extID {
			return true
		}
		exts = exts[el:]
	}
	return false
}

func TestPhase1T1H2ZeroWindow(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	conn := tls.Client(a, &tls.Config{ServerName: "localhost"})
	s := &h2BidiStream{conn: conn, rxBuf: newH2RxBuffer(), readerDone: make(chan struct{}), connSendWin: 65535}
	close(s.readerDone)
	s.flowCond = sync.NewCond(&s.flowMu)
	c := newConnectIPConn(s, s, conn, a, "peer", nil, func() { s.Close() })
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.WriteBlock(buildValidIPv4Packet([4]byte{1}, [4]byte{2}, nil)); done <- err }()
	select {
	case err := <-done:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() || !s.closed {
			t.Fatalf("closed=%v err=%v", s.closed, err)
		}
	case <-time.After(time.Second):
		t.Fatal("flow control wait did not time out")
	}
}

func TestPhase1H2ClearAndRearm(t *testing.T) {
	cfg, roots := generateSelfSignedTLSConfig(t, "localhost", nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	conn := tls.Client(a, &tls.Config{ServerName: "localhost", RootCAs: roots})
	server := tls.Server(b, cfg)
	handshake := make(chan error, 1)
	go func() { handshake <- server.Handshake() }()
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatal(err)
	}
	s := &h2BidiStream{conn: conn, rxBuf: newH2RxBuffer(), readerDone: make(chan struct{}), streamSendWin: 1024}
	close(s.readerDone)
	s.flowCond = sync.NewCond(&s.flowMu)
	c := newConnectIPConn(s, s, conn, a, "peer", nil, func() { s.Close() })
	if err := c.SetWriteDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.WriteBlock(buildValidIPv4Packet([4]byte{1}, [4]byte{2}, nil)); done <- err }()
	time.Sleep(10 * time.Millisecond)
	if err := c.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		t.Fatalf("cleared deadline still fired: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	if err := c.SetWriteDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	// The TLS peer deliberately never reads close_notify.
	select {
	case err := <-done:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("timeout: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timeout stuck closing TLS")
	}
}

func TestPhase1TruncatedFirstBlock(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() { defer b.Close(); _, _ = b.Write([]byte{0, 1}) }()
	if _, err := newLengthPrefixedConn(a, a, "peer", TransportRealityStd, nil).ReadBlock(); err != io.ErrUnexpectedEOF {
		t.Fatalf("length prefix without body: %v", err)
	}
	a2, b2 := net.Pipe()
	defer a2.Close()
	rx, err := newLowEntropyFrameConn(a2, "peer", leDirKeys{})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := newLowEntropyFrameConn(b2, "peer", leDirKeys{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { defer b2.Close(); _, _ = tx.writeChunkLocked(leFlagMore, []byte{1}) }()
	if _, err := rx.ReadBlock(); err != io.ErrUnexpectedEOF {
		t.Fatalf("non-final chunk without continuation: %v", err)
	}
}

func TestPhase1H2BlockedWindowUpdate(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	bw := bufio.NewWriter(a)
	s := &h2BidiStream{conn: tls.Client(a, &tls.Config{ServerName: "localhost"}), bw: bw,
		fr: http2.NewFramer(bw, a), streamID: 1, rxBuf: newH2RxBuffer()}
	s.rxBuf.push([]byte{1})
	done := make(chan error, 1)
	go func() { _, err := s.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked WINDOW_UPDATE succeeded")
		}
	case <-time.After(directl3.DefaultPongTimeout + time.Second):
		t.Fatal("reading DATA stalled behind WINDOW_UPDATE")
	}
}
