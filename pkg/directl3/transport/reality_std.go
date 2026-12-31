package transport

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"

	"github.com/mycyg/directl3/pkg/directl3"
)

const (
	// DefaultRealityMaxTimeDiff is the maximum client clock skew accepted by REALITY.
	DefaultRealityMaxTimeDiff = 60 * time.Second
	// DefaultRealityHandshakeTimeout bounds both TLS 1.3 REALITY and Stage-2 peer auth.
	DefaultRealityHandshakeTimeout = 10 * time.Second
	// DefaultRealityDialTimeout bounds client TCP dial latency.
	DefaultRealityDialTimeout = 8 * time.Second

	realityPeerAuthVersion byte   = 0x01
	realityPeerAuthLabel   string = "directl3-reality-peer-auth-v1"
	realityPeerAuthAckOK   byte   = 0x00
)

var realityClientVersion = [3]byte{1, 0, 0}

// RealityServerConfig configures the domainless TLS 1.3 REALITY ServerTransport.
type RealityServerConfig struct {
	// PrivateKeyHex is the server's 32-byte X25519 private key (64-hex or base64).
	PrivateKeyHex string
	// Dest is the borrow target address (host:port) mirrored to unauthenticated probers.
	Dest string
	// ServerNames is the allowlist of SNI hostnames accepted by REALITY.
	ServerNames []string
	// MaxTimeDiff limits client timestamp skew (defaults to 60s).
	MaxTimeDiff time.Duration
	// HandshakeTimeout bounds Stage-2 peer authentication after TLS 1.3 completes.
	HandshakeTimeout time.Duration
	// Peers is the dynamic PeerStore supplying active ShortIDs and per-peer Tokens.
	Peers *directl3.PeerStore
	// Guard is the Two-Phase FallbackGuard injected into reality.Config.DialContext.
	// If nil, a default FallbackGuard is created automatically.
	Guard *directl3.FallbackGuard
	// AuthCallback is optionally invoked after cryptographic authentication succeeds.
	AuthCallback AuthCallback
	// EnablePostHandshakeDetect enables upstream reality.DetectPostHandshakeRecordsLens
	// background target probing. Leave false when Dest is a loopback test server or
	// may be unreachable to avoid background probe goroutines.
	EnablePostHandshakeDetect bool
	// Show enables upstream REALITY verbose debug logging.
	Show bool
}

// RealityServer implements ServerTransport using upstream github.com/xtls/reality.Server
// paired with DirectL3's Two-Phase FallbackGuard and dynamic PeerStore.
type RealityServer struct {
	privKey          *ecdh.PrivateKey
	dest             string
	serverNames      map[string]bool
	maxTimeDiff      time.Duration
	handshakeTimeout time.Duration
	peers            *directl3.PeerStore
	guard            *directl3.FallbackGuard
	authCallback     AuthCallback
	show             bool

	closed atomic.Bool
}

// NewRealityServer validates configuration and initializes a RealityServer.
func NewRealityServer(cfg RealityServerConfig) (*RealityServer, error) {
	if cfg.Peers == nil {
		return nil, errors.New("reality-std server requires PeerStore")
	}
	privBytes, err := directl3.ParseX25519Key("reality_private_key", cfg.PrivateKeyHex)
	if err != nil {
		return nil, err
	}
	privKey, err := ecdh.X25519().NewPrivateKey(privBytes[:])
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 private key: %w", err)
	}
	dest := strings.TrimSpace(cfg.Dest)
	if dest == "" {
		return nil, errors.New("reality-std server requires dest (borrow target host:port)")
	}
	if len(cfg.ServerNames) == 0 {
		return nil, errors.New("reality-std server requires at least one server_name")
	}
	serverNames := make(map[string]bool, len(cfg.ServerNames))
	for _, sni := range cfg.ServerNames {
		s := strings.TrimSpace(sni)
		if s != "" {
			serverNames[s] = true
		}
	}
	if len(serverNames) == 0 {
		return nil, errors.New("reality-std server requires non-empty server_names")
	}

	maxTimeDiff := cfg.MaxTimeDiff
	if maxTimeDiff <= 0 {
		maxTimeDiff = DefaultRealityMaxTimeDiff
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultRealityHandshakeTimeout
	}
	guard := cfg.Guard
	if guard == nil {
		guard = directl3.NewFallbackGuard(directl3.DefaultFallbackGuardConfig())
	}

	s := &RealityServer{
		privKey:          privKey,
		dest:             dest,
		serverNames:      serverNames,
		maxTimeDiff:      maxTimeDiff,
		handshakeTimeout: hsTimeout,
		peers:            cfg.Peers,
		guard:            guard,
		authCallback:     cfg.AuthCallback,
		show:             cfg.Show,
	}

	if cfg.EnablePostHandshakeDetect {
		go reality.DetectPostHandshakeRecordsLens(s.buildRealityConfig())
	} else {
		// Pre-seed GlobalPostHandshakeRecordsLens so reality.Server never stalls in
		// its 5-second sleep loop waiting for background detection.
		for sni := range serverNames {
			for alpn := 0; alpn <= 2; alpn++ {
				key := dest + " " + sni + " " + strconv.Itoa(alpn)
				reality.GlobalPostHandshakeRecordsLens.LoadOrStore(key, []int{})
			}
		}
	}

	return s, nil
}

// Name returns TransportRealityStd ("reality-std").
func (s *RealityServer) Name() string { return TransportRealityStd }

// Guard returns the server's FallbackGuard for metrics inspection.
func (s *RealityServer) Guard() *directl3.FallbackGuard { return s.guard }

// Close marks the server closed.
func (s *RealityServer) Close() error {
	s.closed.Store(true)
	return nil
}

func (s *RealityServer) buildRealityConfig() *reality.Config {
	return &reality.Config{
		DialContext:            s.guard.DialContext,
		Show:                   s.show,
		Type:                   "tcp",
		Dest:                   s.dest,
		ServerNames:            s.serverNames,
		PrivateKey:             s.privKey,
		MaxTimeDiff:            s.maxTimeDiff,
		ShortIds:               s.peers.ActiveShortIDs(),
		SessionTicketsDisabled: true, // REALITY authenticates per-handshake via encrypted SessionId; tickets cannot be resumed
	}
}

// Handshake runs PreAuthGuard admission, upstream github.com/xtls/reality.Server
// (with TwoPhaseFallbackConn isolating fast legitimate handshakes from slow probes),
// and Stage-2 encrypted peer token authentication bound to the TLS 1.3 session.
func (s *RealityServer) Handshake(ctx context.Context, rawConn net.Conn) (result FrameConn, failure error) {
	stage := directl3.StageRealityHandshake
	defer func() {
		if failure != nil {
			failure = &directl3.StageError{Stage: stage, Err: failure}
		}
	}()

	if s.closed.Load() {
		_ = rawConn.Close()
		return nil, net.ErrClosed
	}

	stage = directl3.StagePreAuth
	releaseHS, err := s.guard.PreAuth.Acquire(ctx, rawConn.RemoteAddr())
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	defer releaseHS()
	stage = directl3.StageRealityHandshake

	// Outer safety deadline on rawConn so half-open unauthenticated probes can
	// never pin upstream reality.Server's io.Copy goroutine past HardDeadline.
	_ = rawConn.SetDeadline(time.Now().Add(s.guard.Config().HardDeadline))

	// Attach idempotent hooks to ctx:
	// 1. Phase-2 release frees the fast handshake pool slot immediately when a
	//    probe enters Phase 2 mirroring or quota-drop.
	// 2. Fallback abort closes rawConn ONLY when TwoPhaseFallbackConn self-terminates
	//    on Phase-2 quota drop, byte limit, or idle/hard timeout (never on clean
	//    Phase-1 Close() from legitimate handshakes), immediately unblocking
	//    upstream reality.Server's client-to-target io.Copy on half-open probes.
	var authed atomic.Bool
	var abortOnce sync.Once
	abortClient := func() {
		if authed.Load() {
			return
		}
		abortOnce.Do(func() {
			_ = rawConn.Close()
		})
	}

	hsCtx := directl3.ContextWithPhase2Release(ctx, releaseHS)
	hsCtx = directl3.ContextWithFallbackAbort(hsCtx, abortClient)

	rCfg := s.buildRealityConfig()
	// Attribute the guard dial on this handshake, even with concurrent listeners.
	var destFailed atomic.Bool
	rCfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := s.guard.DialContext(ctx, network, addr)
		if err != nil {
			destFailed.Store(true)
		}
		return conn, err
	}
	cwConn := ensureCloseWriteConn(rawConn)

	rConn, err := reality.Server(hsCtx, cwConn, rCfg)
	if err != nil {
		// Upstream reality.Server closes rawConn on error.
		if destFailed.Load() {
			stage = directl3.StageDestDial
			return nil, fmt.Errorf("%w: %v", ErrDestUnreachable, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrFallbackHandled, err)
	}
	authed.Store(true)
	stage = directl3.StagePeerAuth

	// Stage 1 (TLS 1.3 REALITY) succeeded! Verify ShortID is still active and
	// perform Stage-2 encrypted Peer Token verification bound to rConn.AuthKey.
	_ = rConn.SetDeadline(time.Now().Add(s.handshakeTimeout))

	shortPeer, ok := s.peers.ActiveByShortID(rConn.ClientShortId)
	if !ok {
		_ = rConn.Close()
		return nil, fmt.Errorf("%w: short_id revoked or unknown", ErrAuthFailed)
	}

	tlsState := convertRealityConnState(rConn.ConnectionState())
	fc := newLengthPrefixedConn(rConn, rawConn, "", TransportRealityStd, &tlsState)

	authBlock, err := fc.ReadBlock()
	if err != nil {
		_ = rConn.Close()
		return nil, fmt.Errorf("%w: read stage-2 peer auth: %v", ErrAuthFailed, err)
	}
	peerID, mac, err := decodeRealityPeerAuthBlock(authBlock)
	if err != nil {
		_ = rConn.Close()
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}

	verifiedPeer, ok := s.peers.VerifyAuthMAC(
		peerID,
		mac,
		realityPeerAuthLabel,
		[]byte(peerID),
		rConn.ClientShortId[:],
		rConn.AuthKey,
	)
	if !ok || verifiedPeer.ID != shortPeer.ID || verifiedPeer.ShortID != rConn.ClientShortId {
		_ = rConn.Close()
		return nil, fmt.Errorf("%w: peer %q token or short_id mismatch", ErrAuthFailed, peerID)
	}

	if s.authCallback != nil {
		info := AuthInfo{
			PeerID:     verifiedPeer.ID,
			ShortID:    verifiedPeer.ShortID,
			HasShortID: true,
			RemoteAddr: rConn.RemoteAddr(),
			LocalAddr:  rConn.LocalAddr(),
			Transport:  TransportRealityStd,
			TLSState:   &tlsState,
		}
		if err := s.authCallback(ctx, info); err != nil {
			_ = rConn.Close()
			return nil, fmt.Errorf("%w: callback rejected peer %q: %v", ErrAuthFailed, verifiedPeer.ID, err)
		}
	}

	if _, err := fc.WriteBlock([]byte{realityPeerAuthAckOK}); err != nil {
		_ = rConn.Close()
		return nil, fmt.Errorf("write stage-2 auth ack: %w", err)
	}

	_ = rConn.SetDeadline(time.Time{})
	_ = rawConn.SetDeadline(time.Time{})
	fc.peerID = verifiedPeer.ID
	s.guard.RecordAuthedHandshake()
	return fc, nil
}

// RealityClientConfig configures the domainless TLS 1.3 REALITY ClientTransport.
type RealityClientConfig struct {
	// PeerID identifies this client peer on the server.
	PeerID string
	// PublicKeyHex is the server's 32-byte X25519 public key (64-hex or base64).
	PublicKeyHex string
	// ShortIDHex is this peer's 16-char hex (8-byte) REALITY ShortID.
	ShortIDHex string
	// TokenHex is this peer's 64-char hex (32-byte) authentication token.
	TokenHex string
	// ServerName is the default SNI sent in ClientHello (can be overridden by EntryTarget.ServerName).
	ServerName string
	// KeepECH preserves GREASE ECH (0xfe0d) from Chrome 133 when true.
	// Defaults to false (non-ECH Chrome TLS 1.3 profile with X25519MLKEM768+X25519
	// as required by upstream github.com/xtls/reality v0.0.0-20261108101329-4bb46b2afd8b).
	KeepECH bool
	// DialTimeout bounds TCP dial latency (default 8s).
	DialTimeout time.Duration
	// HandshakeTimeout bounds the full TLS 1.3 + Stage-2 auth handshake (default 10s).
	HandshakeTimeout time.Duration
	// Dialer optionally overrides the underlying TCP dialer.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
}

// RealityClient implements ClientTransport using uTLS + upstream REALITY protocol
// with temporary Ed25519 certificate verification and standard TLS 1.3 record layer.
type RealityClient struct {
	peerID           string
	serverPubKey     *ecdh.PublicKey
	shortID          [8]byte
	token            [32]byte
	serverName       string
	keepECH          bool
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	dialer           func(ctx context.Context, network, addr string) (net.Conn, error)

	closed atomic.Bool
}

// NewRealityClient validates configuration and returns a RealityClient.
func NewRealityClient(cfg RealityClientConfig) (*RealityClient, error) {
	peerID := strings.TrimSpace(cfg.PeerID)
	if peerID == "" || len(peerID) > 64 {
		return nil, errors.New("reality-std client requires peer_id (1..64 chars)")
	}
	pubBytes, err := directl3.ParseX25519Key("reality_public_key", cfg.PublicKeyHex)
	if err != nil {
		return nil, err
	}
	serverPubKey, err := ecdh.X25519().NewPublicKey(pubBytes[:])
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}
	shortID, err := directl3.ParseShortIDHex(cfg.ShortIDHex)
	if err != nil {
		return nil, err
	}
	token, err := directl3.ParseTokenHex(cfg.TokenHex)
	if err != nil {
		return nil, err
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultRealityDialTimeout
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultRealityHandshakeTimeout
	}

	return &RealityClient{
		peerID:           peerID,
		serverPubKey:     serverPubKey,
		shortID:          shortID,
		token:            token,
		serverName:       strings.TrimSpace(cfg.ServerName),
		keepECH:          cfg.KeepECH,
		dialTimeout:      dialTimeout,
		handshakeTimeout: hsTimeout,
		dialer:           cfg.Dialer,
	}, nil
}

// Name returns TransportRealityStd ("reality-std").
func (c *RealityClient) Name() string { return TransportRealityStd }

// Close marks the client closed.
func (c *RealityClient) Close() error {
	c.closed.Store(true)
	return nil
}

// Dial connects to target, completes the full standard TLS 1.3 REALITY handshake
// (verifying the server's temporary HMAC-SHA512-signed Ed25519 certificate), and
// completes Stage-2 per-peer authentication.
func (c *RealityClient) Dial(ctx context.Context, target EntryTarget) (FrameConn, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	if strings.TrimSpace(target.Address) == "" {
		return nil, errors.New("reality-std client dial requires target address")
	}

	sni := strings.TrimSpace(target.ServerName)
	if sni == "" {
		sni = c.serverName
	}
	if sni == "" {
		return nil, errors.New("reality-std client dial requires server_name (SNI)")
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, c.dialTimeout)
	defer dialCancel()

	var rawConn net.Conn
	var err error
	if c.dialer != nil {
		rawConn, err = c.dialer(dialCtx, "tcp", target.Address)
	} else {
		d := &net.Dialer{Timeout: c.dialTimeout}
		rawConn, err = d.DialContext(dialCtx, "tcp", target.Address)
	}
	if err != nil {
		return nil, err
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, c.handshakeTimeout)
	defer hsCancel()

	if dl, ok := hsCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	fc, err := c.handshakeOverConn(hsCtx, rawConn, sni)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return fc, nil
}

func (c *RealityClient) handshakeOverConn(ctx context.Context, rawConn net.Conn, sni string) (result FrameConn, failure error) {
	stage := directl3.StageTLSHandshake
	defer func() {
		if failure != nil {
			failure = &directl3.StageError{Stage: stage, Err: failure}
		}
	}()

	spec, err := buildRealityChromeSpec(c.keepECH)
	if err != nil {
		return nil, fmt.Errorf("build uTLS Chrome spec: %w", err)
	}

	var (
		authKeyMu    sync.Mutex
		authKey      []byte
		certVerified atomic.Bool
	)

	uCfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // REALITY authenticates via temporary HMAC-SHA512 cert below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("%w: server presented no certificate", ErrAuthFailed)
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("%w: parse server cert: %v", ErrAuthFailed, err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				// Received borrow destination's real RSA/ECDSA certificate (fallback or MITM).
				return fmt.Errorf("%w: non-REALITY server certificate (fallback or MITM)", ErrAuthFailed)
			}
			authKeyMu.Lock()
			keyCopy := append([]byte(nil), authKey...)
			authKeyMu.Unlock()
			if len(keyCopy) != 32 {
				return fmt.Errorf("%w: missing REALITY auth key", ErrAuthFailed)
			}
			h := hmac.New(sha512.New, keyCopy)
			h.Write(pub)
			expectedSig := h.Sum(nil)
			if !hmac.Equal(cert.Signature, expectedSig) {
				return fmt.Errorf("%w: REALITY temporary certificate signature mismatch", ErrAuthFailed)
			}
			certVerified.Store(true)
			return nil
		},
	}

	uConn := utls.UClient(rawConn, uCfg, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, fmt.Errorf("uTLS ApplyPreset: %w", err)
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("uTLS BuildHandshakeState: %w", err)
	}

	hello := uConn.HandshakeState.Hello
	if len(hello.Random) != 32 {
		return nil, errors.New("uTLS ClientHello random length != 32")
	}

	// Upstream github.com/xtls/reality derives AuthKey using standalone X25519 keyshare
	// when present, falling back to the X25519 component inside X25519MLKEM768.
	ksKeys := uConn.HandshakeState.State13.KeyShareKeys
	if ksKeys == nil {
		return nil, errors.New("uTLS ClientHello missing TLS 1.3 KeyShareKeys")
	}
	ecdhePriv := ksKeys.Ecdhe
	if ecdhePriv == nil {
		ecdhePriv = ksKeys.MlkemEcdhe
	}
	if ecdhePriv == nil {
		return nil, errors.New("uTLS ClientHello missing X25519 keyshare")
	}

	sharedSecret, err := ecdhePriv.ECDH(c.serverPubKey)
	if err != nil {
		return nil, fmt.Errorf("REALITY ECDH: %w", err)
	}
	derivedAuthKey, err := hkdf.Key(sha256.New, sharedSecret, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, fmt.Errorf("REALITY HKDF: %w", err)
	}
	authKeyMu.Lock()
	authKey = derivedAuthKey
	authKeyMu.Unlock()

	// Marshal ClientHello with 32 zero bytes in SessionId so hello.Raw matches
	// the exact AAD verified by upstream reality.Server (tls.go:246-248).
	hello.SessionId = make([]byte, 32)
	if err := uConn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("uTLS MarshalClientHello: %w", err)
	}
	if len(hello.Raw) < 71 {
		return nil, fmt.Errorf("unexpected ClientHello length %d", len(hello.Raw))
	}

	// Construct 16-byte REALITY SessionId plaintext:
	//   [0..2]  ClientVer (3B)
	//   [3]     0x00
	//   [4..7]  Unix timestamp uint32 big-endian
	//   [8..15] ShortId (8B)
	var plain [16]byte
	copy(plain[0:3], realityClientVersion[:])
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], c.shortID[:])

	block, err := aes.NewCipher(derivedAuthKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// AES-256-GCM seals 16B plaintext -> 32B ciphertext directly into SessionId.
	gcm.Seal(hello.SessionId[:0], hello.Random[20:32], plain[:], hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("%w: TLS 1.3 REALITY handshake failed: %v", ErrAuthFailed, err)
	}
	if !certVerified.Load() {
		return nil, fmt.Errorf("%w: REALITY temporary certificate was not verified", ErrAuthFailed)
	}

	stage = directl3.StagePeerAuth
	// Stage-2 encrypted per-peer authentication bound to derivedAuthKey.
	tlsState := convertUTLSConnState(uConn.ConnectionState())
	fc := newLengthPrefixedConn(uConn, rawConn, c.peerID, TransportRealityStd, &tlsState)

	mac := directl3.ComputePeerAuthMAC(
		c.token,
		realityPeerAuthLabel,
		[]byte(c.peerID),
		c.shortID[:],
		derivedAuthKey,
	)
	authBlock := encodeRealityPeerAuthBlock(c.peerID, mac[:])
	if _, err := fc.WriteBlock(authBlock); err != nil {
		return nil, fmt.Errorf("%w: send stage-2 peer auth: %v", ErrAuthFailed, err)
	}
	ack, err := fc.ReadBlock()
	if err != nil {
		return nil, fmt.Errorf("%w: read stage-2 auth ack: %v", ErrAuthFailed, err)
	}
	if len(ack) != 1 || ack[0] != realityPeerAuthAckOK {
		return nil, fmt.Errorf("%w: server rejected stage-2 peer auth (ack=%x)", ErrAuthFailed, ack)
	}

	return fc, nil
}

// buildRealityChromeSpec constructs a Chrome TLS 1.3 ClientHelloSpec compatible
// with upstream github.com/xtls/reality v0.0.0-20261108101329-4bb46b2afd8b
// (which mandates X25519MLKEM768 before optional X25519), while stripping GREASE
// ECH (0xfe0d) by default when keepECH is false.
func buildRealityChromeSpec(keepECH bool) (utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return spec, err
	}
	if keepECH {
		return spec, nil
	}
	filtered := make([]utls.TLSExtension, 0, len(spec.Extensions))
	for _, ext := range spec.Extensions {
		if _, isECH := ext.(*utls.GREASEEncryptedClientHelloExtension); isECH {
			continue
		}
		filtered = append(filtered, ext)
	}
	spec.Extensions = filtered
	return spec, nil
}

func encodeRealityPeerAuthBlock(peerID string, mac []byte) []byte {
	out := make([]byte, 2+len(peerID)+len(mac))
	out[0] = realityPeerAuthVersion
	out[1] = byte(len(peerID))
	copy(out[2:2+len(peerID)], peerID)
	copy(out[2+len(peerID):], mac)
	return out
}

func decodeRealityPeerAuthBlock(b []byte) (peerID string, mac []byte, err error) {
	if len(b) < 2+sha256.Size || b[0] != realityPeerAuthVersion {
		return "", nil, errors.New("malformed stage-2 peer auth block")
	}
	idLen := int(b[1])
	if idLen == 0 || 2+idLen+sha256.Size != len(b) {
		return "", nil, errors.New("invalid stage-2 peer auth length")
	}
	return string(b[2 : 2+idLen]), b[2+idLen:], nil
}

func convertRealityConnState(st reality.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:            st.Version,
		HandshakeComplete:  st.HandshakeComplete,
		DidResume:          st.DidResume,
		CipherSuite:        st.CipherSuite,
		NegotiatedProtocol: st.NegotiatedProtocol,
		ServerName:         st.ServerName,
		PeerCertificates:   st.PeerCertificates,
		VerifiedChains:     st.VerifiedChains,
	}
}

func convertUTLSConnState(st utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:            st.Version,
		HandshakeComplete:  st.HandshakeComplete,
		DidResume:          st.DidResume,
		CipherSuite:        st.CipherSuite,
		NegotiatedProtocol: st.NegotiatedProtocol,
		ServerName:         st.ServerName,
		PeerCertificates:   st.PeerCertificates,
		VerifiedChains:     st.VerifiedChains,
	}
}

// closeWriteAdapter ensures any net.Conn satisfies upstream reality.CloseWriteConn.
type closeWriteAdapter struct {
	net.Conn
}

func (a closeWriteAdapter) CloseWrite() error {
	return nil
}

func ensureCloseWriteConn(c net.Conn) net.Conn {
	if _, ok := c.(reality.CloseWriteConn); ok {
		return c
	}
	return closeWriteAdapter{Conn: c}
}
