package transport

import (
	"bufio"
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/mycyg/directl3/pkg/directl3"
)

const (
	// Low-entropy 16-symbol printable ASCII alphabet (all bytes in 0x20..0x7e):
	//   2 symbols with popcount=1 (' ', '@')
	//  11 symbols with popcount=2 ('!', '"', '$', '(', '0', 'A', 'B', 'D', 'H', 'P', '`')
	//   3 symbols with popcount=3 ('1', '2', '4')
	// Mean popcount = 2.0625 bits/byte; strict worst-case max = 3.0 bits/byte.
	// 100% printable ASCII 0x20..0x7e for deterministic low-entropy wire framing.
	lowEntropyAlphabet       = " @!\"$(0ABDHP`124"
	leClientPlainBytes       = 72  // 8B shortID + 8B ts_masked + 8B rand8 + 32B cliPub + 16B mac
	leClientWireBytes        = 144 // 2x printable ASCII wire bytes
	leHeaderSplitChunk       = 16  // initial micro-split chunk (>= 8 printable ASCII bytes)
	leServerPlainBytes       = 48  // 32B srvPub + 16B confirmTag
	leServerWireBytes        = 96  // 2x printable ASCII wire bytes
	leAuthTimeWindowSec      = 60
	leReplayCacheTTL         = 120 * time.Second
	leReplayCacheMax         = 65536
	leMaxChunkPlain          = 16300
	leFlagFinal         byte = 0x00
	leFlagMore          byte = 0x01

	// DefaultLowEntropySplitDelay is the default micro-split pause between the initial
	// 16-byte printable ASCII header chunk and the remaining 128-byte handshake body.
	DefaultLowEntropySplitDelay = 3 * time.Millisecond
	// DefaultLowEntropyHandshakeTimeout bounds low-entropy handshakes.
	DefaultLowEntropyHandshakeTimeout = 8 * time.Second
	// DefaultLowEntropyDialTimeout bounds client TCP dial latency.
	DefaultLowEntropyDialTimeout = 8 * time.Second
)

var lowEntropyDecodeTbl [256]int8

func init() {
	for i := range lowEntropyDecodeTbl {
		lowEntropyDecodeTbl[i] = -1
	}
	for i := 0; i < len(lowEntropyAlphabet); i++ {
		lowEntropyDecodeTbl[lowEntropyAlphabet[i]] = int8(i)
	}
}

// EncodeLowEntropy encodes src into 2x printable ASCII bytes (0x20..0x7e)
// whose average Hamming weight is ~2.06 and strict worst-case is <= 3.0 (< 3.4).
func EncodeLowEntropy(src []byte) []byte {
	dst := make([]byte, len(src)*2)
	for i, b := range src {
		dst[i*2] = lowEntropyAlphabet[b>>4]
		dst[i*2+1] = lowEntropyAlphabet[b&0x0f]
	}
	return dst
}

// DecodeLowEntropy decodes EncodeLowEntropy output back to raw bytes.
func DecodeLowEntropy(src []byte) ([]byte, error) {
	if len(src)%2 != 0 {
		return nil, errors.New("odd low-entropy wire length")
	}
	dst := make([]byte, len(src)/2)
	for i := 0; i < len(dst); i++ {
		hi := lowEntropyDecodeTbl[src[i*2]]
		lo := lowEntropyDecodeTbl[src[i*2+1]]
		if hi < 0 || lo < 0 {
			return nil, errors.New("non-alphabet byte in low-entropy handshake")
		}
		dst[i] = byte(hi<<4) | byte(lo)
	}
	return dst, nil
}

// AveragePopcount computes the average number of 1-bits per byte in b.
func AveragePopcount(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	total := 0
	for _, x := range b {
		total += bits.OnesCount8(x)
	}
	return float64(total) / float64(len(b))
}

// IsAllPrintableASCII reports whether every byte in b lies in 0x20..0x7e.
func IsAllPrintableASCII(b []byte) bool {
	for _, x := range b {
		if x < 0x20 || x > 0x7e {
			return false
		}
	}
	return true
}

// LowEntropyServerConfig configures the domainless non-TLS Ex1+Ex2 ServerTransport.
type LowEntropyServerConfig struct {
	Peers            *directl3.PeerStore
	HandshakeTimeout time.Duration
	ReplayTTL        time.Duration
	AuthCallback     AuthCallback
}

// LowEntropyServer implements ServerTransport with Ex1+Ex2 low-entropy handshake,
// PeerStore authentication, bounded replay protection, and silent drop on invalid probes.
type LowEntropyServer struct {
	peers            *directl3.PeerStore
	handshakeTimeout time.Duration
	replay           *directl3.ReplayCache
	authCallback     AuthCallback

	RejectedProbes atomic.Uint64
	ReplayDrops    atomic.Uint64
	AuthedCount    atomic.Uint64
	closed         atomic.Bool
}

// NewLowEntropyServer constructs a validated LowEntropyServer.
func NewLowEntropyServer(cfg LowEntropyServerConfig) (*LowEntropyServer, error) {
	if cfg.Peers == nil {
		return nil, errors.New("lowentropy server requires PeerStore")
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultLowEntropyHandshakeTimeout
	}
	ttl := cfg.ReplayTTL
	if ttl <= 0 {
		ttl = leReplayCacheTTL
	}
	return &LowEntropyServer{
		peers:            cfg.Peers,
		handshakeTimeout: hsTimeout,
		replay:           directl3.NewReplayCache(ttl, leReplayCacheMax),
		authCallback:     cfg.AuthCallback,
	}, nil
}

// Name returns TransportLowEntropy ("lowentropy").
func (s *LowEntropyServer) Name() string { return TransportLowEntropy }

// Close marks the server closed.
func (s *LowEntropyServer) Close() error {
	s.closed.Store(true)
	return nil
}

// Handshake authenticates a low-entropy client connection. Any invalid, expired,
// revoked, or replayed probe is silently closed without sending any response bytes.
func (s *LowEntropyServer) Handshake(ctx context.Context, rawConn net.Conn) (result FrameConn, failure error) {
	defer func() {
		if errors.Is(failure, ErrProbeRejected) {
			failure = &directl3.StageError{Stage: directl3.StagePreAuth, Err: failure}
		}
	}()
	if s.closed.Load() {
		_ = rawConn.Close()
		return nil, net.ErrClosed
	}

	deadline := time.Now().Add(s.handshakeTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	_ = rawConn.SetDeadline(deadline)

	var cliWire [leClientWireBytes]byte
	if _, err := io.ReadFull(rawConn, cliWire[:]); err != nil {
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}

	plain, err := DecodeLowEntropy(cliWire[:])
	if err != nil || len(plain) != leClientPlainBytes {
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}

	var shortID [8]byte
	copy(shortID[:], plain[0:8])
	maskedTS := plain[8:16]
	rand8 := plain[16:24]
	cliPubBytes := plain[24:56]
	mac16 := plain[56:72]

	peer, ok := s.peers.ActiveByShortID(shortID)
	if !ok {
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}

	tsMask, err := deriveLETimestampMask(peer.Token[:], rand8)
	if err != nil {
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}
	var tsRaw [8]byte
	for i := 0; i < 8; i++ {
		tsRaw[i] = maskedTS[i] ^ tsMask[i]
	}

	now := time.Now()
	ts := int64(binary.BigEndian.Uint64(tsRaw[:]))
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > leAuthTimeWindowSec {
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}

	expectedMAC := directl3.ComputePeerAuthMAC(peer.Token, "directl3-le-v1-auth", shortID[:], tsRaw[:], rand8, cliPubBytes)
	if !hmac.Equal(expectedMAC[:16], mac16) {
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}

	replayInput := make([]byte, 0, len("le-v1-replay:")+8+8+16)
	replayInput = append(replayInput, "le-v1-replay:"...)
	replayInput = append(replayInput, shortID[:]...)
	replayInput = append(replayInput, rand8...)
	replayInput = append(replayInput, mac16...)
	replayKey := sha256.Sum256(replayInput)
	if s.replay.CheckAndAdd(replayKey, now) {
		s.ReplayDrops.Add(1)
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}

	cliPub, err := ecdh.X25519().NewPublicKey(cliPubBytes)
	if err != nil {
		s.RejectedProbes.Add(1)
		_ = rawConn.Close()
		return nil, ErrProbeRejected
	}

	if s.authCallback != nil {
		info := AuthInfo{
			PeerID:     peer.ID,
			ShortID:    peer.ShortID,
			HasShortID: true,
			RemoteAddr: rawConn.RemoteAddr(),
			LocalAddr:  rawConn.LocalAddr(),
			Transport:  TransportLowEntropy,
		}
		if err := s.authCallback(ctx, info); err != nil {
			s.RejectedProbes.Add(1)
			_ = rawConn.Close()
			return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
		}
	}

	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	srvPub := srvPriv.PublicKey().Bytes()
	shared, err := srvPriv.ECDH(cliPub)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	chHash := sha256.Sum256(plain)
	shHash := sha256.Sum256(srvPub)
	keys, err := deriveLESessionKeys(shared, peer.Token[:], rand8, chHash[:], shHash[:])
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	var srvPlain [leServerPlainBytes]byte
	copy(srvPlain[0:32], srvPub)
	copy(srvPlain[32:48], keys.serverConfirm[:16])
	srvWire := EncodeLowEntropy(srvPlain[:])

	if err := writeFull(rawConn, srvWire); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})

	fc, err := newLowEntropyFrameConn(rawConn, peer.ID, keys.server)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	s.AuthedCount.Add(1)
	return fc, nil
}

// LowEntropyClientConfig configures the domainless non-TLS Ex1+Ex2 ClientTransport.
type LowEntropyClientConfig struct {
	PeerID           string
	ShortIDHex       string
	TokenHex         string
	SplitDelay       time.Duration
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	Dialer           func(ctx context.Context, network, addr string) (net.Conn, error)
}

// LowEntropyClient implements ClientTransport for domainless non-TLS Ex1+Ex2 mode.
type LowEntropyClient struct {
	peerID           string
	shortID          [8]byte
	token            [32]byte
	splitDelay       time.Duration
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	dialer           func(ctx context.Context, network, addr string) (net.Conn, error)
	closed           atomic.Bool
}

// NewLowEntropyClient validates configuration and returns a LowEntropyClient.
func NewLowEntropyClient(cfg LowEntropyClientConfig) (*LowEntropyClient, error) {
	peerID := strings.TrimSpace(cfg.PeerID)
	if peerID == "" || len(peerID) > 64 {
		return nil, errors.New("lowentropy client requires peer_id")
	}
	shortID, err := directl3.ParseShortIDHex(cfg.ShortIDHex)
	if err != nil {
		return nil, err
	}
	token, err := directl3.ParseTokenHex(cfg.TokenHex)
	if err != nil {
		return nil, err
	}
	splitDelay := cfg.SplitDelay
	if splitDelay == 0 {
		splitDelay = DefaultLowEntropySplitDelay
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultLowEntropyDialTimeout
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultLowEntropyHandshakeTimeout
	}
	return &LowEntropyClient{
		peerID:           peerID,
		shortID:          shortID,
		token:            token,
		splitDelay:       splitDelay,
		dialTimeout:      dialTimeout,
		handshakeTimeout: hsTimeout,
		dialer:           cfg.Dialer,
	}, nil
}

// Name returns TransportLowEntropy ("lowentropy").
func (c *LowEntropyClient) Name() string { return TransportLowEntropy }

// Close marks the client closed.
func (c *LowEntropyClient) Close() error {
	c.closed.Store(true)
	return nil
}

// Dial connects to target, performs the Ex1+Ex2 printable ASCII micro-split
// handshake, and returns a ChaCha20-Poly1305 encrypted FrameConn.
func (c *LowEntropyClient) Dial(ctx context.Context, target EntryTarget) (FrameConn, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	if strings.TrimSpace(target.Address) == "" {
		return nil, errors.New("lowentropy client dial requires target address")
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
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	deadline := time.Now().Add(c.handshakeTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	_ = rawConn.SetDeadline(deadline)

	fc, err := c.handshakeOverConn(ctx, rawConn)
	if err != nil {
		_ = rawConn.Close()
		return nil, &directl3.StageError{Stage: directl3.StagePeerAuth, Err: err}
	}
	_ = rawConn.SetDeadline(time.Time{})
	return fc, nil
}

func (c *LowEntropyClient) handshakeOverConn(ctx context.Context, rawConn net.Conn) (FrameConn, error) {
	cliPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cliPub := cliPriv.PublicKey().Bytes()

	var rand8 [8]byte
	if _, err := io.ReadFull(rand.Reader, rand8[:]); err != nil {
		return nil, err
	}
	var tsRaw [8]byte
	binary.BigEndian.PutUint64(tsRaw[:], uint64(time.Now().Unix()))

	tsMask, err := deriveLETimestampMask(c.token[:], rand8[:])
	if err != nil {
		return nil, err
	}

	var plain [leClientPlainBytes]byte
	copy(plain[0:8], c.shortID[:])
	for i := 0; i < 8; i++ {
		plain[8+i] = tsRaw[i] ^ tsMask[i]
	}
	copy(plain[16:24], rand8[:])
	copy(plain[24:56], cliPub)
	mac := directl3.ComputePeerAuthMAC(c.token, "directl3-le-v1-auth", c.shortID[:], tsRaw[:], rand8[:], cliPub)
	copy(plain[56:72], mac[:16])

	wire := EncodeLowEntropy(plain[:]) // 144 printable ASCII bytes, popcount <= 3.0

	// Ex1+Ex2 micro-split: emit initial 16B printable ASCII chunk, pause SplitDelay (3ms),
	// then emit remaining 128B handshake payload.
	if err := writeFull(rawConn, wire[:leHeaderSplitChunk]); err != nil {
		return nil, fmt.Errorf("write lowentropy header chunk: %w", err)
	}
	if c.splitDelay > 0 {
		timer := time.NewTimer(c.splitDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
	}
	if err := writeFull(rawConn, wire[leHeaderSplitChunk:]); err != nil {
		return nil, fmt.Errorf("write lowentropy handshake body: %w", err)
	}

	var srvWire [leServerWireBytes]byte
	if _, err := io.ReadFull(rawConn, srvWire[:]); err != nil {
		return nil, fmt.Errorf("%w: read lowentropy server response: %v", ErrAuthFailed, err)
	}
	srvPlain, err := DecodeLowEntropy(srvWire[:])
	if err != nil || len(srvPlain) != leServerPlainBytes {
		return nil, fmt.Errorf("%w: malformed lowentropy server response", ErrAuthFailed)
	}

	srvPub, err := ecdh.X25519().NewPublicKey(srvPlain[0:32])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid server X25519 pubkey", ErrAuthFailed)
	}
	shared, err := cliPriv.ECDH(srvPub)
	if err != nil {
		return nil, err
	}

	chHash := sha256.Sum256(plain[:])
	shHash := sha256.Sum256(srvPlain[0:32])
	keys, err := deriveLESessionKeys(shared, c.token[:], rand8[:], chHash[:], shHash[:])
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(srvPlain[32:48], keys.serverConfirm[:16]) {
		return nil, fmt.Errorf("%w: lowentropy server confirm mismatch", ErrAuthFailed)
	}

	return newLowEntropyFrameConn(rawConn, c.peerID, keys.client)
}

func deriveLETimestampMask(token, salt []byte) ([8]byte, error) {
	var out [8]byte
	k, err := hkdf.Key(sha256.New, token, salt, "directl3-le-v1-ts-mask", 8)
	if err != nil {
		return out, err
	}
	copy(out[:], k)
	return out, nil
}

type leDirKeys struct {
	txKey    [32]byte
	rxKey    [32]byte
	txSalt   [4]byte
	rxSalt   [4]byte
	txLenKey [32]byte
	rxLenKey [32]byte
}

type leDerivedKeys struct {
	serverConfirm [32]byte
	client        leDirKeys
	server        leDirKeys
}

func deriveLESessionKeys(shared, token, rand8, chHash, shHash []byte) (leDerivedKeys, error) {
	var out leDerivedKeys
	ikm := make([]byte, 0, len(shared)+len(token))
	ikm = append(ikm, shared...)
	ikm = append(ikm, token...)

	salt := make([]byte, 0, len(rand8)+len(chHash)+len(shHash))
	salt = append(salt, rand8...)
	salt = append(salt, chHash...)
	salt = append(salt, shHash...)

	const totalBytes = 32 + 32 + 32 + 4 + 4 + 32 + 32 // 168 bytes
	raw, err := hkdf.Key(sha256.New, ikm, salt, "directl3-le-v1-session-keys", totalBytes)
	if err != nil {
		return out, err
	}

	var c2sKey, s2cKey, c2sLenKey, s2cLenKey [32]byte
	var c2sSalt, s2cSalt [4]byte

	off := 0
	copy(out.serverConfirm[:], raw[off:off+32])
	off += 32
	copy(c2sKey[:], raw[off:off+32])
	off += 32
	copy(s2cKey[:], raw[off:off+32])
	off += 32
	copy(c2sSalt[:], raw[off:off+4])
	off += 4
	copy(s2cSalt[:], raw[off:off+4])
	off += 4
	copy(c2sLenKey[:], raw[off:off+32])
	off += 32
	copy(s2cLenKey[:], raw[off:off+32])

	out.client = leDirKeys{
		txKey:    c2sKey,
		rxKey:    s2cKey,
		txSalt:   c2sSalt,
		rxSalt:   s2cSalt,
		txLenKey: c2sLenKey,
		rxLenKey: s2cLenKey,
	}
	out.server = leDirKeys{
		txKey:    s2cKey,
		rxKey:    c2sKey,
		txSalt:   s2cSalt,
		rxSalt:   c2sSalt,
		txLenKey: s2cLenKey,
		rxLenKey: c2sLenKey,
	}
	return out, nil
}

// lowEntropyFrameConn implements FrameConn over ChaCha20-Poly1305 with
// stream-masked 2-byte ciphertext lengths and implicit monotonic nonces.
type lowEntropyFrameConn struct {
	conn   net.Conn
	br     *bufio.Reader
	peerID string

	txAEAD      cipher.AEAD
	rxAEAD      cipher.AEAD
	txSalt      [4]byte
	rxSalt      [4]byte
	txLenStream *chacha20.Cipher
	rxLenStream *chacha20.Cipher

	writeMu   sync.Mutex
	txCounter uint64
	txPlain   []byte
	txWire    []byte

	readMu    sync.Mutex
	rxCounter uint64
	rxWire    []byte
	rxPlain   []byte
}

func newLowEntropyFrameConn(conn net.Conn, peerID string, keys leDirKeys) (*lowEntropyFrameConn, error) {
	txAEAD, err := chacha20poly1305.New(keys.txKey[:])
	if err != nil {
		return nil, err
	}
	rxAEAD, err := chacha20poly1305.New(keys.rxKey[:])
	if err != nil {
		return nil, err
	}
	var txN, rxN [12]byte
	copy(txN[:4], keys.txSalt[:])
	copy(rxN[:4], keys.rxSalt[:])
	txLenStream, err := chacha20.NewUnauthenticatedCipher(keys.txLenKey[:], txN[:])
	if err != nil {
		return nil, err
	}
	rxLenStream, err := chacha20.NewUnauthenticatedCipher(keys.rxLenKey[:], rxN[:])
	if err != nil {
		return nil, err
	}
	return &lowEntropyFrameConn{
		conn:        conn,
		br:          bufio.NewReaderSize(conn, 32*1024),
		peerID:      peerID,
		txAEAD:      txAEAD,
		rxAEAD:      rxAEAD,
		txSalt:      keys.txSalt,
		rxSalt:      keys.rxSalt,
		txLenStream: txLenStream,
		rxLenStream: rxLenStream,
		txPlain:     make([]byte, 0, 2048),
		txWire:      make([]byte, 0, 2048),
		rxWire:      make([]byte, 2048),
		rxPlain:     make([]byte, 0, 2048),
	}, nil
}

func (c *lowEntropyFrameConn) WriteBlock(block []byte) (int, error) {
	if len(block) > MaxBlockSize {
		return 0, fmt.Errorf("%w: %d > %d", ErrBlockTooLarge, len(block), MaxBlockSize)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(block) <= leMaxChunkPlain {
		return c.writeChunkLocked(leFlagFinal, block)
	}
	total := 0
	for off := 0; off < len(block); {
		end := off + leMaxChunkPlain
		flag := leFlagMore
		if end >= len(block) {
			end = len(block)
			flag = leFlagFinal
		}
		n, err := c.writeChunkLocked(flag, block[off:end])
		total += n
		if err != nil {
			return total, err
		}
		off = end
	}
	return total, nil
}

func (c *lowEntropyFrameConn) writeChunkLocked(flag byte, chunk []byte) (int, error) {
	if c.txCounter == math.MaxUint64 {
		return 0, errors.New("lowentropy tx nonce exhausted")
	}

	plainLen := 1 + len(chunk)
	if cap(c.txPlain) < plainLen {
		c.txPlain = make([]byte, plainLen)
	} else {
		c.txPlain = c.txPlain[:plainLen]
	}
	c.txPlain[0] = flag
	copy(c.txPlain[1:], chunk)

	ctLen := plainLen + chacha20poly1305.Overhead
	totalWire := 2 + ctLen
	if cap(c.txWire) < totalWire {
		c.txWire = make([]byte, 2, totalWire)
	} else {
		c.txWire = c.txWire[:2]
	}
	binary.BigEndian.PutUint16(c.txWire[0:2], uint16(ctLen))
	c.txLenStream.XORKeyStream(c.txWire[0:2], c.txWire[0:2])

	var nonce [12]byte
	copy(nonce[0:4], c.txSalt[:])
	binary.BigEndian.PutUint64(nonce[4:12], c.txCounter)

	aad := c.txWire[:2]
	c.txWire = c.txAEAD.Seal(c.txWire, nonce[:], c.txPlain, aad)
	c.txCounter++

	if err := writeFull(c.conn, c.txWire); err != nil {
		return 0, err
	}
	return len(c.txWire), nil
}

func (c *lowEntropyFrameConn) ReadBlock() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	flag, chunk, err := c.readChunkLocked()
	if err != nil {
		return nil, err
	}
	if flag == leFlagFinal {
		return chunk, nil
	}

	buf := make([]byte, len(chunk), len(chunk)*2)
	copy(buf, chunk)
	for {
		flag, next, err := c.readChunkLocked()
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
		if len(buf)+len(next) > MaxBlockSize {
			return nil, ErrBlockTooLarge
		}
		buf = append(buf, next...)
		if flag == leFlagFinal {
			return buf, nil
		}
	}
}

func (c *lowEntropyFrameConn) readChunkLocked() (byte, []byte, error) {
	if c.rxCounter == math.MaxUint64 {
		return 0, nil, errors.New("lowentropy rx nonce exhausted")
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	var unmasked [2]byte
	c.rxLenStream.XORKeyStream(unmasked[:], hdr[:])
	ctLen := int(binary.BigEndian.Uint16(unmasked[:]))
	if ctLen < 1+chacha20poly1305.Overhead || ctLen > 1+leMaxChunkPlain+chacha20poly1305.Overhead {
		return 0, nil, fmt.Errorf("invalid lowentropy ciphertext length %d", ctLen)
	}
	if cap(c.rxWire) < ctLen {
		c.rxWire = make([]byte, ctLen)
	} else {
		c.rxWire = c.rxWire[:ctLen]
	}
	if _, err := io.ReadFull(c.br, c.rxWire); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}

	var nonce [12]byte
	copy(nonce[0:4], c.rxSalt[:])
	binary.BigEndian.PutUint64(nonce[4:12], c.rxCounter)

	plain, err := c.rxAEAD.Open(c.rxPlain[:0], nonce[:], c.rxWire, hdr[:])
	if err != nil {
		return 0, nil, fmt.Errorf("lowentropy AEAD auth failed: %w", err)
	}
	c.rxPlain = plain
	c.rxCounter++

	flag := plain[0]
	if flag != leFlagFinal && flag != leFlagMore {
		return 0, nil, fmt.Errorf("invalid lowentropy chunk flag 0x%02x", flag)
	}
	out := make([]byte, len(plain)-1)
	copy(out, plain[1:])
	return flag, out, nil
}

func (c *lowEntropyFrameConn) PeerID() string                     { return c.peerID }
func (c *lowEntropyFrameConn) TransportName() string              { return TransportLowEntropy }
func (c *lowEntropyFrameConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *lowEntropyFrameConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *lowEntropyFrameConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *lowEntropyFrameConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *lowEntropyFrameConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
func (c *lowEntropyFrameConn) Close() error                       { return c.conn.Close() }
func (c *lowEntropyFrameConn) RawConn() net.Conn                  { return c.conn }
func (c *lowEntropyFrameConn) TLSState() (tls.ConnectionState, bool) {
	return tls.ConnectionState{}, false
}
