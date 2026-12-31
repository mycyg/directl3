package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/mycyg/directl3/pkg/directl3"
)

const (
	// RFC 9484 Extended CONNECT protocol token and well-known URI template path.
	ConnectIPProtocol      = "connect-ip"
	ConnectIPWellKnownPath = "/.well-known/masque/ip/*/*/"

	// RFC 9297 Section 3.5 Capsule Types.
	CapsuleTypeDatagram           uint64 = 0x00
	CapsuleTypeAddressAssign      uint64 = 0x01
	CapsuleTypeAddressRequest     uint64 = 0x02
	CapsuleTypeRouteAdvertisement uint64 = 0x03

	// RFC 9484 Section 6 Context ID 0x00 strictly carries unmodified complete IP packets.
	ConnectIPContextIDRawIP uint64 = 0x00

	// maxRFC9000Varint is 2^62 - 1 per RFC 9000 Section 16.
	maxRFC9000Varint uint64 = (1 << 62) - 1
	// maxCapsuleValueLen caps memory allocated per single capsule read.
	maxCapsuleValueLen = 65535 + 16

	// DefaultConnectIPHandshakeTimeout bounds TLS + HTTP/2 CONNECT-IP establishment.
	DefaultConnectIPHandshakeTimeout = 10 * time.Second
	// DefaultConnectIPDialTimeout bounds TCP dial latency.
	DefaultConnectIPDialTimeout = 8 * time.Second

	h2InitialRecvWindow = 1 << 20 // 1 MiB receive flow-control window
)

var (
	// ErrInvalidIPPacket indicates a payload is not a complete, unmodified IPv4 or IPv6 packet.
	ErrInvalidIPPacket = errors.New("RFC 9484 violation: Context ID 0x00 must carry a single complete unmodified IP packet")
	// ErrVarintOverflow indicates a QUIC varint value exceeds 2^62-1.
	ErrVarintOverflow = errors.New("RFC 9000 varint exceeds 2^62-1")
	// ErrCapsuleTooLarge indicates an incoming capsule exceeds maxCapsuleValueLen.
	ErrCapsuleTooLarge = errors.New("RFC 9297 capsule exceeds maximum allowed size")
)

// --- Standalone RFC 9000 Varint + RFC 9297 Capsule + RFC 9484 IP Datagram Codec ---

// AppendVarint appends v encoded as an RFC 9000 Section 16 variable-length integer.
func AppendVarint(dst []byte, v uint64) ([]byte, error) {
	switch {
	case v < (1 << 6):
		return append(dst, byte(v)), nil
	case v < (1 << 14):
		return append(dst, byte(0x40|(v>>8)), byte(v)), nil
	case v < (1 << 30):
		return append(dst,
			byte(0x80|(v>>24)),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		), nil
	case v <= maxRFC9000Varint:
		return append(dst,
			byte(0xc0|(v>>56)),
			byte(v>>48),
			byte(v>>40),
			byte(v>>32),
			byte(v>>24),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		), nil
	default:
		return nil, ErrVarintOverflow
	}
}

// ReadVarint reads an RFC 9000 Section 16 variable-length integer from r.
func ReadVarint(r io.Reader) (uint64, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	prefix := first[0] >> 6
	val := uint64(first[0] & 0x3f)
	extra := (1 << prefix) - 1
	if extra == 0 {
		return val, nil
	}
	var rest [7]byte
	if _, err := io.ReadFull(r, rest[:extra]); err != nil {
		return 0, err
	}
	for i := 0; i < extra; i++ {
		val = (val << 8) | uint64(rest[i])
	}
	return val, nil
}

// Capsule represents a single RFC 9297 Section 3.2 Capsule.
type Capsule struct {
	Type  uint64
	Value []byte
}

// EncodeCapsule serializes a Capsule as [Type(varint)][Length(varint)][Value].
func EncodeCapsule(c Capsule) ([]byte, error) {
	buf := make([]byte, 0, 16+len(c.Value))
	var err error
	buf, err = AppendVarint(buf, c.Type)
	if err != nil {
		return nil, err
	}
	buf, err = AppendVarint(buf, uint64(len(c.Value)))
	if err != nil {
		return nil, err
	}
	buf = append(buf, c.Value...)
	return buf, nil
}

// ReadCapsule reads one RFC 9297 Capsule from r.
func ReadCapsule(r io.Reader) (Capsule, error) {
	cType, err := ReadVarint(r)
	if err != nil {
		return Capsule{}, err
	}
	cLen, err := ReadVarint(r)
	if err != nil {
		return Capsule{}, err
	}
	if cLen > maxCapsuleValueLen {
		return Capsule{}, fmt.Errorf("%w: %d > %d", ErrCapsuleTooLarge, cLen, maxCapsuleValueLen)
	}
	val := make([]byte, int(cLen))
	if cLen > 0 {
		if _, err := io.ReadFull(r, val); err != nil {
			return Capsule{}, err
		}
	}
	return Capsule{Type: cType, Value: val}, nil
}

// ValidateRawIPPacket strictly validates that pkt is a single complete, unmodified
// IPv4 or IPv6 packet with ZERO trailing padding, chaff, or private framing.
func ValidateRawIPPacket(pkt []byte) error {
	if len(pkt) < 20 {
		return fmt.Errorf("%w: packet too short (%d bytes)", ErrInvalidIPPacket, len(pkt))
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return fmt.Errorf("%w: invalid IPv4 IHL %d (len=%d)", ErrInvalidIPPacket, ihl, len(pkt))
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen < ihl || totalLen != len(pkt) {
			return fmt.Errorf("%w: IPv4 total_len=%d != payload_len=%d", ErrInvalidIPPacket, totalLen, len(pkt))
		}
		return nil
	case 6:
		if len(pkt) < 40 {
			return fmt.Errorf("%w: IPv6 packet too short (%d bytes)", ErrInvalidIPPacket, len(pkt))
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if 40+payloadLen != len(pkt) {
			return fmt.Errorf("%w: IPv6 40+payload_len=%d != packet_len=%d", ErrInvalidIPPacket, 40+payloadLen, len(pkt))
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown IP version %d", ErrInvalidIPPacket, ver)
	}
}

// EncodeIPDatagramCapsule encodes a single complete unmodified IP packet into an
// RFC 9297 Capsule Type 0x00 (DATAGRAM) with RFC 9484 Context ID 0x00.
func EncodeIPDatagramCapsule(ipPacket []byte) ([]byte, error) {
	if err := ValidateRawIPPacket(ipPacket); err != nil {
		return nil, err
	}
	// Context ID 0x00 encodes as a single byte 0x00.
	val := make([]byte, 1+len(ipPacket))
	val[0] = 0x00
	copy(val[1:], ipPacket)
	return EncodeCapsule(Capsule{
		Type:  CapsuleTypeDatagram,
		Value: val,
	})
}

// DecodeIPDatagramCapsule parses an RFC 9297 Type 0x00 DATAGRAM capsule into
// its RFC 9484 Context ID and payload, enforcing ValidateRawIPPacket when Context ID == 0x00.
func DecodeIPDatagramCapsule(c Capsule) (contextID uint64, ipPacket []byte, err error) {
	if c.Type != CapsuleTypeDatagram {
		return 0, nil, fmt.Errorf("expected DATAGRAM capsule type 0x00, got 0x%x", c.Type)
	}
	br := bytes.NewReader(c.Value)
	ctxID, err := ReadVarint(br)
	if err != nil {
		return 0, nil, fmt.Errorf("read DATAGRAM context_id: %w", err)
	}
	rem := c.Value[len(c.Value)-br.Len():]
	if ctxID == ConnectIPContextIDRawIP {
		if err := ValidateRawIPPacket(rem); err != nil {
			return ctxID, nil, err
		}
	}
	out := make([]byte, len(rem))
	copy(out, rem)
	return ctxID, out, nil
}

// CapsuleParser is a standalone RFC 9297 / RFC 9484 streaming parser for
// independent compliance verification and transport decoding.
type CapsuleParser struct {
	r *bufio.Reader
}

// NewCapsuleParser wraps r in a standalone RFC 9297/9484 CapsuleParser.
func NewCapsuleParser(r io.Reader) *CapsuleParser {
	if br, ok := r.(*bufio.Reader); ok {
		return &CapsuleParser{r: br}
	}
	return &CapsuleParser{r: bufio.NewReaderSize(r, 32*1024)}
}

// NextCapsule reads the next RFC 9297 Capsule verbatim.
func (p *CapsuleParser) NextCapsule() (Capsule, error) {
	return ReadCapsule(p.r)
}

// NextIPPacket reads capsules until a Type 0x00 DATAGRAM with Context ID 0x00
// arrives (skipping unknown capsule types per RFC 9297 Section 3.2), validates
// that it contains a single complete unmodified IP packet, and returns the packet.
func (p *CapsuleParser) NextIPPacket() ([]byte, error) {
	for {
		c, err := p.NextCapsule()
		if err != nil {
			return nil, err
		}
		if c.Type != CapsuleTypeDatagram {
			// RFC 9297 §3.2: endpoints MUST ignore unknown capsule types.
			continue
		}
		ctxID, pkt, err := DecodeIPDatagramCapsule(c)
		if err != nil {
			return nil, err
		}
		if ctxID != ConnectIPContextIDRawIP {
			continue
		}
		return pkt, nil
	}
}

// --- Pure Standard RFC 9484 HTTP/2 CONNECT-IP Server ---

// ConnectIPServerConfig configures the RFC 9484 HTTP/2 CONNECT-IP ServerTransport.
type ConnectIPServerConfig struct {
	// TLSConfig must supply at least one certificate (or GetCertificate).
	// NextProtos will include "h2" and MinVersion defaults to TLS 1.3.
	TLSConfig        *tls.Config
	Peers            *directl3.PeerStore
	HandshakeTimeout time.Duration
	PathPrefix       string // defaults to "/.well-known/masque/ip/"
	AuthCallback     AuthCallback
}

// ConnectIPServer implements ServerTransport over pure standard TLS + HTTP/2
// Extended CONNECT (:method=CONNECT, :protocol=connect-ip, RFC 8441/9297/9484)
// using golang.org/x/net/http2.Framer + HPACK directly (so RFC 8441 Extended
// CONNECT works natively without requiring GODEBUG=http2xconnect=1).
type ConnectIPServer struct {
	tlsConfig        *tls.Config
	peers            *directl3.PeerStore
	handshakeTimeout time.Duration
	pathPrefix       string
	authCallback     AuthCallback
	closed           atomic.Bool
}

// NewConnectIPServer validates configuration and creates a ConnectIPServer.
func NewConnectIPServer(cfg ConnectIPServerConfig) (*ConnectIPServer, error) {
	if cfg.TLSConfig == nil || (len(cfg.TLSConfig.Certificates) == 0 && cfg.TLSConfig.GetCertificate == nil && cfg.TLSConfig.GetConfigForClient == nil) {
		return nil, errors.New("connect-ip server requires TLSConfig with server certificate")
	}
	if cfg.Peers == nil {
		return nil, errors.New("connect-ip server requires PeerStore")
	}
	tCfg := cfg.TLSConfig.Clone()
	if tCfg.MinVersion == 0 {
		tCfg.MinVersion = tls.VersionTLS13
	}
	hasH2 := false
	for _, p := range tCfg.NextProtos {
		if p == "h2" {
			hasH2 = true
			break
		}
	}
	if !hasH2 {
		tCfg.NextProtos = append([]string{"h2"}, tCfg.NextProtos...)
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultConnectIPHandshakeTimeout
	}
	prefix := strings.TrimSpace(cfg.PathPrefix)
	if prefix == "" {
		prefix = "/.well-known/masque/ip/"
	}
	return &ConnectIPServer{
		tlsConfig:        tCfg,
		peers:            cfg.Peers,
		handshakeTimeout: hsTimeout,
		pathPrefix:       prefix,
		authCallback:     cfg.AuthCallback,
	}, nil
}

// Name returns TransportConnectIP ("connect-ip").
func (s *ConnectIPServer) Name() string { return TransportConnectIP }

// Close marks the server closed.
func (s *ConnectIPServer) Close() error {
	s.closed.Store(true)
	return nil
}

// Handshake upgrades rawConn via TLS (ALPN "h2") and accepts an RFC 9484
// Extended CONNECT (:method=CONNECT, :protocol=connect-ip) stream.
func (s *ConnectIPServer) Handshake(ctx context.Context, rawConn net.Conn) (FrameConn, error) {
	if s.closed.Load() {
		_ = rawConn.Close()
		return nil, net.ErrClosed
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, s.handshakeTimeout)
	defer hsCancel()

	tlsConn := tls.Server(rawConn, s.tlsConfig)
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("connect-ip TLS handshake: %w", err)
	}
	tlsState := tlsConn.ConnectionState()
	if tlsState.NegotiatedProtocol != "h2" {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("connect-ip requires ALPN h2, negotiated %q", tlsState.NegotiatedProtocol)
	}

	if dl, ok := hsCtx.Deadline(); ok {
		_ = tlsConn.SetDeadline(dl)
	}

	br := bufio.NewReaderSize(tlsConn, 32*1024)
	bw := bufio.NewWriterSize(tlsConn, 32*1024)
	fr := http2.NewFramer(bw, br)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

	// 1. Read exact 24-byte HTTP/2 client connection preface.
	var preface [len(http2.ClientPreface)]byte
	if _, err := io.ReadFull(br, preface[:]); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read h2 client preface: %w", err)
	}
	if string(preface[:]) != http2.ClientPreface {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("%w: invalid HTTP/2 client preface", ErrAuthFailed)
	}

	// 2. Send server SETTINGS advertising SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 (RFC 8441).
	if err := fr.WriteSettings(
		http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2InitialRecvWindow},
		http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16384},
		http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1},
	); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("write server h2 settings: %w", err)
	}
	if err := fr.WriteWindowUpdate(0, h2InitialRecvWindow); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("write server h2 conn window update: %w", err)
	}
	if err := bw.Flush(); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("flush server h2 settings: %w", err)
	}

	// 3. Process frames until the client's Extended CONNECT HEADERS frame arrives.
	var (
		peerMaxFrame  = 16384
		connSendWin   = int64(65535)
		streamSendWin = int64(65535)
		prevInitWin   = int64(65535)
	)

	sendStatusAndClose := func(streamID uint32, status int) {
		var hbuf bytes.Buffer
		henc := hpack.NewEncoder(&hbuf)
		_ = henc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
		_ = fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: hbuf.Bytes(),
			EndStream:     true,
			EndHeaders:    true,
		})
		_ = bw.Flush()
		_ = tlsConn.Close()
	}

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("%w: read h2 request frame: %v", ErrAuthFailed, err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			_ = f.ForeachSetting(func(st http2.Setting) error {
				switch st.ID {
				case http2.SettingMaxFrameSize:
					if st.Val >= 16384 && st.Val <= 16777215 {
						peerMaxFrame = int(st.Val)
					}
				case http2.SettingInitialWindowSize:
					delta := int64(st.Val) - prevInitWin
					prevInitWin = int64(st.Val)
					streamSendWin += delta
				}
				return nil
			})
			if err := fr.WriteSettingsAck(); err != nil {
				_ = tlsConn.Close()
				return nil, err
			}
			if err := bw.Flush(); err != nil {
				_ = tlsConn.Close()
				return nil, err
			}

		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				connSendWin += int64(f.Increment)
			}

		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
				_ = bw.Flush()
			}

		case *http2.MetaHeadersFrame:
			method := f.PseudoValue("method")
			proto := f.PseudoValue("protocol")
			scheme := f.PseudoValue("scheme")
			reqPath := f.PseudoValue("path")

			if method != http.MethodConnect || proto != ConnectIPProtocol || scheme != "https" {
				sendStatusAndClose(f.StreamID, http.StatusMethodNotAllowed)
				return nil, fmt.Errorf("%w: expected Extended CONNECT connect-ip, got method=%q protocol=%q", ErrAuthFailed, method, proto)
			}
			if !strings.HasPrefix(reqPath, s.pathPrefix) {
				sendStatusAndClose(f.StreamID, http.StatusNotFound)
				return nil, fmt.Errorf("%w: invalid masque path %q", ErrAuthFailed, reqPath)
			}

			hdrs := make(map[string]string, len(f.Fields))
			for _, hf := range f.RegularFields() {
				hdrs[strings.ToLower(hf.Name)] = hf.Value
			}

			peer, ok := s.authenticateHeaders(hdrs)
			if !ok {
				sendStatusAndClose(f.StreamID, http.StatusForbidden)
				return nil, fmt.Errorf("%w: invalid or revoked bearer credentials", ErrAuthFailed)
			}

			if s.authCallback != nil {
				stCopy := tlsState
				info := AuthInfo{
					PeerID:     peer.ID,
					ShortID:    peer.ShortID,
					HasShortID: true,
					RemoteAddr: rawConn.RemoteAddr(),
					LocalAddr:  rawConn.LocalAddr(),
					Transport:  TransportConnectIP,
					TLSState:   &stCopy,
				}
				if err := s.authCallback(ctx, info); err != nil {
					sendStatusAndClose(f.StreamID, http.StatusForbidden)
					return nil, fmt.Errorf("%w: callback rejected peer %q: %v", ErrAuthFailed, peer.ID, err)
				}
			}

			// Send 200 OK + Capsule-Protocol: ?1 response HEADERS (EndStream=false).
			var hbuf bytes.Buffer
			henc := hpack.NewEncoder(&hbuf)
			_ = henc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = henc.WriteField(hpack.HeaderField{Name: "capsule-protocol", Value: "?1"})
			if err := fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      f.StreamID,
				BlockFragment: hbuf.Bytes(),
				EndStream:     false,
				EndHeaders:    true,
			}); err != nil {
				_ = tlsConn.Close()
				return nil, fmt.Errorf("write 200 connect-ip headers: %w", err)
			}
			if err := bw.Flush(); err != nil {
				_ = tlsConn.Close()
				return nil, err
			}

			_ = tlsConn.SetDeadline(time.Time{})

			rxBuf := newH2RxBuffer()
			stream := &h2BidiStream{
				conn:          tlsConn,
				bw:            bw,
				fr:            fr,
				streamID:      f.StreamID,
				rxBuf:         rxBuf,
				readerDone:    make(chan struct{}),
				connSendWin:   connSendWin,
				streamSendWin: streamSendWin,
				maxFrameSize:  peerMaxFrame,
				prevPeerInit:  prevInitWin,
			}
			stream.flowCond = sync.NewCond(&stream.flowMu)
			go stream.readLoop(nil, nil)

			return newConnectIPConn(
				stream,
				stream,
				tlsConn,
				rawConn,
				peer.ID,
				&tlsState,
				func() {
					_ = stream.Close()
				},
			), nil
		}
	}
}

func (s *ConnectIPServer) authenticateHeaders(hdrs map[string]string) (directl3.PeerRecord, bool) {
	auth := strings.TrimSpace(hdrs["authorization"])
	if !strings.HasPrefix(auth, "Bearer ") {
		return directl3.PeerRecord{}, false
	}
	tokenHex := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	peerID := strings.TrimSpace(hdrs["x-directl3-peer"])
	if peerID != "" {
		return s.peers.VerifyTokenHex(peerID, tokenHex)
	}
	decoded, err := hex.DecodeString(tokenHex)
	if err != nil || len(decoded) != 32 {
		return directl3.PeerRecord{}, false
	}
	return s.peers.AuthenticateByToken(decoded)
}

// --- Pure Standard RFC 9484 HTTP/2 CONNECT-IP Client ---

// ConnectIPClientConfig configures the RFC 9484 HTTP/2 CONNECT-IP ClientTransport.
type ConnectIPClientConfig struct {
	PeerID           string
	TokenHex         string
	TLSConfig        *tls.Config // optional base TLSConfig (ServerName, RootCAs, InsecureSkipVerify)
	ServerName       string      // default SNI / :authority if EntryTarget.ServerName is empty
	Path             string      // defaults to "/.well-known/masque/ip/*/*/"
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	Dialer           func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ConnectIPClient implements ClientTransport over pure standard TLS + HTTP/2
// Extended CONNECT (:method=CONNECT, :protocol=connect-ip, RFC 8441/9297/9484).
type ConnectIPClient struct {
	peerID           string
	tokenHex         string
	baseTLS          *tls.Config
	serverName       string
	path             string
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	dialer           func(ctx context.Context, network, addr string) (net.Conn, error)
	closed           atomic.Bool
}

// NewConnectIPClient validates configuration and returns a ConnectIPClient.
func NewConnectIPClient(cfg ConnectIPClientConfig) (*ConnectIPClient, error) {
	peerID := strings.TrimSpace(cfg.PeerID)
	if peerID == "" || len(peerID) > 64 {
		return nil, errors.New("connect-ip client requires peer_id")
	}
	token, err := directl3.ParseTokenHex(cfg.TokenHex)
	if err != nil {
		return nil, err
	}
	var baseTLS *tls.Config
	if cfg.TLSConfig != nil {
		baseTLS = cfg.TLSConfig.Clone()
	} else {
		baseTLS = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	if baseTLS.MinVersion == 0 {
		baseTLS.MinVersion = tls.VersionTLS13
	}
	baseTLS.NextProtos = []string{"h2"}

	p := strings.TrimSpace(cfg.Path)
	if p == "" {
		p = ConnectIPWellKnownPath
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultConnectIPDialTimeout
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultConnectIPHandshakeTimeout
	}
	return &ConnectIPClient{
		peerID:           peerID,
		tokenHex:         hex.EncodeToString(token[:]),
		baseTLS:          baseTLS,
		serverName:       strings.TrimSpace(cfg.ServerName),
		path:             p,
		dialTimeout:      dialTimeout,
		handshakeTimeout: hsTimeout,
		dialer:           cfg.Dialer,
	}, nil
}

// Name returns TransportConnectIP ("connect-ip").
func (c *ConnectIPClient) Name() string { return TransportConnectIP }

// Close marks the client closed.
func (c *ConnectIPClient) Close() error {
	c.closed.Store(true)
	return nil
}

// Dial opens a TLS 1.3 + HTTP/2 connection and establishes an RFC 9484 CONNECT-IP
// stream carrying unmodified IP packets in Capsule Type 0x00 / Context ID 0x00.
func (c *ConnectIPClient) Dial(ctx context.Context, target EntryTarget) (FrameConn, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	if strings.TrimSpace(target.Address) == "" {
		return nil, errors.New("connect-ip client dial requires target address")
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

	tCfg := c.baseTLS.Clone()
	sni := strings.TrimSpace(target.ServerName)
	if sni == "" {
		sni = c.serverName
	}
	if sni != "" {
		tCfg.ServerName = sni
	} else if tCfg.ServerName == "" {
		if host, _, err := net.SplitHostPort(target.Address); err == nil {
			tCfg.ServerName = host
		}
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, c.handshakeTimeout)
	defer hsCancel()

	tlsConn := tls.Client(rawConn, tCfg)
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("connect-ip TLS handshake: %w", err)
	}
	tlsState := tlsConn.ConnectionState()
	if tlsState.NegotiatedProtocol != "h2" {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("connect-ip requires ALPN h2, negotiated %q", tlsState.NegotiatedProtocol)
	}

	authority := tCfg.ServerName
	if authority == "" {
		authority = target.Address
	}

	stream, err := openH2ExtendedConnectStream(hsCtx, tlsConn, h2ExtendedConnectRequest{
		Authority: authority,
		Path:      c.path,
		Protocol:  ConnectIPProtocol,
		Headers: [][2]string{
			{"capsule-protocol", "?1"},
			{"authorization", "Bearer " + c.tokenHex},
			{"x-directl3-peer", c.peerID},
		},
	})
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	return newConnectIPConn(
		stream,
		stream,
		tlsConn,
		rawConn,
		c.peerID,
		&tlsState,
		func() {
			_ = stream.Close()
		},
	), nil
}

// --- Shared HTTP/2 Bidirectional Stream Engine (RFC 9113 + RFC 8441) ---

type h2ExtendedConnectRequest struct {
	Authority string
	Path      string
	Protocol  string
	Headers   [][2]string
}

type h2StreamResp struct {
	statusCode int
	headers    map[string]string
	err        error
}

type h2RxBuffer struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
	err    error
}

func newH2RxBuffer() *h2RxBuffer {
	b := &h2RxBuffer{}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *h2RxBuffer) push(p []byte) {
	b.mu.Lock()
	if !b.closed && len(p) > 0 {
		b.buf.Write(p)
		b.cond.Signal()
	}
	b.mu.Unlock()
}

func (b *h2RxBuffer) closeWithError(err error) {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		if err == nil {
			err = io.EOF
		}
		b.err = err
		b.cond.Broadcast()
	}
	b.mu.Unlock()
}

func (b *h2RxBuffer) read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.buf.Len() == 0 && !b.closed {
		b.cond.Wait()
	}
	if b.buf.Len() > 0 {
		return b.buf.Read(p)
	}
	return 0, b.err
}

type h2BidiStream struct {
	conn       *tls.Conn
	bw         *bufio.Writer
	fr         *http2.Framer
	streamID   uint32
	rxBuf      *h2RxBuffer
	readerDone chan struct{}

	writeMu sync.Mutex

	flowMu        sync.Mutex
	flowCond      *sync.Cond
	writeDeadline time.Time
	connSendWin   int64
	streamSendWin int64
	maxFrameSize  int
	prevPeerInit  int64
	closed        bool
	closeErr      error
	closeOnce     sync.Once
}

func openH2ExtendedConnectStream(ctx context.Context, conn *tls.Conn, req h2ExtendedConnectRequest) (*h2BidiStream, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	bw := bufio.NewWriterSize(conn, 32*1024)
	br := bufio.NewReaderSize(conn, 32*1024)

	if _, err := bw.WriteString(http2.ClientPreface); err != nil {
		return nil, fmt.Errorf("write h2 preface: %w", err)
	}
	fr := http2.NewFramer(bw, br)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

	if err := fr.WriteSettings(
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2InitialRecvWindow},
		http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16384},
	); err != nil {
		return nil, fmt.Errorf("write h2 settings: %w", err)
	}
	if err := fr.WriteWindowUpdate(0, h2InitialRecvWindow); err != nil {
		return nil, fmt.Errorf("write h2 conn window update: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return nil, fmt.Errorf("flush h2 preface: %w", err)
	}

	s := &h2BidiStream{
		conn:          conn,
		bw:            bw,
		fr:            fr,
		streamID:      1,
		rxBuf:         newH2RxBuffer(),
		readerDone:    make(chan struct{}),
		connSendWin:   65535,
		streamSendWin: 65535,
		maxFrameSize:  16384,
		prevPeerInit:  65535,
	}
	s.flowCond = sync.NewCond(&s.flowMu)

	settingsCh := make(chan bool, 1)
	respCh := make(chan h2StreamResp, 1)
	go s.readLoop(settingsCh, respCh)

	// Wait for server SETTINGS advertising SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 (RFC 8441).
	select {
	case allowed := <-settingsCh:
		if !allowed {
			_ = s.Close()
			return nil, errors.New("server does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL")
		}
	case resp := <-respCh:
		_ = s.Close()
		return nil, fmt.Errorf("connect-ip closed before settings: %w", resp.err)
	case <-ctx.Done():
		_ = s.Close()
		return nil, ctx.Err()
	}

	// Encode and send RFC 8441 / RFC 9484 Extended CONNECT HEADERS on Stream 1.
	var hdrBuf bytes.Buffer
	henc := hpack.NewEncoder(&hdrBuf)
	writeField := func(name, val string) error {
		return henc.WriteField(hpack.HeaderField{Name: name, Value: val})
	}
	if err := writeField(":method", http.MethodConnect); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := writeField(":protocol", req.Protocol); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := writeField(":scheme", "https"); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := writeField(":authority", req.Authority); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := writeField(":path", req.Path); err != nil {
		_ = s.Close()
		return nil, err
	}
	for _, kv := range req.Headers {
		if err := writeField(kv[0], kv[1]); err != nil {
			_ = s.Close()
			return nil, err
		}
	}

	s.writeMu.Lock()
	err := s.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      s.streamID,
		BlockFragment: hdrBuf.Bytes(),
		EndStream:     false,
		EndHeaders:    true,
	})
	if err == nil {
		err = s.bw.Flush()
	}
	s.writeMu.Unlock()
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("write Extended CONNECT headers: %w", err)
	}

	select {
	case resp := <-respCh:
		if resp.err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("connect-ip Extended CONNECT failed: %w", resp.err)
		}
		if resp.statusCode != http.StatusOK {
			_ = s.Close()
			if resp.statusCode == http.StatusForbidden || resp.statusCode == http.StatusUnauthorized {
				return nil, fmt.Errorf("%w: HTTP %d", ErrAuthFailed, resp.statusCode)
			}
			return nil, fmt.Errorf("connect-ip server returned HTTP %d", resp.statusCode)
		}
		_ = conn.SetDeadline(time.Time{})
		return s, nil
	case <-ctx.Done():
		_ = s.Close()
		return nil, ctx.Err()
	}
}

func (s *h2BidiStream) readLoop(settingsCh chan<- bool, respCh chan<- h2StreamResp) {
	defer close(s.readerDone)

	seenSettings := settingsCh == nil
	sentResp := respCh == nil
	prevPeerInitWin := s.prevPeerInit

	fail := func(err error) {
		if !sentResp {
			sentResp = true
			select {
			case respCh <- h2StreamResp{err: err}:
			default:
			}
		}
		s.flowMu.Lock()
		if !s.closed {
			s.closed = true
			s.closeErr = err
		}
		s.flowCond.Broadcast()
		s.flowMu.Unlock()
		s.rxBuf.closeWithError(err)
	}

	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			fail(err)
			return
		}

		switch f := f.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			extConnect := false
			_ = f.ForeachSetting(func(st http2.Setting) error {
				switch st.ID {
				case http2.SettingEnableConnectProtocol:
					extConnect = st.Val == 1
				case http2.SettingMaxFrameSize:
					if st.Val >= 16384 && st.Val <= 16777215 {
						s.flowMu.Lock()
						s.maxFrameSize = int(st.Val)
						s.flowMu.Unlock()
					}
				case http2.SettingInitialWindowSize:
					delta := int64(st.Val) - prevPeerInitWin
					prevPeerInitWin = int64(st.Val)
					s.flowMu.Lock()
					s.streamSendWin += delta
					s.flowCond.Broadcast()
					s.flowMu.Unlock()
				}
				return nil
			})
			if err := s.writeControl(s.fr.WriteSettingsAck); err != nil {
				fail(err)
				return
			}
			if !seenSettings {
				seenSettings = true
				select {
				case settingsCh <- extConnect:
				default:
				}
			}

		case *http2.PingFrame:
			if !f.IsAck() {
				if err := s.writeControl(func() error { return s.fr.WritePing(true, f.Data) }); err != nil {
					fail(err)
					return
				}
			}

		case *http2.WindowUpdateFrame:
			s.flowMu.Lock()
			if f.StreamID == 0 {
				s.connSendWin += int64(f.Increment)
			} else if f.StreamID == s.streamID {
				s.streamSendWin += int64(f.Increment)
			}
			s.flowCond.Broadcast()
			s.flowMu.Unlock()

		case *http2.MetaHeadersFrame:
			if f.StreamID != s.streamID {
				continue
			}
			hdrs := make(map[string]string, len(f.Fields))
			status := 0
			for _, hf := range f.Fields {
				if hf.Name == ":status" {
					status, _ = strconv.Atoi(hf.Value)
				} else {
					hdrs[strings.ToLower(hf.Name)] = hf.Value
				}
			}
			if !sentResp {
				sentResp = true
				select {
				case respCh <- h2StreamResp{statusCode: status, headers: hdrs}:
				default:
				}
			}
			if f.StreamEnded() {
				fail(io.EOF)
				return
			}

		case *http2.DataFrame:
			if f.StreamID != s.streamID {
				continue
			}
			data := f.Data()
			if len(data) > 0 {
				// Non-blocking enqueue bounded by our advertised HTTP/2 receive window,
				// preventing head-of-line deadlock on WINDOW_UPDATE frames.
				s.rxBuf.push(data)
			}
			if f.StreamEnded() {
				fail(io.EOF)
				return
			}

		case *http2.RSTStreamFrame:
			if f.StreamID == s.streamID {
				fail(fmt.Errorf("h2 stream reset: %v", f.ErrCode))
				return
			}

		case *http2.GoAwayFrame:
			fail(fmt.Errorf("h2 goaway: %v", f.ErrCode))
			return
		}
	}
}

// HTTP/2 replies can be sent without any lane DATA write in progress.
// Bound them independently without changing a concurrent DATA deadline.
func (s *h2BidiStream) writeControl(write func() error) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	timer := time.AfterFunc(directl3.DefaultPongTimeout, func() {
		_ = s.conn.NetConn().Close()
	})
	defer timer.Stop()
	if err := write(); err != nil {
		return err
	}
	return s.bw.Flush()
}

// Read drains received HTTP/2 DATA bytes and replenishes connection & stream
// flow-control windows (true RFC 9113 backpressure).
func (s *h2BidiStream) Read(p []byte) (int, error) {
	n, err := s.rxBuf.read(p)
	if n > 0 {
		inc := uint32(n)
		if writeErr := s.writeControl(func() error {
			if err := s.fr.WriteWindowUpdate(0, inc); err != nil {
				return err
			}
			return s.fr.WriteWindowUpdate(s.streamID, inc)
		}); writeErr != nil {
			return n, writeErr
		}
	}
	return n, err
}

func (s *h2BidiStream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		s.flowMu.Lock()
		for !s.closed && (s.connSendWin <= 0 || s.streamSendWin <= 0) {
			if s.writeDeadline.IsZero() {
				s.flowCond.Wait()
				continue
			}
			if time.Until(s.writeDeadline) <= 0 {
				s.closed = true
				s.closeErr = os.ErrDeadlineExceeded
				s.flowMu.Unlock()
				// TLS Close would give close_notify another five seconds on a stuck peer.
				_ = s.conn.NetConn().Close()
				s.Close()
				return written, os.ErrDeadlineExceeded
			}
			// TLS deadlines cannot wake a goroutine waiting for WINDOW_UPDATE.
			timer := time.AfterFunc(time.Until(s.writeDeadline), func() {
				s.flowMu.Lock()
				s.flowCond.Broadcast()
				s.flowMu.Unlock()
			})
			s.flowCond.Wait()
			timer.Stop()
		}
		if s.closed {
			err := s.closeErr
			if err == nil {
				err = net.ErrClosed
			}
			s.flowMu.Unlock()
			return written, err
		}
		chunk := len(p)
		if chunk > s.maxFrameSize {
			chunk = s.maxFrameSize
		}
		if int64(chunk) > s.connSendWin {
			chunk = int(s.connSendWin)
		}
		if int64(chunk) > s.streamSendWin {
			chunk = int(s.streamSendWin)
		}
		s.connSendWin -= int64(chunk)
		s.streamSendWin -= int64(chunk)
		s.flowMu.Unlock()

		s.writeMu.Lock()
		err := s.fr.WriteData(s.streamID, false, p[:chunk])
		if err == nil {
			err = s.bw.Flush()
		}
		s.writeMu.Unlock()
		if err != nil {
			return written, err
		}
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}

func (s *h2BidiStream) Close() error {
	s.closeOnce.Do(func() {
		s.flowMu.Lock()
		s.closed = true
		if s.closeErr == nil {
			s.closeErr = net.ErrClosed
		}
		s.flowCond.Broadcast()
		s.flowMu.Unlock()

		s.rxBuf.closeWithError(net.ErrClosed)
		_ = s.conn.Close()
		<-s.readerDone
	})
	return nil
}

// connectIPConn implements FrameConn over an RFC 9484 HTTP/2 CONNECT-IP stream.
// WriteBlock and ReadBlock strictly enforce RFC 9484 Context ID 0x00 containing
// complete, unmodified IP packets ONLY.
type connectIPConn struct {
	parser   *CapsuleParser
	writer   io.Writer
	tlsConn  *tls.Conn
	rawConn  net.Conn
	peerID   string
	tlsState tls.ConnectionState
	closeFn  func()

	readMu    sync.Mutex
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool
}

func newConnectIPConn(
	r io.Reader,
	w io.Writer,
	tlsConn *tls.Conn,
	rawConn net.Conn,
	peerID string,
	tlsState *tls.ConnectionState,
	closeFn func(),
) *connectIPConn {
	var st tls.ConnectionState
	if tlsState != nil {
		st = *tlsState
	}
	return &connectIPConn{
		parser:   NewCapsuleParser(r),
		writer:   w,
		tlsConn:  tlsConn,
		rawConn:  rawConn,
		peerID:   peerID,
		tlsState: st,
		closeFn:  closeFn,
	}
}

// ReadBlock reads the next RFC 9484 DATAGRAM capsule (Context ID 0x00) and
// returns the exact unmodified IPv4/IPv6 packet.
func (c *connectIPConn) ReadBlock() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.parser.NextIPPacket()
}

// WriteBlock validates that block is a complete unmodified IPv4/IPv6 packet,
// encapsulates it in RFC 9297 Type 0x00 DATAGRAM + Context ID 0x00 with zero
// private framing or padding, and writes it to the HTTP/2 stream.
func (c *connectIPConn) WriteBlock(block []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	wire, err := EncodeIPDatagramCapsule(block)
	if err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if err := writeFull(c.writer, wire); err != nil {
		return 0, err
	}
	return len(wire), nil
}

func (c *connectIPConn) PeerID() string        { return c.peerID }
func (c *connectIPConn) TransportName() string { return TransportConnectIP }
func (c *connectIPConn) RemoteAddr() net.Addr  { return c.tlsConn.RemoteAddr() }
func (c *connectIPConn) LocalAddr() net.Addr   { return c.tlsConn.LocalAddr() }
func (c *connectIPConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (c *connectIPConn) SetReadDeadline(t time.Time) error {
	return c.tlsConn.SetReadDeadline(t)
}
func (c *connectIPConn) SetWriteDeadline(t time.Time) error {
	s, ok := c.writer.(*h2BidiStream)
	if !ok {
		return c.tlsConn.SetWriteDeadline(t)
	}
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	if err := c.tlsConn.SetWriteDeadline(t); err != nil {
		return err
	}
	s.writeDeadline = t
	s.flowCond.Broadcast()
	return nil
}
func (c *connectIPConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.closeFn != nil {
			c.closeFn()
		}
	})
	return nil
}
func (c *connectIPConn) RawConn() net.Conn { return c.rawConn }
func (c *connectIPConn) TLSState() (tls.ConnectionState, bool) {
	return c.tlsState, true
}
