package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// TransportRealityStd is the default domainless full TLS 1.3 REALITY transport.
	TransportRealityStd = "reality-std"
	// TransportLowEntropy is the domainless non-TLS Ex1+Ex2 printable ASCII transport.
	TransportLowEntropy = "lowentropy"
	// TransportConnectIP is the pure RFC 9484 HTTP/2 CONNECT-IP transport.
	TransportConnectIP = "connect-ip"

	// MaxBlockSize is the maximum single block payload supported by length-prefixed
	// transports (2-byte uint16 prefix).
	MaxBlockSize = 65535
)

var (
	// ErrAuthFailed indicates client credentials were invalid or the peer is revoked.
	ErrAuthFailed = errors.New("transport authentication failed")
	// ErrFallbackHandled indicates an unauthenticated probe was transparently handled
	// via fallback mirroring (e.g. REALITY borrow_dest) and the connection is finished.
	ErrFallbackHandled = errors.New("unauthenticated connection handled via fallback")
	// ErrProbeRejected indicates an unauthenticated or replayed probe was silently closed.
	ErrProbeRejected = errors.New("probe silently rejected")
	// ErrDestUnreachable indicates the configured REALITY borrow target could not be reached.
	ErrDestUnreachable = errors.New("fallback borrow destination unreachable")
	// ErrBlockTooLarge indicates a WriteBlock or ReadBlock payload exceeds MaxBlockSize.
	ErrBlockTooLarge = errors.New("transport block exceeds maximum size")
)

// EntryTarget represents a single generic TCP entry endpoint for ClientTransport.Dial.
type EntryTarget struct {
	Name       string `json:"name"`
	Address    string `json:"address"`               // host:port
	Priority   int    `json:"priority"`              // lower value = higher priority
	ServerName string `json:"server_name,omitempty"` // optional SNI override
}

// AuthInfo carries verified peer identity and transport metadata passed to AuthCallback.
type AuthInfo struct {
	PeerID     string
	ShortID    [8]byte
	HasShortID bool
	RemoteAddr net.Addr
	LocalAddr  net.Addr
	Transport  string
	TLSState   *tls.ConnectionState
}

// AuthCallback allows upper layers (e.g. PeerTable) to inspect or enforce extra
// admission policies after a ServerTransport has cryptographically verified a peer.
// Returning a non-nil error rejects the connection.
type AuthCallback func(ctx context.Context, info AuthInfo) error

// FrameConn is the unified block-oriented encrypted connection returned by every
// DirectL3 v1 transport. Upper layers (scheduling, PeerTable, health, TFC) interact
// strictly through FrameConn without knowing the underlying outer wire protocol.
type FrameConn interface {
	// ReadBlock reads the next complete framed block (or complete raw IP packet in connect-ip mode).
	ReadBlock() ([]byte, error)
	// WriteBlock writes a single complete block (or complete raw IP packet in connect-ip mode)
	// and returns total wire bytes written.
	WriteBlock(block []byte) (int, error)

	// PeerID returns the verified peer identifier associated with this connection.
	PeerID() string
	// TransportName returns the transport name (e.g. "reality-std", "lowentropy", "connect-ip").
	TransportName() string

	RemoteAddr() net.Addr
	LocalAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	Close() error

	// RawConn returns the underlying net.Conn when directly accessible (e.g. for TCP sockopts), or nil.
	RawConn() net.Conn
	// TLSState returns the negotiated TLS state if the transport runs over TLS.
	TLSState() (tls.ConnectionState, bool)
}

// ClientTransport dials an EntryTarget and performs the client-side transport handshake.
type ClientTransport interface {
	Name() string
	Dial(ctx context.Context, target EntryTarget) (FrameConn, error)
	Close() error
}

// ServerTransport upgrades an accepted raw TCP connection into an authenticated FrameConn.
type ServerTransport interface {
	Name() string
	Handshake(ctx context.Context, rawConn net.Conn) (FrameConn, error)
	Close() error
}

// lengthPrefixedConn wraps an already-encrypted stream (such as a standard TLS 1.3
// REALITY connection) with 2-byte big-endian uint16 length-prefixed blocks.
// No redundant outer AEAD is added because TLS 1.3 already provides authenticated encryption.
type lengthPrefixedConn struct {
	stream    net.Conn
	rawConn   net.Conn
	peerID    string
	transport string
	tlsState  *tls.ConnectionState

	readMu  sync.Mutex
	writeMu sync.Mutex
	txBuf   []byte
}

func newLengthPrefixedConn(stream, rawConn net.Conn, peerID, transportName string, state *tls.ConnectionState) *lengthPrefixedConn {
	var stCopy *tls.ConnectionState
	if state != nil {
		cp := *state
		stCopy = &cp
	}
	return &lengthPrefixedConn{
		stream:    stream,
		rawConn:   rawConn,
		peerID:    peerID,
		transport: transportName,
		tlsState:  stCopy,
		txBuf:     make([]byte, 0, 2048),
	}
}

func (c *lengthPrefixedConn) ReadBlock() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var hdr [2]byte
	if _, err := io.ReadFull(c.stream, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.stream, buf); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}

func (c *lengthPrefixedConn) WriteBlock(block []byte) (int, error) {
	if len(block) > MaxBlockSize {
		return 0, fmt.Errorf("%w: %d > %d", ErrBlockTooLarge, len(block), MaxBlockSize)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 2 + len(block)
	if cap(c.txBuf) < total {
		c.txBuf = make([]byte, total)
	} else {
		c.txBuf = c.txBuf[:total]
	}
	binary.BigEndian.PutUint16(c.txBuf[0:2], uint16(len(block)))
	copy(c.txBuf[2:], block)

	if err := writeFull(c.stream, c.txBuf); err != nil {
		return 0, err
	}
	return total, nil
}

func (c *lengthPrefixedConn) PeerID() string                { return c.peerID }
func (c *lengthPrefixedConn) TransportName() string         { return c.transport }
func (c *lengthPrefixedConn) RemoteAddr() net.Addr          { return c.stream.RemoteAddr() }
func (c *lengthPrefixedConn) LocalAddr() net.Addr           { return c.stream.LocalAddr() }
func (c *lengthPrefixedConn) SetDeadline(t time.Time) error { return c.stream.SetDeadline(t) }
func (c *lengthPrefixedConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}
func (c *lengthPrefixedConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}
func (c *lengthPrefixedConn) Close() error      { return c.stream.Close() }
func (c *lengthPrefixedConn) RawConn() net.Conn { return c.rawConn }
func (c *lengthPrefixedConn) TLSState() (tls.ConnectionState, bool) {
	if c.tlsState == nil {
		return tls.ConnectionState{}, false
	}
	return *c.tlsState, true
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
