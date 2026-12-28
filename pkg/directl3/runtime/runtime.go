package runtime

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/mycyg/directl3/pkg/directl3"
	"github.com/mycyg/directl3/pkg/directl3/transport"
)

// Options provides optional runtime overrides (primarily for custom dialers,
// in-memory TLS configs in tests, or custom FallbackGuard instances).
type Options struct {
	TLSConfig     *tls.Config
	Dialer        func(ctx context.Context, network, addr string) (net.Conn, error)
	FallbackGuard *directl3.FallbackGuard
	AuthCallback  transport.AuthCallback
	// ConnWrap optionally wraps every established TransportConn (e.g. for wire auditing in tests).
	ConnWrap func(conn directl3.TransportConn) directl3.TransportConn
}

// serverTransportAdapter bridges transport.ServerTransport -> directl3.TransportServer
// without introducing an import cycle in pkg/directl3.
type serverTransportAdapter struct {
	inner    transport.ServerTransport
	reality  *transport.RealityServer
	connWrap func(directl3.TransportConn) directl3.TransportConn
}

func (a *serverTransportAdapter) Name() string { return a.inner.Name() }
func (a *serverTransportAdapter) Close() error { return a.inner.Close() }

func (a *serverTransportAdapter) Handshake(ctx context.Context, rawConn net.Conn) (directl3.TransportConn, error) {
	fc, err := a.inner.Handshake(ctx, rawConn)
	if err != nil {
		return nil, err
	}
	var tc directl3.TransportConn = fc
	if a.connWrap != nil {
		tc = a.connWrap(tc)
	}
	return tc, nil
}

func (a *serverTransportAdapter) FallbackMetricsSnapshot() directl3.FallbackMetricsSnapshot {
	if a.reality == nil || a.reality.Guard() == nil {
		return directl3.FallbackMetricsSnapshot{}
	}
	return a.reality.Guard().Metrics.Snapshot()
}

// multiEntryClientAdapter constructs and caches concrete transport.ClientTransport
// instances per entry configuration (supporting heterogeneous multi-entry configs).
type multiEntryClientAdapter struct {
	cfg      directl3.Config
	opts     Options
	mu       sync.Mutex
	clients  map[string]transport.ClientTransport
	connWrap func(directl3.TransportConn) directl3.TransportConn
}

func newMultiEntryClientAdapter(cfg directl3.Config, opts Options) (*multiEntryClientAdapter, error) {
	a := &multiEntryClientAdapter{
		cfg:      cfg,
		opts:     opts,
		clients:  make(map[string]transport.ClientTransport),
		connWrap: opts.ConnWrap,
	}
	// Pre-validate and build transports for all configured entries eagerly.
	for _, entry := range cfg.Entries {
		if _, err := a.clientForEntry(entry); err != nil {
			_ = a.Close()
			return nil, fmt.Errorf("init client transport for entry %q: %w", entry.Name, err)
		}
	}
	return a, nil
}

func (a *multiEntryClientAdapter) Name() string {
	return a.cfg.Transport
}

func (a *multiEntryClientAdapter) Dial(ctx context.Context, entry directl3.EntryConfig) (directl3.TransportConn, error) {
	cli, err := a.clientForEntry(entry)
	if err != nil {
		return nil, err
	}
	target := transport.EntryTarget{
		Name:       entry.Name,
		Address:    entry.Addr,
		Priority:   entry.Priority,
		ServerName: entry.ServerName,
	}
	fc, err := cli.Dial(ctx, target)
	if err != nil {
		return nil, err
	}
	var tc directl3.TransportConn = fc
	if a.connWrap != nil {
		tc = a.connWrap(tc)
	}
	return tc, nil
}

func (a *multiEntryClientAdapter) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var firstErr error
	for _, c := range a.clients {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	a.clients = make(map[string]transport.ClientTransport)
	return firstErr
}

func (a *multiEntryClientAdapter) clientForEntry(entry directl3.EntryConfig) (transport.ClientTransport, error) {
	trName := entry.Transport
	if trName == "" {
		trName = a.cfg.Transport
	}
	key := strings.Join([]string{trName, entry.PublicKey, entry.ShortID, entry.ServerName}, "|")

	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, ok := a.clients[key]; ok {
		return existing, nil
	}

	var (
		cli transport.ClientTransport
		err error
	)
	switch trName {
	case directl3.TransportRealityStd:
		cli, err = transport.NewRealityClient(transport.RealityClientConfig{
			PeerID:           a.cfg.PeerID,
			PublicKeyHex:     entry.PublicKey,
			ShortIDHex:       entry.ShortID,
			TokenHex:         a.cfg.TokenHex,
			ServerName:       entry.ServerName,
			KeepECH:          a.cfg.RealityKeepECH,
			DialTimeout:      a.cfg.DialTimeout.Duration(),
			HandshakeTimeout: a.cfg.HandshakeTimeout.Duration(),
			Dialer:           a.opts.Dialer,
		})
	case directl3.TransportLowEntropy:
		cli, err = transport.NewLowEntropyClient(transport.LowEntropyClientConfig{
			PeerID:           a.cfg.PeerID,
			ShortIDHex:       entry.ShortID,
			TokenHex:         a.cfg.TokenHex,
			SplitDelay:       a.cfg.LowEntropySplitDelay.Duration(),
			DialTimeout:      a.cfg.DialTimeout.Duration(),
			HandshakeTimeout: a.cfg.HandshakeTimeout.Duration(),
			Dialer:           a.opts.Dialer,
		})
	case directl3.TransportConnectIP:
		var tlsCfg *tls.Config
		if a.opts.TLSConfig != nil {
			tlsCfg = a.opts.TLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: a.cfg.TLSInsecureSkipVerify,
			}
		}
		if entry.ServerName != "" && tlsCfg.ServerName == "" {
			tlsCfg.ServerName = entry.ServerName
		}
		cli, err = transport.NewConnectIPClient(transport.ConnectIPClientConfig{
			PeerID:           a.cfg.PeerID,
			TokenHex:         a.cfg.TokenHex,
			TLSConfig:        tlsCfg,
			ServerName:       entry.ServerName,
			Path:             a.cfg.ConnectIPPath,
			DialTimeout:      a.cfg.DialTimeout.Duration(),
			HandshakeTimeout: a.cfg.HandshakeTimeout.Duration(),
			Dialer:           a.opts.Dialer,
		})
	default:
		return nil, fmt.Errorf("unsupported client transport %q", trName)
	}
	if err != nil {
		return nil, err
	}
	a.clients[key] = cli
	return cli, nil
}

// ServerRuntime wires a concrete ServerTransport, shared PeerStore, and
// directl3.Engine together with SIGHUP live peer reload/revocation support.
type ServerRuntime struct {
	Engine          *directl3.Engine
	PeerStore       *directl3.PeerStore
	ServerTransport transport.ServerTransport
	realityServer   *transport.RealityServer
	configPath      string
}

// BuildServer validates cfg, constructs the configured ServerTransport
// ("reality-std", "lowentropy", or "connect-ip") and shared PeerStore, and
// wires them into a DirectL3 v1.0 server Engine.
func BuildServer(cfg directl3.Config, tun directl3.TunDevice, opts *Options) (*ServerRuntime, error) {
	if opts == nil {
		opts = &Options{}
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	if cfg.Mode != directl3.ModeServer {
		return nil, errors.New("BuildServer requires mode=server")
	}

	peerStore, err := directl3.NewPeerStore(cfg.Peers)
	if err != nil {
		return nil, err
	}

	var (
		srvTr      transport.ServerTransport
		realitySrv *transport.RealityServer
	)

	switch cfg.Transport {
	case directl3.TransportRealityStd:
		guard := opts.FallbackGuard
		if guard == nil {
			guard = directl3.NewFallbackGuard(cfg.FallbackGuard)
		}
		rs, err := transport.NewRealityServer(transport.RealityServerConfig{
			PrivateKeyHex:             cfg.RealityPrivateKey,
			Dest:                      cfg.RealityDest,
			ServerNames:               cfg.RealityServerNames,
			MaxTimeDiff:               cfg.RealityMaxTimeDiff.Duration(),
			HandshakeTimeout:          cfg.HandshakeTimeout.Duration(),
			Peers:                     peerStore,
			Guard:                     guard,
			AuthCallback:              opts.AuthCallback,
			EnablePostHandshakeDetect: cfg.RealityEnablePostHandshakeDetect,
		})
		if err != nil {
			return nil, err
		}
		srvTr = rs
		realitySrv = rs

	case directl3.TransportLowEntropy:
		ls, err := transport.NewLowEntropyServer(transport.LowEntropyServerConfig{
			Peers:            peerStore,
			HandshakeTimeout: cfg.HandshakeTimeout.Duration(),
			AuthCallback:     opts.AuthCallback,
		})
		if err != nil {
			return nil, err
		}
		srvTr = ls

	case directl3.TransportConnectIP:
		tlsCfg := opts.TLSConfig
		if tlsCfg == nil {
			if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
				return nil, errors.New("connect-ip server requires tls_cert_file and tls_key_file (or Options.TLSConfig)")
			}
			cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
			if err != nil {
				return nil, fmt.Errorf("load TLS cert/key: %w", err)
			}
			tlsCfg = &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h2"},
			}
		}
		cs, err := transport.NewConnectIPServer(transport.ConnectIPServerConfig{
			TLSConfig:        tlsCfg,
			Peers:            peerStore,
			HandshakeTimeout: cfg.HandshakeTimeout.Duration(),
			AuthCallback:     opts.AuthCallback,
		})
		if err != nil {
			return nil, err
		}
		srvTr = cs

	default:
		return nil, fmt.Errorf("unsupported server transport %q", cfg.Transport)
	}

	adapter := &serverTransportAdapter{
		inner:    srvTr,
		reality:  realitySrv,
		connWrap: opts.ConnWrap,
	}

	engine, err := directl3.NewEngine(cfg, tun, directl3.EngineDeps{
		ServerTransport: adapter,
		PeerStore:       peerStore,
	})
	if err != nil {
		_ = srvTr.Close()
		return nil, err
	}

	return &ServerRuntime{
		Engine:          engine,
		PeerStore:       peerStore,
		ServerTransport: srvTr,
		realityServer:   realitySrv,
	}, nil
}

// FallbackGuard returns the Two-Phase FallbackGuard when running reality-std, or nil otherwise.
func (s *ServerRuntime) FallbackGuard() *directl3.FallbackGuard {
	if s.realityServer == nil {
		return nil
	}
	return s.realityServer.Guard()
}

// ReloadConfigFile loads updated JSON configuration from path and atomically
// reloads the server's peer set (handling SIGHUP online revocation & additions).
// Returns the list of newly revoked peer IDs.
func (s *ServerRuntime) ReloadConfigFile(path string) ([]string, error) {
	if path == "" {
		path = s.configPath
	}
	if path == "" {
		return nil, errors.New("no config path specified for reload")
	}
	newCfg, err := directl3.LoadConfigFile(path)
	if err != nil {
		return nil, err
	}
	if err := newCfg.NormalizeAndValidate(); err != nil {
		return nil, fmt.Errorf("validate reloaded config: %w", err)
	}
	return s.Engine.ReloadPeers(newCfg.Peers)
}

// ReloadPeers atomically replaces the active peer set online.
func (s *ServerRuntime) ReloadPeers(peers []directl3.PeerConfig) ([]string, error) {
	return s.Engine.ReloadPeers(peers)
}

// RevokePeer immediately revokes peerID online and tears down its active sockets.
func (s *ServerRuntime) RevokePeer(peerID string) bool {
	return s.Engine.RevokePeer(peerID)
}

// ServeListeners starts the server engine across the provided TCP listeners.
func (s *ServerRuntime) ServeListeners(ctx context.Context, listeners []net.Listener) error {
	return s.Engine.ServeListeners(ctx, listeners)
}

// Run opens all configured ListenAddrs and runs the server engine until ctx cancels.
func (s *ServerRuntime) Run(ctx context.Context) error {
	return s.Engine.Run(ctx)
}

// ClientRuntime wires a multi-entry TransportClient into directl3.Engine.
type ClientRuntime struct {
	Engine          *directl3.Engine
	ClientTransport directl3.TransportClient
}

// BuildClient validates cfg, constructs the configured ClientTransport(s),
// and wires them into a DirectL3 v1.0 client Engine.
func BuildClient(cfg directl3.Config, tun directl3.TunDevice, opts *Options) (*ClientRuntime, error) {
	if opts == nil {
		opts = &Options{}
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	if cfg.Mode != directl3.ModeClient {
		return nil, errors.New("BuildClient requires mode=client")
	}

	adapter, err := newMultiEntryClientAdapter(cfg, *opts)
	if err != nil {
		return nil, err
	}

	engine, err := directl3.NewEngine(cfg, tun, directl3.EngineDeps{
		ClientTransport: adapter,
	})
	if err != nil {
		_ = adapter.Close()
		return nil, err
	}

	return &ClientRuntime{
		Engine:          engine,
		ClientTransport: adapter,
	}, nil
}

// Run starts the client engine until ctx cancels.
func (c *ClientRuntime) Run(ctx context.Context) error {
	return c.Engine.Run(ctx)
}
