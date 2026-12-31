package runtime

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mycyg/directl3/pkg/directl3"
)

// In-memory accepts retain the actual runtime adapters and REALITY handshakes.
type pipeIngress struct {
	addr *net.TCPAddr
	in   chan net.Conn
	done chan struct{}
}

func (l *pipeIngress) Addr() net.Addr { return l.addr }
func (l *pipeIngress) Close() error   { close(l.done); return nil }
func (l *pipeIngress) Accept() (net.Conn, error) {
	select {
	case c := <-l.in:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

type ingressConn struct {
	net.Conn
	addr net.Addr
}

func (c ingressConn) LocalAddr() net.Addr { return c.addr }
func (c ingressConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 50000}
}

func TestPhase3T10Reality(t *testing.T) {
	c, err := directl3.LoadConfigFile("../../../configs/client.v12-4path.example.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := directl3.LoadConfigFile("../../../configs/server.v12-4path.example.json")
	if err != nil {
		t.Fatal(err)
	}
	key := mustKeygen(t)
	c.RealityShortID, c.TokenHex, c.RealityPublicKey = key.ShortIDHex, key.TokenHex, key.PublicKeyHex
	s.Peers[0].ShortID, s.Peers[0].TokenHex, s.RealityPrivateKey = key.ShortIDHex, key.TokenHex, key.PrivateKeyHex
	c.Lifecycle.LazyDialMin, c.Lifecycle.LazyDialMax = time.Millisecond, 2*time.Millisecond
	var offline atomic.Bool
	tlsCfg, _ := generateTestTLSConfig(t, "www.example.com", []string{"h2", "http/1.1"})
	// Six connections from one source span two ports. The seventh
	// must be rejected before any new Dest dial.
	guard := directl3.NewFallbackGuard(directl3.FallbackGuardConfig{PerIPRate: 0.01, PerIPBurst: 6, Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if offline.Load() {
			return nil, net.ErrClosed
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_ = b.SetDeadline(time.Now().Add(3 * time.Second))
			_ = tls.Server(b, tlsCfg).Handshake()
		}()
		return a, nil
	}})
	exitTun := directl3.NewPipeTun("exit", 1380, 16)
	srv, err := BuildServer(s, exitTun, &Options{FallbackGuard: guard})
	if err != nil {
		t.Fatal(err)
	}
	var listeners []net.Listener
	ports := map[string]*pipeIngress{}
	for _, entry := range c.Entries {
		addr, err := net.ResolveTCPAddr("tcp", entry.Addr)
		if err != nil {
			t.Fatal(err)
		}
		l := &pipeIngress{addr, make(chan net.Conn), make(chan struct{})}
		ports[entry.Addr] = l
		listeners = append(listeners, l)
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		l := ports[addr]
		a, b := net.Pipe()
		select {
		case l.in <- ingressConn{b, l.addr}:
			return a, nil
		case <-ctx.Done():
			a.Close()
			b.Close()
			return nil, ctx.Err()
		}
	}
	cliTun := directl3.NewPipeTun("client", 1380, 16)
	cli, err := BuildClient(c, cliTun, &Options{Dialer: dial})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 2)
	go func() { done <- srv.ServeListeners(ctx, listeners) }()
	go func() { done <- cli.Run(ctx) }()
	defer func() {
		cancel()
		for range 2 {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(4 * time.Second):
				t.Error("shutdown timeout")
				return
			}
		}
	}()
	waitFor(t, 5*time.Second, "four verified connections", func() bool { return cli.Engine.ActiveLaneCount() == 4 && srv.Engine.ActiveLaneCount() == 4 })
	offline.Store(true)
	for _, id := range []int{0, 3} {
		if !cli.Engine.TriggerPlannedRoll(nil, id) {
			t.Fatal("roll", id)
		}
	}
	waitFor(t, 3*time.Second, "correlated TLS failures", func() bool {
		return cli.Engine.Snapshot().CommonFailure && srv.Engine.Snapshot().StageFailures[directl3.StageDestDial] == 2
	})
	if cli.Engine.TriggerPlannedRoll(nil, 1) {
		t.Fatal("unprotected roll")
	}
	cs, ss := cli.Engine.Snapshot(), srv.Engine.Snapshot()
	if cs.StageFailures[directl3.StageTLSHandshake] != 2 || cs.StageFailures[directl3.StageDestDial] != 0 || ss.FallbackMetrics.TargetDialFailures != 2 {
		t.Fatal(cs.StageFailures, ss.StageFailures)
	}
	for i, n := range []uint64{3, 1} {
		v := ss.Listeners[c.Entries[i].Addr]
		if v.HandshakeSuccess != n || v.HandshakeFailure != 1 || v.StageFailures[directl3.StageDestDial] != 1 {
			t.Fatal(ss.Listeners)
		}
	}
	probe, err := dial(ctx, "tcp", c.Entries[2].Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	waitFor(t, time.Second, "shared pre-auth rejection", func() bool {
		return srv.Engine.Snapshot().Listeners[c.Entries[2].Addr].PreAuthRejected == 1
	})
	if guard.Metrics.TargetDials.Load() != 6 {
		t.Fatal("rejected handshake reached Dest")
	}
	pkt := buildIPv4UDP([4]byte{198, 51, 100, 2}, [4]byte{203, 0, 113, 1}, 5000, 5001, []byte("live"))
	if err := cliTun.Inject(pkt); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-exitTun.OutChan():
		if !bytes.Equal(got, pkt) {
			t.Fatal("payload changed")
		}
	case <-time.After(time.Second):
		t.Fatal("old connection stalled")
	}
}
