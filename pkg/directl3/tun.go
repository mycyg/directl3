package directl3

import (
	"io"
	"sync"
)

// TunDevice abstracts a Layer-3 packet TUN device (Linux /dev/net/tun or in-memory pipe for tests).
type TunDevice interface {
	Name() string
	MTU() int
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	Close() error
}

// PipeTun is an in-memory TunDevice for cross-platform loopback tests.
// Packets injected via Inject() are returned by ReadPacket(); packets written
// via WritePacket() can be received via Recv().
type PipeTun struct {
	name   string
	mtu    int
	inCh   chan []byte
	outCh  chan []byte
	closed chan struct{}
	once   sync.Once
}

// NewPipeTun creates a buffered in-memory mock TUN device.
func NewPipeTun(name string, mtu int, bufCap int) *PipeTun {
	if bufCap <= 0 {
		bufCap = 256
	}
	return &PipeTun{
		name:   name,
		mtu:    mtu,
		inCh:   make(chan []byte, bufCap),
		outCh:  make(chan []byte, bufCap),
		closed: make(chan struct{}),
	}
}

func (p *PipeTun) Name() string { return p.name }
func (p *PipeTun) MTU() int     { return p.mtu }

func (p *PipeTun) ReadPacket(buf []byte) (int, error) {
	select {
	case <-p.closed:
		return 0, io.EOF
	case pkt := <-p.inCh:
		n := copy(buf, pkt)
		return n, nil
	}
}

func (p *PipeTun) WritePacket(pkt []byte) (int, error) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-p.closed:
		return 0, io.ErrClosedPipe
	case p.outCh <- cp:
		return len(pkt), nil
	}
}

// Inject pushes a raw IP packet into the TUN as if transmitted by the host OS.
func (p *PipeTun) Inject(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-p.closed:
		return io.ErrClosedPipe
	case p.inCh <- cp:
		return nil
	}
}

// OutChan exposes packets written to the TUN by the tunnel engine.
func (p *PipeTun) OutChan() <-chan []byte {
	return p.outCh
}

func (p *PipeTun) Close() error {
	p.once.Do(func() {
		close(p.closed)
	})
	return nil
}
