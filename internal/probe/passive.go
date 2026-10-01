package probe

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

// PassiveMeter tracks bytes/sec per interface from real user traffic and
// feeds the scoreboard, overriding the synthetic probe when traffic is real.
type PassiveMeter struct {
	Paths   *Paths
	mu      sync.Mutex
	samples map[string]*ifaceSamples
	board   *Scoreboard
	stop    chan struct{}
}

type ifaceSamples struct {
	path          iface.Interface
	currentBucket atomic.Int64
	ring          []int64
	ringHead      int
	ringSize      int
}

func NewPassiveMeter(board *Scoreboard) *PassiveMeter {
	return &PassiveMeter{samples: map[string]*ifaceSamples{}, board: board, stop: make(chan struct{})}
}

func (p *PassiveMeter) Start() { go p.aggregator() }
func (p *PassiveMeter) Stop()  { close(p.stop) }

func (p *PassiveMeter) Add(iface string, n int) {
	p.AddPath(ifaceInterface(iface), n)
}

func ifaceInterface(name string) iface.Interface { return iface.Interface{Name: name} }

func (p *PassiveMeter) AddPath(path iface.Interface, n int) {
	if n <= 0 {
		return
	}
	p.Paths.With(path, func() {
		p.mu.Lock()
		s, ok := p.samples[path.Name]
		if !ok || s.path.Epoch != path.Epoch {
			s = &ifaceSamples{path: path, ring: make([]int64, 8), ringSize: 8}
			p.samples[path.Name] = s
		}
		p.mu.Unlock()
		s.currentBucket.Add(int64(n))
	})
}

func (p *PassiveMeter) CountingReader(r io.Reader, iface string) io.Reader {
	return &countingReader{r: r, iface: iface, meter: p}
}
func (p *PassiveMeter) CountingWriter(w io.Writer, iface string) io.Writer {
	return &countingWriter{w: w, iface: iface, meter: p}
}

type countingReader struct {
	r     io.Reader
	iface string
	meter *PassiveMeter
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		c.meter.Add(c.iface, n)
	}
	return n, err
}

type countingWriter struct {
	w     io.Writer
	iface string
	meter *PassiveMeter
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	if n > 0 {
		c.meter.Add(c.iface, n)
	}
	return n, err
}

func (p *PassiveMeter) aggregator() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-ticker.C:
			p.tick()
		}
	}
}

func (p *PassiveMeter) tick() {
	p.mu.Lock()
	snapshot := make([]*ifaceSamples, 0, len(p.samples))
	for _, s := range p.samples {
		snapshot = append(snapshot, s)
	}
	p.mu.Unlock()
	for _, s := range snapshot {
		bytes := s.currentBucket.Swap(0)
		s.ring[s.ringHead] = bytes
		s.ringHead = (s.ringHead + 1) % s.ringSize
		var peak, total int64
		for _, v := range s.ring {
			if v > peak {
				peak = v
			}
			total += v
		}
		if total < 1_000_000 {
			continue
		}
		mbps := (float64(peak) * 8.0) / 1_000_000.0
		p.Paths.With(s.path, func() { p.board.SetBandwidthPassive(s.path.Name, mbps) })
	}
}
