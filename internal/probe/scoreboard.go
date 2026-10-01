package probe

import (
	"math"
	"strings"
	"sync"
	"time"
)

type Sample struct {
	When time.Time
	RTT  time.Duration
	OK   bool
}

type Stats struct {
	RTT    time.Duration
	Jitter time.Duration
	Loss   float64
	Score  float64
	Count  int
	BwMbps float64
	Last   time.Time
}

type bwEntry struct {
	mbps float64
	when time.Time
}

type Scoreboard struct {
	mu        sync.RWMutex
	window    time.Duration
	samples   map[string][]Sample
	bw        map[string]bwEntry // synthetic probe
	bwPassive map[string]bwEntry // observed from real traffic
}

func NewScoreboard(window time.Duration) *Scoreboard {
	return &Scoreboard{
		window:    window,
		samples:   map[string][]Sample{},
		bw:        map[string]bwEntry{},
		bwPassive: map[string]bwEntry{},
	}
}

func (s *Scoreboard) Add(key string, sample Sample) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-s.window)
	cur := s.samples[key]
	kept := cur[:0]
	for _, sm := range cur {
		if sm.When.After(cutoff) {
			kept = append(kept, sm)
		}
	}
	kept = append(kept, sample)
	s.samples[key] = kept
}

// Forget removes measurements tied to one physical interface. A DHCP renew or
// Wi-Fi roam keeps the same BSD name (for example en0) but makes every old
// socket sample about the previous address. Carrying those failures into the
// new lease falsely leaves a recovered Wi-Fi at 100% loss for a full window.
func (s *Scoreboard) Forget(iface string) {
	if iface == "" {
		return
	}
	prefix := iface + "|"
	s.mu.Lock()
	defer s.mu.Unlock()
	for key := range s.samples {
		if key == iface || strings.HasPrefix(key, prefix) {
			delete(s.samples, key)
		}
	}
	delete(s.bw, iface)
	delete(s.bwPassive, iface)
}

func (s *Scoreboard) SetBandwidth(iface string, mbps float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bw[iface] = bwEntry{mbps: mbps, when: time.Now()}
}

// Recover retains the fresh consecutive successes used to prove recovery,
// dropping the preceding outage rather than waiting a full rolling window.
func (s *Scoreboard) Recover(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := s.samples[name]
	start := len(rows)
	for start > 0 && rows[start-1].OK {
		start--
	}
	if len(rows)-start >= 3 {
		s.samples[name] = append([]Sample(nil), rows[start:]...)
	}
}

func (s *Scoreboard) SetBandwidthPassive(iface string, mbps float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bwPassive[iface] = bwEntry{mbps: mbps, when: time.Now()}
}

func (s *Scoreboard) Stats(key string) Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	allSamples := s.samples[key]
	cutoff := time.Now().Add(-s.window)
	samples := make([]Sample, 0, len(allSamples))
	for _, sm := range allSamples {
		if sm.When.After(cutoff) {
			samples = append(samples, sm)
		}
	}
	// Il traffico passivo dipende da quanto traffico lo scheduler ha gia'
	// assegnato a un link: usarlo come sostituto della capacita' misurata crea
	// un feedback positivo e puo' far sparire un'interfaccia sana dai test
	// brevi. La probe sintetica resta quindi la baseline; il passivo puo' solo
	// alzare la stima quando dimostra una capacita' realmente superiore.
	bw := 0.0
	if e, ok := s.bw[key]; ok && time.Since(e.when) < 5*time.Minute {
		bw = e.mbps
	}
	if e, ok := s.bwPassive[key]; ok && time.Since(e.when) < 15*time.Second && e.mbps > bw {
		bw = e.mbps
	}
	if len(samples) == 0 {
		return Stats{BwMbps: bw}
	}
	last := samples[len(samples)-1].When
	var sumRTT, sumSq float64
	okCount := 0
	for _, sm := range samples {
		if sm.OK {
			ms := float64(sm.RTT.Microseconds()) / 1000.0
			sumRTT += ms
			sumSq += ms * ms
			okCount++
		}
	}
	loss := 1.0 - float64(okCount)/float64(len(samples))
	if okCount == 0 {
		return Stats{Loss: loss, Count: len(samples), BwMbps: bw, Last: last}
	}
	mean := sumRTT / float64(okCount)
	variance := math.Max(0, sumSq/float64(okCount)-mean*mean)
	jitter := math.Sqrt(variance)
	rtt := time.Duration(mean * float64(time.Millisecond))
	jitterDur := time.Duration(jitter * float64(time.Millisecond))
	score := 1.0 / (mean + 1) * (1 - loss)
	return Stats{RTT: rtt, Jitter: jitterDur, Loss: loss, Score: score, Count: len(samples), BwMbps: bw, Last: last}
}
