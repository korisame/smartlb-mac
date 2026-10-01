package policy

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/probe"
)

type Strategy string

const (
	Latency   Strategy = "latency"
	Bandwidth Strategy = "bandwidth"
	Stability Strategy = "stability"
	Balanced  Strategy = "balanced"
)

type Engine struct {
	Board   *probe.Scoreboard
	Default Strategy

	mu          sync.Mutex
	lastStable  map[string]stableSel
	weightedSeq atomic.Uint64

	shareMu sync.Mutex
	chosen  map[string][]time.Time

	benchMu sync.Mutex
	bench   map[string]benchState
	// Now esiste per i test: in produzione e' time.Now.
	Now func() time.Time
}

// benchState ricorda da quando un link e' in riserva e da quando ha ricominciato
// a comportarsi bene. Senza questa memoria un link al limite entra ed esce dalla
// produzione a ogni misura, e il traffico rimbalza.
type benchState struct {
	since     time.Time
	goodSince time.Time
}

// shareWindow is how far back the traffic split is computed.
const shareWindow = 60 * time.Second

type stableSel struct {
	iface string
	when  time.Time
}

func NewEngine(board *probe.Scoreboard) *Engine {
	return &Engine{
		Board:      board,
		Default:    Balanced,
		lastStable: map[string]stableSel{},
		chosen:     map[string][]time.Time{},
		bench:      map[string]benchState{},
	}
}

// recordChoice tiene il conto di dove sta andando davvero il traffico.
func (e *Engine) recordChoice(name string) {
	if name == "" {
		return
	}
	now := time.Now()
	cutoff := now.Add(-shareWindow)
	e.shareMu.Lock()
	defer e.shareMu.Unlock()
	if e.chosen == nil {
		e.chosen = map[string][]time.Time{}
	}
	for k, times := range e.chosen {
		kept := times[:0]
		for _, t := range times {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 && k != name {
			delete(e.chosen, k)
			continue
		}
		e.chosen[k] = kept
	}
	e.chosen[name] = append(e.chosen[name], now)
}

// Shares reports the percentage of the last minute's connections that each
// path received. E' la risposta misurata alla domanda "quanto sta usando
// quale collegamento", non una stima teorica dei pesi.
func (e *Engine) Shares() map[string]float64 {
	cutoff := time.Now().Add(-shareWindow)
	e.shareMu.Lock()
	defer e.shareMu.Unlock()
	counts := map[string]int{}
	total := 0
	for name, times := range e.chosen {
		for _, t := range times {
			if t.After(cutoff) {
				counts[name]++
				total++
			}
		}
	}
	out := map[string]float64{}
	if total == 0 {
		return out
	}
	for name, n := range counts {
		out[name] = float64(n) * 100 / float64(total)
	}
	return out
}

// subnetKey reduces a "host:port" (host may be IP or name) to a coarse key so
// per-destination latency is aggregated per /24-ish network, not per IP.
func subnetKey(dst string) string {
	host := dst
	if i := strings.LastIndex(dst, ":"); i >= 0 {
		host = dst[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) == 4 { // looks like an IPv4
		return parts[0] + "." + parts[1] + "." + parts[2]
	}
	return host // hostname: key by name
}

// RecordDial stores the real connect RTT for (iface, destination-subnet), so
// the latency strategy can route by measured latency to the ACTUAL server,
// not just to 1.1.1.1.
func (e *Engine) RecordDial(iface, dst string, rtt time.Duration, ok bool) {
	e.Board.Add(iface+"|"+subnetKey(dst), probe.Sample{When: time.Now(), RTT: rtt, OK: ok})
}

// statFor returns the per-destination stat if we have enough samples for this
// (iface, subnet), otherwise the interface's global stat.
func (e *Engine) statFor(iface, dst string) probe.Stats {
	if dst != "" {
		s := e.Board.Stats(iface + "|" + subnetKey(dst))
		if s.Count >= 2 {
			return s
		}
	}
	return e.Board.Stats(iface)
}

func (e *Engine) Decide(flowKey, dst string, strategy Strategy, ifaces []iface.Interface) iface.Interface {
	choice := e.decide(flowKey, dst, strategy, ifaces)
	e.recordChoice(choice.Name)
	return choice
}

func (e *Engine) decide(flowKey, dst string, strategy Strategy, ifaces []iface.Interface) iface.Interface {
	if strategy == "" {
		strategy = e.Default
	}
	if len(ifaces) == 0 {
		return iface.Interface{}
	}
	if len(ifaces) == 1 {
		return ifaces[0]
	}
	if prod := e.Production(ifaces); len(prod) > 0 {
		ifaces = prod
	}
	if len(ifaces) == 1 {
		return ifaces[0]
	}
	switch strategy {
	case Latency:
		return e.minRTT(dst, ifaces)
	case Stability:
		return e.mostStable(dst, ifaces)
	case Bandwidth:
		// Una quota minima 1/8 tiene ogni link sano in esplorazione senza
		// penalizzare sensibilmente un collegamento molto piu' veloce.
		return e.weighted(flowKey, ifaces, bandwidthWeight, 8)
	default:
		return e.weighted(flowKey, ifaces, balancedWeight, 4)
	}
}

// minRTT picks the interface with the lowest measured RTT to the ACTUAL
// destination subnet (falls back to global probe RTT if no per-dst data yet).
func (e *Engine) minRTT(dst string, ifaces []iface.Interface) iface.Interface {
	best := ifaces[0]
	bestRTT := e.statFor(best.Name, dst).RTT
	if bestRTT == 0 {
		bestRTT = time.Hour
	}
	for _, i := range ifaces[1:] {
		s := e.statFor(i.Name, dst)
		if s.Count == 0 {
			continue
		}
		if s.RTT > 0 && (bestRTT == time.Hour || s.RTT < bestRTT) {
			best = i
			bestRTT = s.RTT
		}
	}
	return best
}

func (e *Engine) mostStable(dst string, ifaces []iface.Interface) iface.Interface {
	const hysteresis = 5 * time.Second
	e.mu.Lock()
	defer e.mu.Unlock()
	if cur, ok := e.lastStable[dst]; ok && time.Since(cur.when) < hysteresis {
		for _, i := range ifaces {
			if i.Name == cur.iface {
				return i
			}
		}
	}
	type cand struct {
		i    iface.Interface
		loss float64
		rtt  time.Duration
	}
	cands := make([]cand, 0, len(ifaces))
	for _, i := range ifaces {
		s := e.Board.Stats(i.Name)
		cands = append(cands, cand{i, s.Loss, s.RTT})
	}
	sort.Slice(cands, func(a, b int) bool {
		if cands[a].loss != cands[b].loss {
			return cands[a].loss < cands[b].loss
		}
		return cands[a].rtt < cands[b].rtt
	})
	choice := cands[0].i
	e.lastStable[dst] = stableSel{iface: choice.Name, when: time.Now()}
	return choice
}

type weighter func(s probe.Stats) float64

func balancedWeight(s probe.Stats) float64 {
	if s.Count == 0 && s.BwMbps == 0 {
		return 0.01
	}
	rtt := float64(s.RTT.Milliseconds())
	if rtt <= 0 {
		rtt = 1
	}
	if s.BwMbps > 0 {
		// La radice della banda evita che una misura passiva momentaneamente
		// alta annulli del tutto il vantaggio di latenza dell'altro link.
		return (sqrt(s.BwMbps) / sqrt(rtt)) * (1.0 - s.Loss)
	}
	return (1.0 / rtt) * (1.0 - s.Loss)
}

func bandwidthWeight(s probe.Stats) float64 {
	if s.Count == 0 && s.BwMbps == 0 {
		return 0.01
	}
	if s.BwMbps > 0 {
		return s.BwMbps * (1.0 - s.Loss)
	}
	rtt := float64(s.RTT.Milliseconds())
	if rtt <= 0 {
		rtt = 1
	}
	return (1.0 / sqrt(rtt)) * (1.0 - s.Loss)
}

func sqrt(x float64) float64 {
	if x <= 0 {
		return 1
	}
	z := x
	for i := 0; i < 8; i++ {
		z = (z + x/z) / 2
	}
	return z
}

func (e *Engine) weighted(_ string, ifaces []iface.Interface, w weighter, maxRatio float64) iface.Interface {
	type entry struct {
		i      iface.Interface
		weight float64
	}
	entries := make([]entry, 0, len(ifaces))
	var maxWeight float64
	for _, i := range ifaces {
		wt := w(e.Board.Stats(i.Name))
		if wt < 0 {
			wt = 0
		}
		entries = append(entries, entry{i, wt})
		if wt > maxWeight {
			maxWeight = wt
		}
	}
	if maxRatio > 1 && maxWeight > 0 {
		floor := maxWeight / maxRatio
		for n := range entries {
			if entries[n].weight < floor {
				entries[n].weight = floor
			}
		}
	}
	var total float64
	for _, entry := range entries {
		total += entry.weight
	}
	if total <= 0 {
		return ifaces[0]
	}
	// Sequenza a bassa discrepanza: rispetto a un hash casuale riduce la
	// probabilita' che i pochi stream di uno speed test finiscano tutti sullo
	// stesso link. La moltiplicazione uint64 usa intenzionalmente il wraparound.
	point := e.weightedSeq.Add(1) * uint64(11400714819323198485)
	frac := float64(point>>11) / float64(uint64(1)<<53)
	target := frac * total
	var acc float64
	for _, e := range entries {
		acc += e.weight
		if target <= acc {
			return e.i
		}
	}
	return entries[len(entries)-1].i
}

const (
	// Un link va in riserva se e' molto peggio del migliore. Il fattore vale
	// per i link lenti, il pavimento evita di essere severi quando il migliore
	// e' velocissimo (20 ms contro 100 ms non e' un disastro, 55 contro 384 si').
	standbyRTTFactor = 3.0
	standbyRTTFloor  = 120 * time.Millisecond
	// Sopra questo jitter il link non e' prevedibile: va bene come riserva, non
	// come strada su cui mandare una connessione su quattro.
	standbyJitter = 250 * time.Millisecond
	// Un link in panchina deve dimostrare di stare bene per questo tempo prima
	// di riprendersi il traffico. Senza, il 2026-08-06 fra le 17:53 e le 18:09
	// il telefono e' rientrato e uscito nove volte.
	standbyRecovery = 5 * time.Second
)

// Production returns the paths that should carry user traffic right now.
//
// Sano non basta: un 3G a 384 ms accanto a un Wi-Fi a 55 ms passa tutti i
// controlli di salute e poi si prende un quarto delle connessioni per la quota
// minima di esplorazione. Il risultato, misurato il 2026-08-06, e' una pagina
// su quattro che si pianta mentre una rete perfetta sta li' a guardare.
//
// I link molto peggiori del migliore restano collegati, misurati e pronti: il
// failover li usa se il primario cade (sono ancora nella lista passata alla
// gara di dial), ma non ricevono traffico utente finche' esiste di meglio.
func (e *Engine) Production(ifaces []iface.Interface) []iface.Interface {
	healthy := healthyOnly(e.Board, ifaces)
	if len(healthy) < 2 {
		if len(healthy) == 1 {
			// Unico percorso vivo: nessuna panchina che tenga.
			e.clearBench(healthy[0].Name)
		}
		return healthy
	}
	best := time.Duration(0)
	for _, i := range healthy {
		rtt := e.Board.Stats(i.Name).RTT
		if rtt > 0 && (best == 0 || rtt < best) {
			best = rtt
		}
	}
	if best <= 0 {
		return healthy
	}
	limit := time.Duration(float64(best) * standbyRTTFactor)
	if floor := best + standbyRTTFloor; floor > limit {
		limit = floor
	}
	out := make([]iface.Interface, 0, len(healthy))
	for _, i := range healthy {
		s := e.Board.Stats(i.Name)
		comparable := s.RTT <= limit && s.Jitter <= standbyJitter
		if e.keepInProduction(i.Name, comparable) {
			out = append(out, i)
		}
	}
	if len(out) == 0 {
		return healthy
	}
	return out
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// keepInProduction applica l'isteresi: si va in panchina appena si peggiora, si
// rientra solo dopo standbyRecovery di misure di nuovo comparabili.
func (e *Engine) keepInProduction(name string, comparable bool) bool {
	now := e.now()
	e.benchMu.Lock()
	defer e.benchMu.Unlock()
	if e.bench == nil {
		e.bench = map[string]benchState{}
	}
	st, benched := e.bench[name]
	if !comparable {
		if !benched {
			st = benchState{since: now}
		}
		st.goodSince = time.Time{}
		e.bench[name] = st
		return false
	}
	if !benched {
		return true
	}
	if st.goodSince.IsZero() {
		st.goodSince = now
		e.bench[name] = st
		return false
	}
	if now.Sub(st.goodSince) < standbyRecovery {
		return false
	}
	delete(e.bench, name)
	return true
}

func (e *Engine) clearBench(name string) {
	e.benchMu.Lock()
	defer e.benchMu.Unlock()
	delete(e.bench, name)
}

// ResetPath discards selection hysteresis from an interface whose address or
// index changed. The measurements have already been invalidated by the
// scoreboard; keeping it benched would still make a freshly reconnected
// Wi-Fi look unavailable for the old recovery interval.
func (e *Engine) ResetPath(name string) {
	if name == "" {
		return
	}
	e.benchMu.Lock()
	delete(e.bench, name)
	e.benchMu.Unlock()
	e.mu.Lock()
	for destination, selected := range e.lastStable {
		if selected.iface == name {
			delete(e.lastStable, destination)
		}
	}
	e.mu.Unlock()
}

// Standby reports whether a path is currently benched in favour of a clearly
// better one, so the interface can say so instead of looking broken.
func (e *Engine) Standby(name string, ifaces []iface.Interface) bool {
	for _, i := range e.Production(ifaces) {
		if i.Name == name {
			return false
		}
	}
	for _, i := range ifaces {
		if i.Name == name {
			return true
		}
	}
	return false
}

// healthyOnly returns only paths with recent, proven reachability. A newly
// appeared interface is kept out of production for its first probe cycle when
// another proven path exists; stale pre-switch samples are never trusted.
func healthyOnly(board *probe.Scoreboard, ifs []iface.Interface) []iface.Interface {
	out := make([]iface.Interface, 0, len(ifs))
	for _, i := range ifs {
		s := board.Stats(i.Name)
		if s.Count < 3 || s.Last.IsZero() || time.Since(s.Last) > 4*time.Second {
			continue
		}
		if s.Loss >= 0.45 || s.RTT <= 0 || s.RTT > 1500*time.Millisecond {
			continue
		}
		out = append(out, i)
	}
	return out
}
