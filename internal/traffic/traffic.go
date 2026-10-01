// Package traffic keeps bounded, in-memory, non-destructive telemetry about
// what the SOCKS relay actually did: bytes really written per interface while
// a stream was open, and the observed outcome of each dial (straight success,
// recovery after a primary error, a hedge that beat a still-pending primary,
// a total failure, or a pure cancellation). It never touches the persisted
// monthly budget in internal/budget and it is never reset by obs.Counters.Drain:
// counters here are cumulative since this process started, and StartedAt says
// exactly since when.
package traffic

import (
	"sync"
	"sync/atomic"
	"time"
)

// Window is how far back the rolling byte/connection shares look. It matches
// the window policy.Engine already uses for its selection shares, so the two
// numbers in the UI describe the same span of time even though they measure
// different things (a policy pick vs. bytes actually moved on a socket).
const Window = 60 * time.Second

const ringSize = 60 // one bucket per second covering Window

type secBucket struct {
	sec  int64
	up   int64
	down int64
}

type ifaceState struct {
	totalUp   int64
	totalDown int64
	buckets   [ringSize]secBucket
}

// Telemetry aggregates observed traffic and dial outcomes for one daemon run.
type Telemetry struct {
	startedAt time.Time
	clock     func() time.Time

	attempts  atomic.Int64
	successes atomic.Int64
	failures  atomic.Int64
	recovered atomic.Int64
	hedgeWins atomic.Int64
	cancelled atomic.Int64
	blocked   atomic.Int64

	recMu          sync.Mutex
	haveRecovery   bool
	lastRecoveryMs float64

	byteMu sync.Mutex
	ifaces map[string]*ifaceState

	connMu sync.Mutex
	conns  map[string][]time.Time
}

// New creates a telemetry store timestamped at the real current time.
func New() *Telemetry { return NewWithClock(time.Now) }

// NewWithClock lets tests control time instead of racing the wall clock.
func NewWithClock(clock func() time.Time) *Telemetry {
	if clock == nil {
		clock = time.Now
	}
	return &Telemetry{
		startedAt: clock(),
		clock:     clock,
		ifaces:    map[string]*ifaceState{},
		conns:     map[string][]time.Time{},
	}
}

// StartedAt is when this daemon run began collecting telemetry. Counters below
// are cumulative from this instant and reset only when the process restarts.
func (t *Telemetry) StartedAt() time.Time { return t.startedAt }

// Attempt records that a new upstream connection was requested.
func (t *Telemetry) Attempt() { t.attempts.Add(1) }

// Success records a plain success: the policy's first choice worked, no
// failover was involved.
func (t *Telemetry) Success() { t.successes.Add(1) }

// Recovered records a success that only happened because the originally
// chosen path had already reported an error and an alternate interface (or
// the unbound default-route fallback) picked up the connection instead. dur
// is measured from the start of the dial attempt to the successful socket:
// it is a TCP connection recovery time, not a claim about physical downtime.
func (t *Telemetry) Recovered(dur time.Duration) {
	t.successes.Add(1)
	t.recovered.Add(1)
	ms := float64(dur.Microseconds()) / 1000.0
	t.recMu.Lock()
	t.lastRecoveryMs = ms
	t.haveRecovery = true
	t.recMu.Unlock()
}

// HedgeWin records a success where the alternate interface answered first
// while the originally chosen path was still pending (never reported an
// error itself): the hedge beat a healthy-but-slow primary, it did not
// recover from a failure.
func (t *Telemetry) HedgeWin() {
	t.successes.Add(1)
	t.hedgeWins.Add(1)
}

// Failure records a dial attempt that ended with no usable path at all. A
// failed attempt must never also increment Recovered or HedgeWin.
func (t *Telemetry) Failure() { t.failures.Add(1) }

// Cancelled records an attempt that ended because the request itself was
// cancelled (client gone, server shutting down), not because any network
// path failed. It is intentionally kept out of Failures.
func (t *Telemetry) Cancelled() { t.cancelled.Add(1) }

// Blocked records an attempt that ended at a deliberate DNS sinkhole (ad
// blocking working as intended). It is intentionally kept out of Failures.
func (t *Telemetry) Blocked() { t.blocked.Add(1) }

// AddUp records upload bytes (client -> upstream) actually written on ifaceName.
func (t *Telemetry) AddUp(ifaceName string, n int) { t.addBytes(ifaceName, n, true) }

// AddDown records download bytes (upstream -> client) actually written on ifaceName.
func (t *Telemetry) AddDown(ifaceName string, n int) { t.addBytes(ifaceName, n, false) }

func (t *Telemetry) addBytes(ifaceName string, n int, up bool) {
	if t == nil || n <= 0 || ifaceName == "" {
		return
	}
	sec := t.clock().Unix()
	t.byteMu.Lock()
	defer t.byteMu.Unlock()
	st := t.ifaces[ifaceName]
	if st == nil {
		st = &ifaceState{}
		t.ifaces[ifaceName] = st
	}
	if up {
		st.totalUp += int64(n)
	} else {
		st.totalDown += int64(n)
	}
	b := &st.buckets[sec%ringSize]
	if b.sec != sec {
		*b = secBucket{sec: sec}
	}
	if up {
		b.up += int64(n)
	} else {
		b.down += int64(n)
	}
}

// RecordConnSuccess records which interface an actually-established socket
// landed on. This is deliberately separate from policy.Engine's selection
// shares: a policy pick can lose a race to failover, so the two shares can
// (and do) diverge.
func (t *Telemetry) RecordConnSuccess(ifaceName string) {
	if t == nil || ifaceName == "" {
		return
	}
	now := t.clock()
	cutoff := now.Add(-Window)
	t.connMu.Lock()
	defer t.connMu.Unlock()
	for k, times := range t.conns {
		kept := times[:0]
		for _, tm := range times {
			if tm.After(cutoff) {
				kept = append(kept, tm)
			}
		}
		if len(kept) == 0 && k != ifaceName {
			delete(t.conns, k)
			continue
		}
		t.conns[k] = kept
	}
	t.conns[ifaceName] = append(t.conns[ifaceName], now)
}

// ConnShares reports the share of established sockets per interface in the
// rolling window, or nil when the window has no data (unavailable, not a
// fabricated zero-advantage split).
func (t *Telemetry) ConnShares() map[string]float64 {
	now := t.clock()
	cutoff := now.Add(-Window)
	t.connMu.Lock()
	defer t.connMu.Unlock()
	counts := map[string]int{}
	total := 0
	for name, times := range t.conns {
		for _, tm := range times {
			if tm.After(cutoff) {
				counts[name]++
				total++
			}
		}
	}
	if total == 0 {
		return nil
	}
	out := make(map[string]float64, len(counts))
	for name, c := range counts {
		out[name] = float64(c) * 100 / float64(total)
	}
	return out
}

// byteShares sums each interface's bytes within the rolling window and
// returns each one's percentage of the window total, or nil when no
// interface moved any bytes in the window.
func (t *Telemetry) byteShares() map[string]float64 {
	now := t.clock().Unix()
	cutoff := now - int64(Window/time.Second)
	t.byteMu.Lock()
	defer t.byteMu.Unlock()
	windowed := make(map[string]int64, len(t.ifaces))
	var total int64
	for name, st := range t.ifaces {
		var sum int64
		for _, b := range st.buckets {
			if b.sec > cutoff {
				sum += b.up + b.down
			}
		}
		if sum > 0 {
			windowed[name] = sum
			total += sum
		}
	}
	if total == 0 {
		return nil
	}
	out := make(map[string]float64, len(windowed))
	for name, n := range windowed {
		out[name] = float64(n) * 100 / float64(total)
	}
	return out
}

// IfaceSnapshot is one interface's traffic picture.
type IfaceSnapshot struct {
	UpBytes       int64
	DownBytes     int64
	BytesSharePct *float64 // nil when the rolling window carried no bytes
	ConnSharePct  *float64 // nil when the rolling window established no sockets
}

// Snapshot is the whole telemetry picture at one instant. It is built fresh
// on every call and never mutates or drains the underlying counters, so
// reading it has no effect on what the daemon log or a later read will see.
type Snapshot struct {
	StartedAt      time.Time
	WindowSeconds  int
	Attempts       int64
	Successes      int64
	Failures       int64
	Recovered      int64
	HedgeWins      int64
	Cancelled      int64
	Blocked        int64
	LastRecoveryMs *float64
	Ifaces         map[string]IfaceSnapshot
}

// Snapshot renders the current picture. Safe to call concurrently with any
// recording method, and safe to call as often as a status endpoint wants:
// it never drains or resets anything.
func (t *Telemetry) Snapshot() *Snapshot {
	byteShares := t.byteShares()
	connShares := t.ConnShares()

	t.byteMu.Lock()
	ifaces := make(map[string]IfaceSnapshot, len(t.ifaces))
	for name, st := range t.ifaces {
		ifaces[name] = IfaceSnapshot{UpBytes: st.totalUp, DownBytes: st.totalDown}
	}
	t.byteMu.Unlock()

	for name, pct := range byteShares {
		pct := pct
		e := ifaces[name]
		e.BytesSharePct = &pct
		ifaces[name] = e
	}
	for name, pct := range connShares {
		pct := pct
		e, ok := ifaces[name]
		if !ok {
			e = IfaceSnapshot{}
		}
		e.ConnSharePct = &pct
		ifaces[name] = e
	}

	var lastRecovery *float64
	t.recMu.Lock()
	if t.haveRecovery {
		ms := t.lastRecoveryMs
		lastRecovery = &ms
	}
	t.recMu.Unlock()

	return &Snapshot{
		StartedAt:      t.startedAt,
		WindowSeconds:  int(Window / time.Second),
		Attempts:       t.attempts.Load(),
		Successes:      t.successes.Load(),
		Failures:       t.failures.Load(),
		Recovered:      t.recovered.Load(),
		HedgeWins:      t.hedgeWins.Load(),
		Cancelled:      t.cancelled.Load(),
		Blocked:        t.blocked.Load(),
		LastRecoveryMs: lastRecovery,
		Ifaces:         ifaces,
	}
}
