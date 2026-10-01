package proxy

import (
	"errors"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func (s *Server) pathNow() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// PathHealth is descriptive, never an assertion of end-to-end Internet access.
func (s *Server) PathHealth(name string) string {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	if st, ok := s.blocked[name]; ok && st.phase != "" {
		return st.phase
	}
	return "active"
}

// A remote endpoint timing out is insufficient to quarantine an entire NIC.
// Explicit local interface errors are authoritative and fail over immediately.
func (s *Server) recordPathFailure(name, dst string, err error) {
	if isInterfaceGone(err) || errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.ENETUNREACH) {
		s.markPathFailure(name)
		return
	}
	s.pathMu.Lock()
	if s.blocked == nil {
		s.blocked = make(map[string]pathState)
	}
	st := s.blocked[name]
	if s.pathNow().Sub(st.lastFail) > 10*time.Second {
		st.softFailures = 0
		st.failedDst = ""
	}
	if st.phase == "quarantined" {
		s.pathMu.Unlock()
		return
	}
	if st.failedDst != dst {
		st.softFailures++
		st.failedDst = dst
	}
	st.lastFail = s.pathNow()
	st.phase = "suspect"
	st.goodRounds = 0
	s.blocked[name] = st
	confirmed := st.softFailures >= 2
	if confirmed {
		s.markPathFailureLocked(name, s.pathNow())
	}
	s.pathMu.Unlock()
}

// ObserveRound is called once for each completed multi-destination probe round,
// under the incarnation gate. Independent successes are required for recovery.
func (s *Server) ObserveRound(i iface.Interface, successes, total int) {
	if total < 1 {
		return
	}
	now := s.pathNow()
	s.pathMu.Lock()
	if s.blocked == nil {
		s.blocked = make(map[string]pathState)
	}
	st := s.blocked[i.Name]
	// A route-event wake and periodic tick must not manufacture fast proof.
	if !st.lastRound.IsZero() && now.Sub(st.lastRound) < 500*time.Millisecond {
		s.pathMu.Unlock()
		return
	}
	if st.phase == "" && st.lastRound.IsZero() {
		st.phase = "probing"
	}
	st.lastRound = now
	if successes == 0 {
		st.goodRounds = 0
		st.badRounds++
		if st.phase != "quarantined" {
			st.phase = "suspect"
		}
		s.blocked[i.Name] = st
		fail := st.badRounds >= 2 && (st.until.IsZero() || now.After(st.until))
		if fail {
			s.markPathFailureLocked(i.Name, now)
		}
		s.pathMu.Unlock()
		return
	}
	st.badRounds = 0
	// A single reachable endpoint disproves a total outage. A majority is
	// needed to promote the link, so partial endpoint failures cannot flap it.
	if successes*2 <= total {
		st.goodRounds = 0
		if st.phase == "" || st.phase == "probing" {
			st.phase = "suspect"
		}
		s.blocked[i.Name] = st
		s.pathMu.Unlock()
		return
	}
	st.goodRounds++
	recovered := false
	if st.goodRounds >= 3 {
		switch st.phase {
		case "probing":
			st = pathState{lastRound: now}
		case "quarantined", "suspect":
			st.phase = "recovering"
			st.recoveryAt = now
			st.until = time.Time{}
			recovered = true
		case "recovering":
			// Idle links can also recover: continuous independent probes are
			// sufficient after six seconds even without user traffic.
			if now.Sub(st.recoveryAt) >= 3*time.Second && (st.canarySuccess || now.Sub(st.recoveryAt) >= 6*time.Second) {
				st = pathState{lastRound: now}
			}
		}
	}
	s.blocked[i.Name] = st
	s.pathMu.Unlock()
	if recovered && s.Engine != nil {
		s.Engine.Board.Recover(i.Name)
		s.Engine.ResetPath(i.Name)
	}
}

func (s *Server) hedgeDelay(primary iface.Interface) time.Duration {
	if s.PathHealth(primary.Name) != "active" {
		return 50 * time.Millisecond
	}
	if s.Engine == nil {
		return 100 * time.Millisecond
	}
	st := s.Engine.Board.Stats(primary.Name)
	if st.Count == 0 {
		return 100 * time.Millisecond
	}
	d := st.RTT + 2*st.Jitter
	if d < 50*time.Millisecond {
		d = 50 * time.Millisecond
	}
	if d > 250*time.Millisecond {
		d = 250 * time.Millisecond
	}
	return d
}
