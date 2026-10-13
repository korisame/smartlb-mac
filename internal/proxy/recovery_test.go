package proxy

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
)

func TestRecoveryNeedsIndependentRoundsAndStaysInBackground(t *testing.T) {
	now := time.Now()
	s := &Server{Now: func() time.Time { return now }}
	a := iface.Interface{Name: "en0", Index: 1}
	b := iface.Interface{Name: "en7", Index: 7}
	s.ObserveRound(a, 0, 3)
	if s.Quarantined(a.Name) || s.PathHealth(a.Name) != "suspect" {
		t.Fatal("isolated anomaly quarantined")
	}
	now = now.Add(time.Second)
	s.ObserveRound(a, 0, 3)
	if !s.Quarantined(a.Name) {
		t.Fatal("repeated outage not quarantined")
	}
	for range 2 {
		now = now.Add(time.Second)
		s.ObserveRound(a, 2, 3)
	}
	if !s.Quarantined(a.Name) {
		t.Fatal("recovered without three rounds")
	}
	s.ObserveRound(a, 3, 3)
	if !s.Quarantined(a.Name) {
		t.Fatal("same instant counted as independent proof")
	}
	now = now.Add(time.Second)
	s.ObserveRound(a, 2, 3)
	if s.PathHealth(a.Name) != "recovering" || s.Quarantined(a.Name) {
		t.Fatal("three successes did not start recovery")
	}
	for range 100 {
		if got := s.availableIfaces([]iface.Interface{a, b}); len(got) != 1 || got[0].Name != b.Name {
			t.Fatal("recovery borrowed user traffic despite a healthy alternative")
		}
	}
	// Recovery must complete from probes alone, without a user canary.
	for range 6 {
		now = now.Add(time.Second)
		s.ObserveRound(a, 3, 3)
	}
	if s.PathHealth(a.Name) != "active" {
		t.Fatal("sustained success not readmitted")
	}
	s.markPathSuccess(a.Name)
	if s.PathHealth(a.Name) != "active" {
		t.Fatal("ordinary success restarted recovery")
	}
}

func TestTimeoutIsScopedToEndpointAndHardOutageImmediate(t *testing.T) {
	s := &Server{}
	for range 20 {
		s.recordPathFailure("en0", "one:443", context.DeadlineExceeded)
	}
	if s.Quarantined("en0") {
		t.Fatal("one endpoint quarantined NIC")
	}
	s.recordPathFailure("en0", "two:443", context.DeadlineExceeded)
	if !s.Quarantined("en0") {
		t.Fatal("independent destination failures ignored")
	}
	s.recordPathFailure("en7", "one:443", syscall.ENETDOWN)
	if !s.Quarantined("en7") {
		t.Fatal("hard local failure needs no debounce")
	}
}

func TestLateDialCannotQuarantineNewIncarnation(t *testing.T) {
	p := &probe.Paths{}
	s := &Server{Paths: p, Engine: policy.NewEngine(probe.NewScoreboard(time.Minute))}
	nic := iface.Interface{Name: "en0", Index: 1, IPv4: net.ParseIP("192.0.2.1")}
	old := p.Reconcile([]iface.Interface{nic}, s.ResetPath)
	started, finish := make(chan struct{}), make(chan struct{})
	s.DialInterface = func(context.Context, string, iface.Interface) (net.Conn, error) {
		close(started)
		<-finish
		return nil, syscall.ENETDOWN
	}
	done := make(chan struct{})
	go func() { defer close(done); s.raceInterfaces(context.Background(), "one:443", old) }()
	<-started
	nic.IPv4 = net.ParseIP("192.0.2.2")
	p.Reconcile([]iface.Interface{nic}, s.ResetPath)
	close(finish)
	<-done
	if s.PathHealth(nic.Name) != "active" {
		t.Fatal("late error poisoned new incarnation")
	}
}

func TestImmediateFailureWakesAlternative(t *testing.T) {
	s := &Server{}
	s.DialInterface = func(_ context.Context, _ string, i iface.Interface) (net.Conn, error) {
		if i.Name == "first" {
			return nil, syscall.ENETDOWN
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	start := time.Now()
	c, used, _ := s.raceInterfaces(context.Background(), "one:443", []iface.Interface{{Name: "first"}, {Name: "second"}})
	if c == nil {
		t.Fatal("no fallback")
	}
	c.Close()
	if used.Name != "second" || time.Since(start) > 90*time.Millisecond {
		t.Fatal("fallback waited for hedge timer")
	}
}

func TestSimultaneousHedgeWinnersCloseLoser(t *testing.T) {
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	peers := make(chan net.Conn, 2)
	s := &Server{DialInterface: func(context.Context, string, iface.Interface) (net.Conn, error) {
		a, b := net.Pipe()
		peers <- b
		ready <- struct{}{}
		<-release
		return a, nil
	}}
	done := make(chan net.Conn, 1)
	go func() {
		c, _, _ := s.raceInterfaces(context.Background(), "one:443", []iface.Interface{{Name: "a"}, {Name: "b"}})
		done <- c
	}()
	<-ready
	<-ready
	close(release)
	winner := <-done
	if winner == nil {
		t.Fatal("no winner")
	}
	winner.Close()
	for range 2 {
		peer := <-peers
		peer.SetReadDeadline(time.Now().Add(time.Second))
		_, err := peer.Read(make([]byte, 1))
		peer.Close()
		if err == nil {
			t.Fatal("socket remains readable")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("losing socket leaked")
		}
	}
}

func TestIdleRecoveryAndRelapse(t *testing.T) {
	now := time.Now()
	s := &Server{Now: func() time.Time { return now }}
	i := iface.Interface{Name: "en0"}
	s.markPathFailure(i.Name)
	for range 3 {
		now = now.Add(time.Second)
		s.ObserveRound(i, 3, 3)
	}
	if s.PathHealth(i.Name) != "recovering" {
		t.Fatal("missing recovery")
	}
	now = now.Add(time.Second)
	s.ObserveRound(i, 0, 3)
	if s.PathHealth(i.Name) == "active" {
		t.Fatal("relapse promoted path")
	}
	for range 3 {
		now = now.Add(time.Second)
		s.ObserveRound(i, 3, 3)
	}
	for range 6 {
		now = now.Add(time.Second)
		s.ObserveRound(i, 3, 3)
	}
	if s.PathHealth(i.Name) != "active" {
		t.Fatal("idle link never recovered")
	}
}

func TestHedgeDelayUsesFreshLatencyAndSuspectState(t *testing.T) {
	b := probe.NewScoreboard(time.Minute)
	s := &Server{Engine: policy.NewEngine(b)}
	i := iface.Interface{Name: "en0"}
	for range 3 {
		b.Add(i.Name, probe.Sample{When: time.Now(), RTT: 70 * time.Millisecond, OK: true})
	}
	if d := s.hedgeDelay(i); d != 70*time.Millisecond {
		t.Fatalf("not latency based: %s", d)
	}
	s.recordPathFailure(i.Name, "one:443", context.DeadlineExceeded)
	if d := s.hedgeDelay(i); d != 50*time.Millisecond {
		t.Fatalf("suspect path slow hedge: %s", d)
	}
}

func TestPartialEndpointFailureNeverBecomesTotalOutage(t *testing.T) {
	now := time.Now()
	s := &Server{Now: func() time.Time { return now }}
	i := iface.Interface{Name: "en0"}
	for range 20 {
		now = now.Add(time.Second)
		s.ObserveRound(i, 1, 3)
	}
	if s.Quarantined(i.Name) {
		t.Fatal("reachable interface quarantined for endpoint failures")
	}
	if s.PathHealth(i.Name) != "suspect" {
		t.Fatal("partial reachability should stay under verification")
	}
}

func TestRealProofControlsProductionForEveryHardwareType(t *testing.T) {
	for _, port := range []string{"Wi-Fi", "USB Ethernet", "iPhone USB", "Bluetooth PAN", "Future Hardware"} {
		t.Run(port, func(t *testing.T) {
			clock := time.Now()
			board := probe.NewScoreboard(time.Minute)
			server := &Server{Engine: policy.NewEngine(board), Now: func() time.Time { return clock }}
			bad := iface.Interface{Name: "apparently-fast", HardwarePort: port, Index: 1}
			good := iface.Interface{Name: "verified", HardwarePort: "Working WAN", Index: 2}
			rows := []iface.Interface{bad, good}
			// Misleading prior TCP latency/bandwidth cannot outweigh current data failure.
			for range 3 {
				for _, i := range rows {
					board.Add(i.Name, probe.Sample{When: clock, OK: true, RTT: time.Millisecond})
				}
			}
			board.SetBandwidth(bad.Name, 10000)
			for range 2 {
				clock = clock.Add(time.Second)
				board.Add(bad.Name, probe.Sample{When: clock, OK: false})
				server.ObserveRound(bad, 0, 1)
				board.Add(good.Name, probe.Sample{When: clock, OK: true, RTT: 50 * time.Millisecond})
			}
			if !server.Quarantined(bad.Name) {
				t.Fatal("data failure was masked by fast prior TCP/bandwidth")
			}
			for range 50 {
				available := server.availableIfaces(rows)
				choice := server.Engine.Decide("controlled-choice", "", policy.Balanced, available)
				if len(available) != 1 || choice.Name != good.Name {
					t.Fatal("unusable interface received production choice")
				}
			}
			for round := range 9 {
				clock = clock.Add(time.Second)
				board.Add(good.Name, probe.Sample{When: clock, OK: true, RTT: 50 * time.Millisecond})
				board.Add(bad.Name, probe.Sample{When: clock, OK: true, RTT: time.Millisecond})
				server.ObserveRound(bad, 1, 1)
				if round < 8 {
					available := server.availableIfaces(rows)
					if len(available) != 1 || available[0].Name != good.Name {
						t.Fatal("recovery borrowed user traffic before independent admission")
					}
				}
			}
			if server.PathHealth(bad.Name) != "active" || len(server.availableIfaces(rows)) != 2 {
				t.Fatal("genuinely recovered hardware failed to rejoin")
			}
		})
	}
}
