package proxy

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/probe"
)

func TestTetherProbationAndOutageNeverBorrowHealthyTraffic(t *testing.T) {
	s := newTransitionServer()
	now := time.Now()
	s.Now = func() time.Time { return now }
	wifi, phone := iface.Interface{Name: "wifi", Index: 1}, iface.Interface{Name: "phone", Index: 2}
	all := []iface.Interface{phone, wifi}
	seed := func(i iface.Interface) {
		for range 3 {
			s.Engine.Board.Add(i.Name, probe.Sample{When: now, RTT: 5 * time.Millisecond, OK: true})
		}
	}
	seed(wifi)
	assertWifi := func() {
		t.Helper()
		got := s.availableIfaces(all)
		if len(got) != 1 || got[0].Name != wifi.Name {
			t.Fatalf("unverified tether admitted: %+v", got)
		}
	}
	assertWifi() // freshly plugged, no proof yet
	for range 2 {
		now = now.Add(time.Second)
		s.Engine.Board.Add(phone.Name, probe.Sample{When: now, RTT: time.Millisecond, OK: true})
		s.ObserveRound(phone, 3, 3)
		assertWifi()
	}
	now = now.Add(time.Second)
	s.Engine.Board.Add(phone.Name, probe.Sample{When: now, RTT: time.Millisecond, OK: true})
	s.ObserveRound(phone, 3, 3)
	if got := s.availableIfaces(all); len(got) != 2 {
		t.Fatalf("verified tether never admitted: %+v", got)
	}
	now = now.Add(time.Second)
	seed(wifi)
	s.ObserveRound(phone, 0, 3)
	assertWifi() // first failed round, before quarantine confirmation
	now = now.Add(time.Second)
	s.ObserveRound(phone, 0, 3)
	now = now.Add(2 * time.Minute)
	seed(wifi)
	assertWifi() // expiry is not recovery
	if !s.Quarantined(phone.Name) {
		t.Fatal("quarantine expired without evidence")
	}
	for range 9 {
		now = now.Add(time.Second)
		seed(wifi)
		s.Engine.Board.Add(phone.Name, probe.Sample{When: now, RTT: time.Millisecond, OK: true})
		s.ObserveRound(phone, 3, 3)
	}
	if got := s.availableIfaces(all); len(got) != 2 {
		t.Fatalf("idle healthy tether never readmitted: %+v", got)
	}
	// Wi-Fi then fails: do not keep a preference for its interface name.
	s.recordPathFailure(wifi.Name, "example:443", syscall.ENETDOWN)
	if got := s.availableIfaces(all); len(got) != 1 || got[0].Name != phone.Name {
		t.Fatalf("reverse fallback failed: %+v", got)
	}
}

func TestUnverifiedTetherCannotDelayHealthyLoopbackConnection(t *testing.T) {
	s := newTransitionServer()
	wifi, phone := iface.Interface{Name: "wifi", Index: 1}, iface.Interface{Name: "phone", Index: 2}
	for range 3 {
		s.Engine.Board.Add(wifi.Name, probe.Sample{When: time.Now(), RTT: time.Millisecond, OK: true})
	}
	ln := listenLoopback(t)
	acceptInto(t, ln)
	s.DialInterface = func(ctx context.Context, _ string, i iface.Interface) (net.Conn, error) {
		if i.Name == phone.Name {
			t.Error("user traffic sent to tether under verification")
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return dialAddr(ctx, ln.Addr().String())
	}
	candidates := s.availableIfaces([]iface.Interface{phone, wifi})
	start := time.Now()
	c, used, err := s.dialWithFailover(context.Background(), ln.Addr().String(), candidates[0], candidates)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	elapsed := time.Since(start)
	t.Logf("healthy fallback with unverified tether: %s", elapsed)
	if used.Name != wifi.Name || elapsed > 250*time.Millisecond {
		t.Fatalf("fallback delayed: %s %s", used.Name, elapsed)
	}
}

func TestRefreshDoesNotResurrectRejectedOrOldIncarnation(t *testing.T) {
	old := iface.Interface{Name: "phone", Index: 2, Epoch: 1}
	wifi := iface.Interface{Name: "wifi", Index: 1}
	got := preferCurrent(old.Name, []iface.Interface{wifi})
	if len(got) != 1 || got[0].Name != wifi.Name {
		t.Fatalf("reinserted excluded path: %+v", got)
	}
	fresh := old
	fresh.Epoch = 2
	fresh.Index = 3
	got = preferCurrent(old.Name, []iface.Interface{wifi, fresh})
	if got[0].Epoch != 2 || got[0].Index != 3 {
		t.Fatalf("reused stale incarnation: %+v", got)
	}
}
