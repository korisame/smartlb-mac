package probe

import (
	"net"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func TestIncarnationRejectsLateResultsAcrossAddressRoamAndReconnect(t *testing.T) {
	p := &Paths{}
	b := NewScoreboard(time.Minute)
	nic := iface.Interface{Name: "en0", Index: 1, IPv4: net.ParseIP("192.0.2.1"), Network: "first"}
	old := p.Reconcile([]iface.Interface{nic}, b.Forget)[0]
	unchanged := p.Reconcile([]iface.Interface{nic}, b.Forget)[0]
	if old.Epoch != unchanged.Epoch {
		t.Fatal("ordinary discovery reset a stable NIC")
	}
	for _, kind := range []string{"address", "ssid", "index", "reconnect"} {
		switch kind {
		case "address":
			nic.IPv4 = net.ParseIP("192.0.2.2")
		case "ssid":
			nic.Network = "second"
		case "index":
			nic.Index++
		case "reconnect":
			p.Reconcile(nil, b.Forget)
			if p.With(old, func() { t.Fatal("removed NIC accepted result") }) {
				t.Fatal("removed NIC current")
			}
		}
		fresh := p.Reconcile([]iface.Interface{nic}, b.Forget)[0]
		if fresh.Epoch == old.Epoch {
			t.Fatalf("%s reused epoch", kind)
		}
		if p.With(old, func() { b.Add(old.Name, Sample{When: time.Now(), OK: false}) }) {
			t.Fatalf("%s accepted stale result", kind)
		}
		if !p.With(fresh, func() { b.Add(fresh.Name, Sample{When: time.Now(), OK: true, RTT: time.Millisecond}) }) {
			t.Fatal("fresh result rejected")
		}
		if s := b.Stats(nic.Name); s.Loss != 0 || s.Count != 1 {
			t.Fatalf("stale evidence: %+v", s)
		}
		old = fresh
	}
}

func TestRecoverDropsOutageOnlyAfterThreeSuccesses(t *testing.T) {
	b := NewScoreboard(time.Minute)
	for range 8 {
		b.Add("en0", Sample{When: time.Now()})
	}
	for range 2 {
		b.Add("en0", Sample{When: time.Now(), OK: true, RTT: time.Millisecond})
	}
	b.Recover("en0")
	if b.Stats("en0").Loss == 0 {
		t.Fatal("premature recovery")
	}
	b.Add("en0", Sample{When: time.Now(), OK: true, RTT: time.Millisecond})
	b.Recover("en0")
	if s := b.Stats("en0"); s.Count != 3 || s.Loss != 0 {
		t.Fatalf("recovery retained old outage: %+v", s)
	}
}
