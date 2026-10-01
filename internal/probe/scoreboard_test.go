package probe

import (
	"testing"
	"time"
)

func TestStatsDropsExpiredSamplesOnRead(t *testing.T) {
	b := NewScoreboard(100 * time.Millisecond)
	b.samples["en0"] = []Sample{{When: time.Now().Add(-time.Second), RTT: 10 * time.Millisecond, OK: true}}
	if got := b.Stats("en0"); got.Count != 0 || !got.Last.IsZero() {
		t.Fatalf("expired sample leaked into stats: %#v", got)
	}
}

func TestStatsReportsFreshLastSample(t *testing.T) {
	b := NewScoreboard(time.Second)
	when := time.Now().Add(-10 * time.Millisecond)
	b.Add("en0", Sample{When: when, RTT: 20 * time.Millisecond, OK: true})
	got := b.Stats("en0")
	if got.Count != 1 || !got.Last.Equal(when) || got.Loss != 0 {
		t.Fatalf("unexpected fresh stats: %#v", got)
	}
}

func TestForgetDropsOnlyOneInterfaceAndItsDestinationSamples(t *testing.T) {
	b := NewScoreboard(time.Minute)
	now := time.Now()
	b.Add("en0", Sample{When: now, RTT: 10 * time.Millisecond, OK: true})
	b.Add("en0|1.1.1", Sample{When: now, RTT: 12 * time.Millisecond, OK: true})
	b.Add("en7", Sample{When: now, RTT: 20 * time.Millisecond, OK: true})
	b.SetBandwidth("en0", 100)
	b.SetBandwidthPassive("en0", 110)

	b.Forget("en0")
	if got := b.Stats("en0"); got.Count != 0 || got.BwMbps != 0 {
		t.Fatalf("stato globale en0 non cancellato: %#v", got)
	}
	if got := b.Stats("en0|1.1.1"); got.Count != 0 {
		t.Fatalf("campione per destinazione en0 non cancellato: %#v", got)
	}
	if got := b.Stats("en7"); got.Count != 1 || got.Loss != 0 {
		t.Fatalf("Forget ha toccato un'altra interfaccia: %#v", got)
	}
}

func TestPassiveBandwidthCannotDepressSyntheticCapacity(t *testing.T) {
	b := NewScoreboard(time.Second)
	b.SetBandwidth("en0", 80)
	b.SetBandwidthPassive("en0", 5)
	if got := b.Stats("en0").BwMbps; got != 80 {
		t.Fatalf("passive feedback depressed capacity: got %.1f want 80", got)
	}
	b.SetBandwidthPassive("en0", 120)
	if got := b.Stats("en0").BwMbps; got != 120 {
		t.Fatalf("higher observed capacity ignored: got %.1f want 120", got)
	}
}
