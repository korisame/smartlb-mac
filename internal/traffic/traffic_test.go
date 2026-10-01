package traffic

import (
	"sync"
	"testing"
	"time"
)

func TestSnapshotStartsEmptyAndUnavailableNotZero(t *testing.T) {
	tr := New()
	snap := tr.Snapshot()
	if snap.Attempts != 0 || snap.Successes != 0 || snap.Failures != 0 {
		t.Fatalf("fresh telemetry must start at zero counters: %#v", snap)
	}
	if snap.LastRecoveryMs != nil {
		t.Fatalf("no recovery observed yet, LastRecoveryMs must be nil (unavailable), got %v", *snap.LastRecoveryMs)
	}
	if len(snap.Ifaces) != 0 {
		t.Fatalf("no traffic yet, want empty iface map, got %#v", snap.Ifaces)
	}
	if snap.StartedAt.IsZero() {
		t.Fatal("StartedAt must be set")
	}
}

func TestByteSharesUnavailableWhenWindowEmpty(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := NewWithClock(func() time.Time { return now })
	if s := tr.byteShares(); s != nil {
		t.Fatalf("no bytes recorded, want nil (unavailable), got %#v", s)
	}
	tr.AddUp("en0", 1000)
	tr.AddDown("en0", 1000)
	shares := tr.byteShares()
	if shares == nil || shares["en0"] != 100 {
		t.Fatalf("single interface must hold 100%% of the window, got %#v", shares)
	}
}

func TestByteBucketsAgeOutOfRollingWindowButCumulativeSurvives(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cur := now
	tr := NewWithClock(func() time.Time { return cur })

	tr.AddUp("en0", 500)
	tr.AddDown("en0", 500)
	if s := tr.byteShares(); s == nil || s["en0"] != 100 {
		t.Fatalf("expected en0 to hold the whole window right after writing, got %#v", s)
	}

	// Advance well past the rolling window: the share must age out (no bytes
	// were written recently, so it becomes unavailable), but the cumulative
	// snapshot totals must be untouched -- aging is not the same as resetting.
	cur = now.Add(2 * Window)
	if s := tr.byteShares(); s != nil {
		t.Fatalf("stale window must report unavailable, got %#v", s)
	}
	snap := tr.Snapshot()
	got, ok := snap.Ifaces["en0"]
	if !ok || got.UpBytes != 500 || got.DownBytes != 500 {
		t.Fatalf("cumulative bytes must survive window aging, got %#v", got)
	}
	if got.BytesSharePct != nil {
		t.Fatalf("aged-out window must not report a share, got %v", *got.BytesSharePct)
	}
}

func TestConnSharesDivergeFromByteWeighting(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := NewWithClock(func() time.Time { return now })
	tr.RecordConnSuccess("en0")
	tr.RecordConnSuccess("en0")
	tr.RecordConnSuccess("en7")
	shares := tr.ConnShares()
	if shares["en0"] < 66 || shares["en0"] > 67 {
		t.Fatalf("expected en0 around 66.6%%, got %#v", shares)
	}
	if shares["en7"] < 33 || shares["en7"] > 34 {
		t.Fatalf("expected en7 around 33.3%%, got %#v", shares)
	}
}

func TestRecoveredHedgeAndFailureAreDistinctBuckets(t *testing.T) {
	tr := New()
	tr.Attempt()
	tr.Recovered(340 * time.Millisecond)
	tr.Attempt()
	tr.HedgeWin()
	tr.Attempt()
	tr.Failure()
	tr.Attempt()
	tr.Cancelled()
	tr.Attempt()
	tr.Blocked()

	snap := tr.Snapshot()
	if snap.Attempts != 5 {
		t.Fatalf("attempts = %d, want 5", snap.Attempts)
	}
	if snap.Successes != 2 {
		t.Fatalf("successes = %d, want 2 (recovered+hedge)", snap.Successes)
	}
	if snap.Recovered != 1 || snap.HedgeWins != 1 {
		t.Fatalf("recovered=%d hedgeWins=%d, want 1 and 1", snap.Recovered, snap.HedgeWins)
	}
	if snap.Failures != 1 {
		t.Fatalf("failures = %d, want 1: a cancellation and a sinkhole must not count as failures", snap.Failures)
	}
	if snap.Cancelled != 1 || snap.Blocked != 1 {
		t.Fatalf("cancelled=%d blocked=%d, want 1 and 1", snap.Cancelled, snap.Blocked)
	}
	if snap.LastRecoveryMs == nil || *snap.LastRecoveryMs < 339 || *snap.LastRecoveryMs > 341 {
		t.Fatalf("LastRecoveryMs = %v, want ~340", snap.LastRecoveryMs)
	}
}

func TestFailedAttemptNeverIncrementsRecovered(t *testing.T) {
	tr := New()
	tr.Attempt()
	tr.Failure()
	snap := tr.Snapshot()
	if snap.Recovered != 0 || snap.HedgeWins != 0 || snap.Successes != 0 {
		t.Fatalf("a total failure must not touch success/recovery counters: %#v", snap)
	}
}

// TestCountersAreConcurrencySafe exercises every mutating method from many
// goroutines at once. Run with -race: it must find nothing, and the final
// totals must exactly match what was recorded (monotonic, no lost updates).
func TestCountersAreConcurrencySafe(t *testing.T) {
	tr := New()
	const perGoroutine = 200
	const goroutines = 8
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(n int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				tr.Attempt()
				tr.AddUp("en0", 10)
				tr.AddDown("en0", 5)
				tr.RecordConnSuccess("en0")
				switch i % 4 {
				case 0:
					tr.Success()
				case 1:
					tr.Recovered(time.Millisecond)
				case 2:
					tr.HedgeWin()
				case 3:
					tr.Failure()
				}
			}
		}(g)
	}
	wg.Wait()

	snap := tr.Snapshot()
	wantAttempts := int64(goroutines * perGoroutine)
	if snap.Attempts != wantAttempts {
		t.Fatalf("attempts = %d, want %d", snap.Attempts, wantAttempts)
	}
	wantFailures := wantAttempts / 4
	if snap.Failures != wantFailures {
		t.Fatalf("failures = %d, want %d", snap.Failures, wantFailures)
	}
	en0 := snap.Ifaces["en0"]
	if en0.UpBytes != wantAttempts*10 || en0.DownBytes != wantAttempts*5 {
		t.Fatalf("byte totals lost updates under concurrency: %#v", en0)
	}
}
