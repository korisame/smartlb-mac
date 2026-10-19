package main

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestHeartbeatClassificationKeepsSixSecondBoundaryAndInvalidSeparate(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tt := range []struct {
		name string
		body string
		err  error
		want heartbeatState
	}{
		{name: "six seconds is fresh", body: "994\n", want: heartbeatFresh},
		{name: "seven seconds is stale", body: "993", want: heartbeatStale},
		{name: "missing is invalid", err: errors.New("missing"), want: heartbeatInvalid},
		{name: "unreadable is invalid despite bytes", body: "1000", err: errors.New("read failed"), want: heartbeatInvalid},
		{name: "empty is invalid", want: heartbeatInvalid},
		{name: "malformed is invalid", body: "not a timestamp", want: heartbeatInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyHeartbeat([]byte(tt.body), tt.err, now); got != tt.want {
				t.Fatalf("state = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestL1PersistentNumericStalenessNeedsTwoObservedSeconds(t *testing.T) {
	var l1 l1Debounce
	start := time.Unix(1000, 0)
	rechecks := 0
	deadApp := func() bool { rechecks++; return false }
	for _, elapsed := range []time.Duration{0, time.Second, 1999 * time.Millisecond} {
		if got := evaluateSafety(&l1, start.Add(elapsed), heartbeatStale, deadApp, func() bool { return true }); got != "" {
			t.Fatalf("premature shutdown at %v: %s", elapsed, got)
		}
	}
	if rechecks != 0 {
		t.Fatal("final recheck ran before stale confirmation")
	}
	if got := evaluateSafety(&l1, start.Add(2*time.Second), heartbeatStale, deadApp, func() bool { return true }); got != "l1_app_down" {
		t.Fatalf("persistent stale heartbeat did not confirm: %s", got)
	}
	if rechecks != 1 {
		t.Fatalf("final rechecks = %d, want 1", rechecks)
	}
}

func TestL1FreshSampleBetweenStaleSamplesResetsConfirmation(t *testing.T) {
	var l1 l1Debounce
	start := time.Unix(1000, 0)
	for _, sample := range []struct {
		after time.Duration
		state heartbeatState
	}{
		{0, heartbeatStale},
		{time.Second, heartbeatFresh},
		{2 * time.Second, heartbeatStale},
		{3 * time.Second, heartbeatStale},
	} {
		if got := evaluateSafety(&l1, start.Add(sample.after), sample.state, func() bool {
			t.Fatal("isolated old timestamps must not reach the final shutdown recheck")
			return false
		}, func() bool { return true }); got != "" {
			t.Fatalf("shutdown for interrupted stale streak at %v: %s", sample.after, got)
		}
	}
	if !l1.staleSince.Equal(start.Add(2 * time.Second)) {
		t.Fatalf("confirmation did not restart after fresh sample: %v", l1.staleSince)
	}
}

func TestL1RecoveryAtFinalRecheckCancelsSuspicion(t *testing.T) {
	var l1 l1Debounce
	start := time.Unix(1000, 0)
	_ = evaluateSafety(&l1, start, heartbeatStale, func() bool { return false }, func() bool { return true })
	if got := evaluateSafety(&l1, start.Add(2*time.Second), heartbeatStale, func() bool { return true }, func() bool { return true }); got != "" {
		t.Fatalf("fresh final recheck did not cancel shutdown: %s", got)
	}
	if !l1.staleSince.IsZero() {
		t.Fatal("fresh final recheck retained stale suspicion")
	}
	if got := evaluateSafety(&l1, start.Add(3*time.Second), heartbeatStale, func() bool { return false }, func() bool { return true }); got != "" {
		t.Fatalf("new stale sample inherited an old confirmation: %s", got)
	}
}

func TestL1ProxyOffResetRequiresANewConfirmation(t *testing.T) {
	var l1 l1Debounce
	start := time.Unix(1000, 0)
	_ = evaluateSafety(&l1, start, heartbeatStale, func() bool { return false }, func() bool { return true })
	l1.reset() // The production proxy_off branch uses this same reset.
	if got := evaluateSafety(&l1, start.Add(10*time.Second), heartbeatStale, func() bool { return false }, func() bool { return true }); got != "" {
		t.Fatalf("proxy off/on inherited a stale confirmation: %s", got)
	}
}

func TestL1MissingOrInvalidHeartbeatFailsOpenImmediately(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, readErr := range []error{nil, errors.New("missing or unreadable")} {
		t.Run(fmt.Sprint(readErr), func(t *testing.T) {
			var l1 l1Debounce
			state := classifyHeartbeat([]byte("malformed"), readErr, start)
			if got := evaluateSafety(&l1, start, state, func() bool { return false }, func() bool { return true }); got != "l1_app_down" {
				t.Fatalf("invalid heartbeat acquired a grace period: %s", got)
			}
		})
	}
}

func TestL1StaleGraceNeverMasksListenerFailureOrPayloadChecks(t *testing.T) {
	var l1 l1Debounce
	start := time.Unix(1000, 0)
	listenerChecks := 0
	for _, elapsed := range []time.Duration{0, time.Second} {
		if got := evaluateSafety(&l1, start.Add(elapsed), heartbeatStale, func() bool {
			t.Fatal("unconfirmed stale heartbeat reached shutdown recheck")
			return false
		}, func() bool { listenerChecks++; return false }); got != "l2_daemon_down" {
			t.Fatalf("L2 was masked during stale grace: %s", got)
		}
	}
	if listenerChecks != 2 {
		t.Fatalf("listener checks = %d, want 2", listenerChecks)
	}
	l1.reset()
	if got := evaluateSafety(&l1, start, heartbeatStale, func() bool { return false }, func() bool { return true }); got != "" {
		t.Fatalf("healthy listener during grace must continue to L3: %s", got)
	}
}
