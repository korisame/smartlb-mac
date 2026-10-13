package main

import (
	"context"
	"testing"
	"time"
)

func TestL3DoesNotBlockSafetyChecksAndCanBeCancelled(t *testing.T) {
	started := make(chan struct{})
	check := startL3Check(42, func(ctx context.Context, _ uint64) outageObservation {
		close(started)
		<-ctx.Done()
		return outageObservation{}
	})
	defer check.cancel()
	<-started
	// Each main-loop safety tick can poll immediately while Internet stalls.
	before := time.Now()
	for range 20 {
		if _, ready := check.poll(); ready {
			t.Fatal("blocked probe completed")
		}
	}
	if time.Since(before) > 100*time.Millisecond {
		t.Fatal("slow L3 blocked safety polling")
	}
	check.cancel()
	select {
	case observed := <-check.result:
		if !observed.cancelled || observed.generation != 42 {
			t.Fatalf("cancelled probe: %+v", observed)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled probe remained running")
	}
}

func TestL3KeepsTheGenerationCapturedBeforeTheProbe(t *testing.T) {
	check := startL3Check(42, func(context.Context, uint64) outageObservation {
		return outageObservation{generation: 99, viaProxy: true}
	})
	defer check.cancel()
	select {
	case observed := <-check.result:
		if observed.generation != 42 || !observed.viaProxy || observed.cancelled {
			t.Fatalf("probe state lost: %+v", observed)
		}
	case <-time.After(time.Second):
		t.Fatal("probe did not complete")
	}
}
