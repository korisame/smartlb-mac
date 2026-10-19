package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestDefaultRouteLookupUsesOneSecondChildAndCancelsItOnReturn(t *testing.T) {
	started := time.Now()
	var child context.Context
	got := lookupDefaultRoute(context.Background(), func(ctx context.Context) string {
		child = ctx
		deadline, ok := ctx.Deadline()
		if !ok || deadline.Before(started.Add(900*time.Millisecond)) || deadline.After(started.Add(1100*time.Millisecond)) {
			t.Fatalf("route deadline is not one second: %v (%v)", deadline, ok)
		}
		return "en-fixture"
	})
	if got != "en-fixture" || child.Err() != context.Canceled {
		t.Fatalf("result=%q, child state=%v", got, child.Err())
	}
}

func TestDefaultRouteLookupInheritsShorterParentDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	got := lookupDefaultRoute(ctx, func(child context.Context) string {
		<-child.Done()
		return ""
	})
	if got != "" || time.Since(started) > time.Second {
		t.Fatal("route lookup ignored the shorter parent lifetime")
	}
}

func TestNativeEvidenceRequiresFreshAuthenticatedAdmission(t *testing.T) {
	p := routePaths(snapshot{Ifaces: []link{{Name: "wifi", Health: "active", ProofAge: 1000, IPv4Health: "active", IPv4ProofAge: 1000}, {Name: "phone", Health: "active", ProofAge: 0, IPv4Health: "active", IPv4ProofAge: 21000}, {Name: "probing", Health: "probing", ProofAge: 0, IPv4Health: "probing", IPv4ProofAge: -1}, {Name: "bad", Health: "quarantined", ProofAge: 0, Quarantined: true, IPv4Health: "quarantined", IPv4ProofAge: 0}}})
	if !p[0].Verified || p[0].Unusable {
		t.Fatal("fresh admitted link rejected")
	}
	if p[1].Verified || !p[1].Unusable {
		t.Fatal("stale proof admitted")
	}
	if p[2].Verified || p[2].Unusable {
		t.Fatal("provisional link treated as confirmed dead")
	}
	if p[3].Verified || !p[3].Unusable {
		t.Fatal("quarantine admitted")
	}
}

func TestNativePathAtCapIsNotVerifiedOrSelectedAsFallback(t *testing.T) {
	p := routePaths(snapshot{Ifaces: []link{{Name: "phone", IPv4Health: "active", IPv4ProofAge: 0, UsedBytes: 1024, CapBytes: 1024}}})
	if p[0].Verified || !p[0].Unusable {
		t.Fatal("exhausted data cap admitted into native route protection")
	}
}

func TestSlowResolverMaintenanceCannotBlockLeaseRefreshOrOverlap(t *testing.T) {
	m := resolverMaintenance{}
	blocked := make(chan struct{})
	started := make(chan struct{}, 2)
	var calls atomic.Int32
	work := func() { calls.Add(1); started <- struct{}{}; <-blocked }
	now := time.Now()
	m.tick(now, work)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not start")
	}
	// Even after its next deadline, an unfinished job is neither joined nor duplicated.
	returned := make(chan struct{})
	go func() { m.tick(now.Add(time.Minute), work); close(returned) }()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("route loop blocked on DNS maintenance")
	}
	if calls.Load() != 1 {
		t.Fatal("overlapping resolver writers")
	}
	close(blocked)
	select {
	case <-m.done:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not finish")
	}
	m.tick(now.Add(time.Minute), func() { calls.Add(1); started <- struct{}{} })
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not resume")
	}
}
