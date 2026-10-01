package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
)

func TestOrderedUniquePrefersPolicyChoice(t *testing.T) {
	wifi := iface.Interface{Name: "en0", Index: 1}
	cell := iface.Interface{Name: "en7", Index: 7}
	got := orderedUnique(cell, []iface.Interface{wifi, cell})
	if len(got) != 2 || got[0].Name != "en7" || got[1].Name != "en0" {
		t.Fatalf("unexpected failover order: %#v", got)
	}
}

func TestOrderedUniqueAddsFreshInterfaceAndDropsInvalid(t *testing.T) {
	stale := iface.Interface{Name: "en0", Index: 1}
	fresh := iface.Interface{Name: "en7", Index: 7}
	got := orderedUnique(stale, []iface.Interface{
		{}, stale, fresh, {Name: "broken", Index: 0}, fresh,
	})
	if len(got) != 2 || got[0].Name != "en0" || got[1].Name != "en7" {
		t.Fatalf("unexpected deduped order: %#v", got)
	}
}

func TestDestinationIsIPv6(t *testing.T) {
	cases := map[string]bool{
		"[2001:db8::1]:443": true,
		"1.1.1.1:443":       false,
		"example.com:443":   false,
	}
	for dst, want := range cases {
		if got := destinationIsIPv6(dst); got != want {
			t.Fatalf("destinationIsIPv6(%q)=%v, want %v", dst, got, want)
		}
	}
}

func TestRaceInterfacesHedgesAStalledPrimary(t *testing.T) {
	s := &Server{
		Engine: policy.NewEngine(probe.NewScoreboard(10 * time.Second)),
		DialInterface: func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
			if ifc.Name == "en0" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			client, peer := net.Pipe()
			_ = peer.Close()
			return client, nil
		},
	}
	started := time.Now()
	conn, used, errs := s.raceInterfaces(context.Background(), "example.com:443", []iface.Interface{
		{Name: "en0", Index: 1}, {Name: "en7", Index: 7},
	})
	if conn == nil || used.Name != "en7" || len(errs) != 0 {
		t.Fatalf("hedge failed: conn=%v used=%#v errs=%v", conn, used, errs)
	}
	_ = conn.Close()
	if elapsed := time.Since(started); elapsed < 50*time.Millisecond || elapsed > 800*time.Millisecond {
		t.Fatalf("unexpected hedge latency: %s", elapsed)
	}
}

func TestRaceInterfacesReturnsAllErrors(t *testing.T) {
	s := &Server{
		Engine: policy.NewEngine(probe.NewScoreboard(time.Second)),
		DialInterface: func(context.Context, string, iface.Interface) (net.Conn, error) {
			return nil, errors.New("down")
		},
	}
	conn, _, errs := s.raceInterfaces(context.Background(), "example.com:443", []iface.Interface{
		{Name: "en0", Index: 1}, {Name: "en7", Index: 7},
	})
	if conn != nil || len(errs) != 2 {
		t.Fatalf("unexpected result: conn=%v errs=%v", conn, errs)
	}
}

func TestCircuitBreakerKeepsHealthyPathAndNeverBlocksAll(t *testing.T) {
	s := &Server{}
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	s.markPathFailure("en0")
	got := s.availableIfaces(ifs)
	if len(got) != 1 || got[0].Name != "en7" {
		t.Fatalf("failed path was not quarantined: %#v", got)
	}
	s.markPathFailure("en7")
	got = s.availableIfaces(ifs)
	if len(got) != 2 {
		t.Fatalf("breaker created a total outage: %#v", got)
	}
	s.markPathSuccess("en0")
	got = s.availableIfaces(ifs)
	if len(got) != 1 || got[0].Name != "en0" {
		t.Fatalf("successful path did not recover: %#v", got)
	}
}

func TestIsPathFailureIgnoresRemoteRefusal(t *testing.T) {
	if isPathFailure(errors.New("connection refused")) {
		t.Fatal("remote refusal must not quarantine an interface")
	}
	if !isPathFailure(syscall.ENETUNREACH) {
		t.Fatal("network unreachable must quarantine an interface")
	}
}

func TestSelectIPv4PreservesSinkholes(t *testing.T) {
	if ip, sinkholed := selectIPv4([]netip.Addr{netip.MustParseAddr("0.0.0.0")}); ip.IsValid() || !sinkholed {
		t.Fatalf("sinkhole lost: ip=%v sinkholed=%v", ip, sinkholed)
	}
	ip, sinkholed := selectIPv4([]netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("1.2.3.4")})
	if !ip.IsValid() || ip.String() != "1.2.3.4" || sinkholed {
		t.Fatalf("valid IPv4 not selected: ip=%v sinkholed=%v", ip, sinkholed)
	}
}
