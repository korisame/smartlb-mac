package probe

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func TestEndpointFailureDoesNotBecomeInterfaceLoss(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	b := NewScoreboard(time.Minute)
	p := New(b)
	p.Timeout = 100 * time.Millisecond
	p.Targets = []Target{{Addr: ln.Addr().String()}, {Addr: "127.0.0.1:0"}, {Addr: "127.0.0.1:0"}}
	called := false
	p.OnRound = func(_ iface.Interface, ok, total int) {
		called = true
		if ok != 1 || total != 3 {
			t.Errorf("unexpected round: %d/%d", ok, total)
		}
	}
	p.tick(context.Background(), []iface.Interface{{Name: "loopback"}})
	if s := b.Stats("loopback"); !called || s.Count != 1 || s.Loss != 0 {
		t.Fatalf("endpoint failures poisoned interface: %+v", s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.tick(ctx, []iface.Interface{{Name: "loopback"}})
	if b.Stats("loopback").Count != 1 {
		t.Fatal("shutdown added failed measurement")
	}
}

func TestBlockedTetherDoesNotDelayHealthyProbeRounds(t *testing.T) {
	p := New(NewScoreboard(time.Minute))
	p.Interval = 20 * time.Millisecond
	p.Targets = []Target{{Name: "controlled"}}
	wifiRounds := make(chan struct{}, 20)
	phoneStarted := make(chan struct{}, 20)
	p.ProbeOne = func(ctx context.Context, i iface.Interface, _ Target) Sample {
		if i.Name == "phone" {
			phoneStarted <- struct{}{}
			<-ctx.Done()
			return Sample{When: time.Now()}
		}
		return Sample{When: time.Now(), OK: true, RTT: time.Millisecond}
	}
	p.OnRound = func(i iface.Interface, _, _ int) {
		if i.Name == "wifi" {
			wifiRounds <- struct{}{}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Run(ctx, func() []iface.Interface { return []iface.Interface{{Name: "phone"}, {Name: "wifi"}} })
	}()
	defer func() { cancel(); <-done }()
	for range 5 {
		select {
		case <-wifiRounds:
		case <-time.After(time.Second):
			t.Fatal("dead tether stalled Wi-Fi monitoring")
		}
	}
	if len(phoneStarted) != 1 {
		t.Fatalf("overlapping blocked rounds: %d", len(phoneStarted))
	}
}
