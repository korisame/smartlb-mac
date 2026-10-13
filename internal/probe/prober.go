package probe

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

type Target struct {
	Name       string
	Addr       string
	ServerName string // authenticated HTTPS reachability, empty for TCP-only targets
	Path       string
	Body       string // exact expected GET payload; empty is never Internet proof
}

var DefaultTargets = []Target{
	{Name: "cloudflare", Addr: "1.1.1.1:443", ServerName: "cloudflare-dns.com"},
	{Name: "google", Addr: "8.8.8.8:443", ServerName: "dns.google"},
	{Name: "quad9", Addr: "9.9.9.9:443", ServerName: "dns.quad9.net"},
}

type Prober struct {
	proofMu         sync.Mutex
	proofs          map[string]internetProof
	Paths           *Paths
	OnRound         func(iface.Interface, int, int)
	Wake            chan struct{}
	Board           *Scoreboard
	Interval        time.Duration
	Timeout         time.Duration
	Targets         []Target
	InternetTargets []Target
	CheckInternet   func(context.Context, iface.Interface, Target) error // controlled TLS fixtures
	OnInternetCheck func(iface.Interface, Target, error, time.Duration)
	ProbeOne        func(context.Context, iface.Interface, Target) Sample // optional controlled probe
}

func New(board *Scoreboard) *Prober {
	return &Prober{
		Board:           board,
		Interval:        time.Second,
		Timeout:         2 * time.Second,
		Targets:         DefaultTargets,
		InternetTargets: DefaultInternetTargets,
		Wake:            make(chan struct{}, 1),
	}
}

// Each interface has its own in-flight round. A blackholed tether must not
// hold up Wi-Fi sampling or delay discovery wakes for newly attached links.
func (p *Prober) Run(ctx context.Context, ifaces func() []iface.Interface) {
	ticker := time.NewTicker(p.Interval)
	defer ticker.Stop()
	type key struct {
		name  string
		epoch uint64
	}
	inflight := make(map[key]bool)
	done := make(chan key)
	var wg sync.WaitGroup
	defer wg.Wait()
	schedule := func() {
		for _, i := range ifaces() {
			k := key{i.Name, i.Epoch}
			if inflight[k] {
				continue
			}
			inflight[k] = true
			wg.Add(1)
			go func(i iface.Interface, k key) {
				defer wg.Done()
				p.tick(ctx, []iface.Interface{i})
				select {
				case done <- k:
				case <-ctx.Done():
				}
			}(i, k)
		}
	}
	schedule()
	for {
		select {
		case <-ctx.Done():
			return
		case k := <-done:
			delete(inflight, k)
		case <-ticker.C:
			schedule()
		case <-p.Wake:
			schedule()
		}
	}
}

func (p *Prober) tick(ctx context.Context, ifs []iface.Interface) {
	var wg sync.WaitGroup
	for _, ifc := range ifs {
		wg.Add(1)
		go func(ifc iface.Interface) {
			defer wg.Done()
			if len(p.Targets) == 0 {
				return
			}
			ok, total := 0, len(p.Targets)
			var best time.Duration
			fresh := true
			if p.usesInternetProof() {
				// Link, DNS and a fast TCP accept are not production evidence.
				// The complete HTTPS transfer also supplies real data latency.
				var reachable bool
				reachable, fresh = p.internetProof(ctx, ifc)
				total = 1
				if reachable {
					ok = 1
					best = p.proofLatency(ifc)
				}
			} else {
				results := make(chan Sample, len(p.Targets))
				for _, target := range p.Targets {
					go func(t Target) {
						if p.ProbeOne != nil {
							results <- p.ProbeOne(ctx, ifc, t)
						} else {
							results <- p.probeOne(ctx, ifc, t)
						}
					}(target)
				}
				for range p.Targets {
					r := <-results
					if r.OK {
						ok++
						if best == 0 || r.RTT < best {
							best = r.RTT
						}
					}
				}
			}
			if ctx.Err() != nil {
				return
			}
			p.Paths.With(ifc, func() {
				// Loss measures failed reachability rounds, not failed endpoints.
				// One responding destination proves the interface still routes.
				p.Board.Add(ifc.Name, Sample{When: time.Now(), RTT: best, OK: ok > 0})
				// Cached success keeps an admitted link usable, but cannot
				// manufacture independent admission/recovery evidence.
				if p.OnRound != nil && (fresh || ok == 0) {
					p.OnRound(ifc, ok, total)
				}
			})
		}(ifc)
	}
	wg.Wait()
}

func (p *Prober) probeOne(ctx context.Context, ifc iface.Interface, t Target) Sample {
	dialer := &net.Dialer{
		Timeout: p.Timeout,
		Control: iface.BindControl(ifc.Index),
	}
	cctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	start := time.Now()
	conn, err := dialer.DialContext(cctx, "tcp4", t.Addr)
	rtt := time.Since(start)
	sample := Sample{When: time.Now(), RTT: rtt, OK: err == nil}
	if conn != nil {
		_ = conn.Close()
	}
	return sample
}
