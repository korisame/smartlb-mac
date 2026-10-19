// Native macOS integration for the Rust engine. No sockets, health probes,
// scheduling or budget accounting live here; existing route lease ownership
// remains in internal/netcfg and the privileged expiring-rank helper.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/netcfg"
	"github.com/shaun/smartlb-mac/internal/proxyctl"
)

type link struct {
	Name         string  `json:"name"`
	Health       string  `json:"health"`
	Score        float64 `json:"score"`
	ProofAge     int64   `json:"proof_age_ms"`
	IPv4ProofAge int64   `json:"ipv4_proof_age_ms"`
	IPv4Health   string  `json:"ipv4_health"`
	Cellular     bool    `json:"cellular"`
	Quarantined  bool    `json:"quarantined"`
	BulkEligible bool    `json:"bulk_eligible"`
	UsedBytes    uint64  `json:"used_bytes"`
	CapBytes     uint64  `json:"cap_bytes"`
}
type snapshot struct {
	Engine string `json:"engine"`
	PID    int    `json:"pid"`
	Ifaces []link `json:"ifaces"`
}

func routePaths(s snapshot) []netcfg.RoutePath {
	paths := make([]netcfg.RoutePath, 0, len(s.Ifaces))
	for _, l := range s.Ifaces {
		overQuota := l.CapBytes > 0 && l.UsedBytes >= l.CapBytes
		verified := l.IPv4Health == "active" && l.IPv4ProofAge >= 0 && l.IPv4ProofAge <= 15000 && !l.Quarantined && !overQuota
		unusable := overQuota || l.Quarantined || l.IPv4Health == "quarantined" || l.IPv4Health == "down" || l.IPv4Health == "unavailable" || l.IPv4ProofAge > 20000
		paths = append(paths, netcfg.RoutePath{Device: l.Name, Score: l.Score, Tether: l.Cellular, Verified: verified, Unusable: unusable})
	}
	return paths
}

func main() {
	endpoint := flag.String("status", "http://127.0.0.1:8473/status", "Rust status URL")
	home, _ := os.UserHomeDir()
	dir := flag.String("config-dir", filepath.Join(home, ".config", "smartlb"), "state directory")
	parent := flag.Int("parent-pid", 0, "owning Rust PID")
	apply := flag.Bool("apply", false, "apply native route protection (otherwise read-only)")
	flag.Parse()
	if err := run(*endpoint, *dir, *parent, *apply); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(endpoint, dir string, parent int, apply bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	release, err := proxyctl.AcquireSingleton(dir, "native-route-supervisor")
	if err != nil {
		return err
	}
	defer release()
	client := &http.Client{Timeout: 1500 * time.Millisecond, Transport: &http.Transport{Proxy: nil}}
	var guard *netcfg.RouteGuard
	if apply {
		guard, err = netcfg.NewRouteGuard(filepath.Join(dir, "route-bypass.json"))
		if err != nil {
			return err
		}
		defer guard.Close()
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	dnsMaintenance := resolverMaintenance{}
	publish := func(st netcfg.RouteGuardStatus) {
		value := struct {
			netcfg.RouteGuardStatus
			Observed int64 `json:"observed_unix"`
		}{st, time.Now().Unix()}
		data, _ := json.Marshal(value)
		tmp := filepath.Join(dir, ".native-route-status.tmp")
		if os.WriteFile(tmp, data, 0600) == nil {
			_ = os.Rename(tmp, filepath.Join(dir, "native-route-status.json"))
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if parent > 0 && syscall.Kill(parent, 0) != nil {
			return nil
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		response, e := client.Do(req)
		var s snapshot
		if e == nil {
			e = json.NewDecoder(response.Body).Decode(&s)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusOK {
				e = fmt.Errorf("Rust API HTTP %d", response.StatusCode)
			}
		}
		if e != nil || s.Engine != "rust" || (parent > 0 && s.PID != parent) {
			if guard != nil {
				_ = guard.Close()
			}
			publish(netcfg.RouteGuardStatus{Enabled: apply, Reason: "engine_unavailable"})
			continue
		}
		if guard == nil {
			publish(netcfg.RouteGuardStatus{Reason: "read_only"})
			continue
		}
		// Resolver tools may be slow. They must never delay the expiring route
		// lease heartbeat or the next fresh engine snapshot. At most one runs.
		dnsMaintenance.tick(time.Now(), func() { _, _ = netcfg.EnsureTetherResolvers() })
		native := lookupDefaultRoute(ctx, netcfg.DefaultRouteIfaceContext)
		if e = guard.Step(routePaths(s), native); e != nil {
			fmt.Fprintln(os.Stderr, "native route:", e)
		}
		publish(guard.Status())
	}
}

func lookupDefaultRoute(ctx context.Context, lookup func(context.Context) string) string {
	routeCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return lookup(routeCtx)
}

type resolverMaintenance struct {
	next time.Time
	done <-chan struct{}
}

func (m *resolverMaintenance) tick(now time.Time, work func()) {
	if m.done != nil {
		select {
		case <-m.done:
			m.done = nil
		default:
			return
		}
	}
	if now.Before(m.next) {
		return
	}
	done := make(chan struct{})
	m.done = done
	m.next = now.Add(30 * time.Second)
	go func() {
		defer close(done)
		work()
	}()
}
