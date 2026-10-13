package netcfg

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func guardFixture(t *testing.T) (*RouteGuard, *[]IPv4Route, *[][]IPv4Route) {
	t.Helper()
	g, e := NewRouteGuard(filepath.Join(t.TempDir(), "route.json"))
	if e != nil {
		t.Fatal(e)
	}
	var routes []IPv4Route
	var applied [][]IPv4Route
	g.List = func() ([]Service, error) { return ParseOrder(sampleOrder), nil }
	g.Read = func(string) ([]IPv4Route, error) { return slices.Clone(routes), nil }
	g.Apply = func(_ string, next []IPv4Route) error {
		routes = slices.Clone(next)
		applied = append(applied, slices.Clone(next))
		return nil
	}
	g.Gateway = func(string) (string, error) { return "10.0.0.1", nil }
	g.Tunnel = func() (bool, error) { return false, nil }
	g.Ranks = nil
	return g, &routes, &applied
}
func connected(healthy bool) []RoutePath {
	return []RoutePath{{Device: "en0", Verified: true}, {Device: "en7", Tether: true, Verified: healthy}}
}
func attachAdapters(dst, src *RouteGuard) {
	dst.List = src.List
	dst.Read = src.Read
	dst.Apply = src.Apply
	dst.Gateway = src.Gateway
	dst.Tunnel = src.Tunnel
	dst.Ranks = src.Ranks
}
func TestNativeBypassPreservesIPhonePriorityAndUserRoutes(t *testing.T) {
	g, routes, applied := guardFixture(t)
	user := IPv4Route{"10.20.0.0", "255.255.0.0", "10.0.0.2"}
	*routes = []IPv4Route{user}
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	services, e := g.List()
	if e != nil {
		t.Fatal(e)
	}
	if services[0].Name != "iPhone" {
		t.Fatal("USB auto-start priority changed")
	}
	if !slices.Equal(*routes, append([]IPv4Route{user}, bypassRoutes("10.0.0.1")...)) || !g.Status().Active {
		t.Fatal("native traffic lacks Wi-Fi bypass")
	}
	for range 5 {
		if e := g.Step(connected(false), "en0"); e != nil {
			t.Fatal(e)
		}
	}
	if len(*applied) != 1 {
		t.Fatal("repeated mutation")
	}
	if e := g.Step(connected(true), "en0"); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(*routes, []IPv4Route{user}) || g.Status().Active {
		t.Fatal("working SIM failed to regain native route")
	}
}
func TestBypassRemovedOnUnplugWiFiLossVPNAndShutdown(t *testing.T) {
	for _, mode := range []string{"unplug", "WiFi lost", "WiFi unverified", "VPN", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			g, routes, _ := guardFixture(t)
			if e := g.Step(connected(false), "en7"); e != nil {
				t.Fatal(e)
			}
			paths, native := connected(false), "en0"
			switch mode {
			case "unplug":
				paths = paths[:1]
			case "WiFi lost":
				paths = paths[1:]
			case "WiFi unverified":
				paths[0].Verified = false
				paths[0].Unusable = true
			case "VPN":
				g.Tunnel = func() (bool, error) { return true, nil }
			}
			var e error
			if mode == "shutdown" {
				e = g.Close()
			} else {
				e = g.Step(paths, native)
			}
			if e != nil {
				t.Fatal(e)
			}
			if len(*routes) != 0 {
				t.Fatal("stale native bypass")
			}
			if _, e = os.Stat(g.path); !os.IsNotExist(e) {
				t.Fatal("stale journal")
			}
		})
	}
}
func TestNoBypassWithoutVerifiedAlternativeOrWithHealthyPhone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		paths []RoutePath
		route string
	}{
		{"captive WiFi", []RoutePath{{Device: "en0"}, {Device: "en7", Tether: true}}, "en7"},
		{"healthy SIM", connected(true), "en7"}, {"VPN", connected(false), "utun4"},
		{"already WiFi", connected(false), "en0"}, {"no phone", connected(false)[:1], "en0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _, applied := guardFixture(t)
			if e := g.Step(tc.paths, tc.route); e != nil {
				t.Fatal(e)
			}
			if len(*applied) != 0 {
				t.Fatal("unnecessary native mutation")
			}
		})
	}
}
func TestBypassJournalSurvivesRestartAndRetriesPreparedWrites(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "applied", true: "prepared"}[failed], func(t *testing.T) {
			g, routes, _ := guardFixture(t)
			apply := g.Apply
			if failed {
				g.Apply = func(string, []IPv4Route) error { return errors.New("permission temporarily unavailable") }
			}
			e := g.Step(connected(false), "en7")
			if failed && e == nil {
				t.Fatal("helper failure hidden")
			}
			if !failed && e != nil {
				t.Fatal(e)
			}
			g.Apply = apply
			next, e := NewRouteGuard(g.path)
			if e != nil {
				t.Fatal(e)
			}
			attachAdapters(next, g)
			if e = next.Step(connected(false), "en7"); e != nil {
				t.Fatal(e)
			}
			if !next.Status().Active {
				t.Fatal("restart lost protection")
			}
			if e = next.Step(connected(true), "en0"); e != nil {
				t.Fatal(e)
			}
			if len(*routes) != 0 {
				t.Fatal("restart lost cleanup")
			}
		})
	}
}
func TestConcurrentUserRoutesArePreservedAndBypassNotReapplied(t *testing.T) {
	g, routes, applied := guardFixture(t)
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	user := IPv4Route{"10.30.0.0", "255.255.0.0", "10.0.0.3"}
	*routes = append(*routes, user)
	if e := g.Step(connected(false), "en0"); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(*routes, []IPv4Route{user}) || g.Status().Reason != "user_routes_changed" {
		t.Fatal("user route overwritten")
	}
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	if len(*applied) != 2 {
		t.Fatal("user override ignored")
	}
	if e := g.Step(connected(false)[:1], "en0"); e != nil {
		t.Fatal(e)
	}
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	if !g.Status().Active {
		t.Fatal("next hotplug stayed suppressed")
	}
}
func TestCleanupFailureRetainsJournalAndRetries(t *testing.T) {
	g, routes, _ := guardFixture(t)
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	apply := g.Apply
	g.Apply = func(string, []IPv4Route) error { return errors.New("temporary failure") }
	if e := g.Step(connected(true), "en0"); e == nil {
		t.Fatal("restore failure hidden")
	}
	if g.journal == nil {
		t.Fatal("cleanup ownership lost")
	}
	g.Apply = apply
	if e := g.Step(connected(true), "en0"); e != nil {
		t.Fatal(e)
	}
	if len(*routes) != 0 {
		t.Fatal("cleanup not retried")
	}
}
func TestGatewayChangeUpdatesOwnedRoutesAndPreservesOriginal(t *testing.T) {
	g, routes, _ := guardFixture(t)
	user := IPv4Route{"10.20.0.0", "255.255.0.0", "10.0.0.2"}
	*routes = []IPv4Route{user}
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	g.Gateway = func(string) (string, error) { return "10.1.0.1", nil }
	if e := g.Step(connected(false), "en0"); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(*routes, append([]IPv4Route{user}, bypassRoutes("10.1.0.1")...)) {
		t.Fatal("stale DHCP gateway")
	}
	if e := g.Close(); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(*routes, []IPv4Route{user}) {
		t.Fatal("original routes lost")
	}
}
func TestUnpersistedWriteAndFailedJournalNeverClaimProtection(t *testing.T) {
	g, _, applied := guardFixture(t)
	g.Apply = func(string, []IPv4Route) error { return nil }
	if e := g.Step(connected(false), "en7"); e == nil || g.Status().Active {
		t.Fatal("unpersisted helper reported success")
	}
	g, _, applied = guardFixture(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if e := os.WriteFile(blocker, []byte("file"), 0600); e != nil {
		t.Fatal(e)
	}
	g.path = filepath.Join(blocker, "route.json")
	if e := g.Step(connected(false), "en7"); e == nil || len(*applied) != 0 {
		t.Fatal("mutation without journal")
	}
}
func TestExistingDefaultRouteConflictIsUntouched(t *testing.T) {
	g, routes, applied := guardFixture(t)
	*routes = bypassRoutes("10.0.0.55")
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	if len(*applied) != 0 || g.Status().Reason != "existing_route_conflict" {
		t.Fatal("existing user policy overwritten")
	}
}
func TestParseRoutesAndDefaultTunnel(t *testing.T) {
	for _, out := range []string{"There are no additional IPv4 routes on Wi-Fi.\n", "0.0.0.0 128.0.0.0 10.0.0.1\n128.0.0.0 128.0.0.0 10.0.0.1\n"} {
		if _, e := parseRoutes(out); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := parseRoutes("invalid output"); e == nil {
		t.Fatal("invalid output accepted")
	}
	for _, tc := range []struct {
		out string
		vpn bool
	}{
		{"default link#24 UCSIg utun4", false}, {"default 10.0.0.1 UGScg en0", false},
		{"default link#24 UGScg utun4", true}, {"0/1 link#24 UGSc utun4", true}, {"128.0/1 link#24 UGSc utun4", true},
		{"100.64/10 link#24 UGSc utun4", false},
	} {
		if hasDefaultTunnel(tc.out) != tc.vpn {
			t.Fatalf("VPN detection: %s", tc.out)
		}
	}
}
func TestStatusDoesNotRaceConcurrentSteps(t *testing.T) {
	g, _, _ := guardFixture(t)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 100 {
			_ = g.Step(connected(false), "en7")
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			_ = g.Status()
		}
	}()
	wg.Wait()
}

// Restart/roam clears samples. Previously verified routes must not be torn
// down just because the first fresh independent admission rounds are pending.
func TestColdRestartKeepsOwnedBypassUntilEvidenceArrives(t *testing.T) {
	g, routes, applied := guardFixture(t)
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	next, e := NewRouteGuard(g.path)
	if e != nil {
		t.Fatal(e)
	}
	attachAdapters(next, g)
	cold := connected(false)
	cold[0].Verified = false
	if e = next.Step(cold, "en0"); e != nil {
		t.Fatal(e)
	}
	if !next.Status().Active || len(*routes) != 2 || len(*applied) != 1 {
		t.Fatal("restart dismantled verified bypass without failure evidence")
	}
	cold[0].Unusable = true
	if e = next.Step(cold, "en0"); e != nil {
		t.Fatal(e)
	}
	if len(*routes) != 0 {
		t.Fatal("failed fallback remained routed")
	}
}

// Every managed physical type can be the failed default or verified replacement.
// The adapter records actual configuration operations without changing this Mac.
func genericGuardFixture(t *testing.T) (*RouteGuard, map[string][]IPv4Route, []Service) {
	t.Helper()
	g, e := NewRouteGuard(filepath.Join(t.TempDir(), "route.json"))
	if e != nil {
		t.Fatal(e)
	}
	services := []Service{{Name: "iPhone", Device: "en7", Port: "USB iPhone"}, {Name: "Wi-Fi", Device: "en0", Port: "Wi-Fi"}, {Name: "LAN", Device: "en8", Port: "USB Ethernet"}, {Name: "Bluetooth PAN", Device: "en9", Port: "Bluetooth PAN"}, {Name: "Future WAN", Device: "en12", Port: "New Hardware"}}
	routes := map[string][]IPv4Route{}
	g.List = func() ([]Service, error) { return slices.Clone(services), nil }
	g.Read = func(service string) ([]IPv4Route, error) { return slices.Clone(routes[service]), nil }
	g.Apply = func(service string, desired []IPv4Route) error { routes[service] = slices.Clone(desired); return nil }
	g.Gateway = func(string) (string, error) { return "10.0.0.1", nil }
	g.Tunnel = func() (bool, error) { return false, nil }
	// Legacy route fixtures must never call the installed privileged rank helper.
	g.Ranks = nil
	return g, routes, services
}
func TestEveryInterfaceTypeCanFailOrProtectNativeTraffic(t *testing.T) {
	_, _, types := genericGuardFixture(t)
	for _, bad := range types {
		for _, good := range types {
			if bad.Device == good.Device {
				continue
			}
			t.Run(bad.Name+" to "+good.Name, func(t *testing.T) {
				g, routes, services := genericGuardFixture(t)
				before := slices.Clone(services)
				paths := []RoutePath{{Device: bad.Device, Tether: bad.Tether(), Unusable: true, Score: 1000}, {Device: good.Device, Tether: good.Tether(), Verified: true, Score: 0.01}}
				if e := g.Step(paths, bad.Device); e != nil {
					t.Fatal(e)
				}
				if s := g.Status(); !s.Active || s.FallbackIface != good.Device || s.FailedIface != bad.Device {
					t.Fatalf("missing generic failover: %+v", s)
				}
				if !slices.Equal(routes[good.Name], bypassRoutes("10.0.0.1")) {
					t.Fatal("verified service lacks native routes")
				}
				after, _ := g.List()
				if !slices.Equal(before, after) {
					t.Fatal("network priority changed")
				}
				paths[0].Verified = true
				paths[0].Unusable = false
				if e := g.Step(paths, good.Device); e != nil {
					t.Fatal(e)
				}
				if len(routes[good.Name]) != 0 || g.Status().Active {
					t.Fatal("recovered original route not restored")
				}
			})
		}
	}
}
func TestNativeFallbackUsesRealQualityInsteadOfServiceOrder(t *testing.T) {
	g, _, _ := genericGuardFixture(t)
	paths := []RoutePath{{Device: "en0", Unusable: true}, {Device: "en7", Tether: true, Verified: true, Score: .001}, {Device: "en8", Verified: true, Score: .02}, {Device: "en9", Tether: true, Verified: true, Score: .003}, {Device: "en12", Unusable: true, Score: 1000}}
	if e := g.Step(paths, "en0"); e != nil {
		t.Fatal(e)
	}
	if g.Status().FallbackIface != "en8" {
		t.Fatal("priority or fake score defeated actual verified quality")
	}
}
func TestThirdVerifiedPathReplacesFailedFallbackInSameStep(t *testing.T) {
	g, routes, _ := genericGuardFixture(t)
	paths := []RoutePath{{Device: "en0", Unusable: true}, {Device: "en7", Tether: true, Verified: true, Score: .02}, {Device: "en8", Verified: true, Score: .01}}
	if e := g.Step(paths, "en0"); e != nil {
		t.Fatal(e)
	}
	paths[1].Verified = false
	paths[1].Unusable = true
	if e := g.Step(paths, "en7"); e != nil {
		t.Fatal(e)
	}
	if s := g.Status(); !s.Active || s.FallbackIface != "en8" || s.FailedIface != "en0" {
		t.Fatalf("third path was not activated immediately: %+v", s)
	}
	if len(routes["iPhone"]) != 0 || len(routes["LAN"]) != 2 {
		t.Fatal("previous ownership was not transferred")
	}
}
func TestMissingGatewayOnBestPathTriesAnotherVerifiedInterface(t *testing.T) {
	g, _, _ := genericGuardFixture(t)
	gateway := g.Gateway
	g.Gateway = func(device string) (string, error) {
		if device == "en8" {
			return "", errors.New("DHCP gateway gone")
		}
		return gateway(device)
	}
	if e := g.Step([]RoutePath{{Device: "en0", Unusable: true}, {Device: "en8", Verified: true, Score: .02}, {Device: "en9", Verified: true, Score: .01}}, "en0"); e != nil {
		t.Fatal(e)
	}
	if g.Status().FallbackIface != "en9" {
		t.Fatal("failed helper on first alternative prevented working Bluetooth fallback")
	}
}
func TestVersionTwoJournalMigratesWithoutLosingOwnedRoutes(t *testing.T) {
	g, routes, _ := genericGuardFixture(t)
	paths := []RoutePath{{Device: "en7", Tether: true, Unusable: true}, {Device: "en0", Verified: true}}
	if e := g.Step(paths, "en7"); e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	var j map[string]any
	if e = json.Unmarshal(data, &j); e != nil {
		t.Fatal(e)
	}
	j["version"] = 2
	j["phone"] = j["failed_iface"]
	delete(j, "failed_iface")
	data, e = json.Marshal(j)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(g.path, data, 0600); e != nil {
		t.Fatal(e)
	}
	next, e := NewRouteGuard(g.path)
	if e != nil {
		t.Fatal(e)
	}
	attachAdapters(next, g)
	if e = next.Step(paths, "en0"); e != nil {
		t.Fatal(e)
	}
	if !next.Status().Active || next.Status().FailedIface != "en7" {
		t.Fatal("migration lost failed path identity")
	}
	if e = next.Close(); e != nil {
		t.Fatal(e)
	}
	if len(routes["Wi-Fi"]) != 0 {
		t.Fatal("migration lost cleanup")
	}
}

func TestLostScopedGatewayReplacesEvenCachedHealthyFallback(t *testing.T) {
	g, routes, _ := genericGuardFixture(t)
	paths := []RoutePath{{Device: "en0", Unusable: true}, {Device: "en7", Verified: true, Score: .02}, {Device: "en8", Verified: true, Score: .01}}
	if e := g.Step(paths, "en0"); e != nil {
		t.Fatal(e)
	}
	gateway := g.Gateway
	g.Gateway = func(device string) (string, error) {
		if device == "en7" {
			return "", errors.New("scoped default disappeared")
		}
		return gateway(device)
	}
	if e := g.Step(paths, "en7"); e != nil {
		t.Fatal(e)
	}
	if !g.Status().Active || g.Status().FallbackIface != "en8" || len(routes["iPhone"]) != 0 {
		t.Fatal("cached healthy state masked local gateway failure")
	}
}
