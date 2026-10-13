package netcfg

import (
	"errors"
	"slices"
	"testing"

	"github.com/shaun/smartlb-mac/internal/routeassert"
)

func TestInterfaceRankMigrationLeavesPhoneProbesUsableAndPriorityUntouched(t *testing.T) {
	g, routes, _ := guardFixture(t)
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	var plan routeassert.Plan
	g.Ranks = func(p routeassert.Plan) error { plan = p; return nil }
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	if len(*routes) != 0 || g.journal != nil {
		t.Fatal("global split routes could still block bound recovery probes")
	}
	if plan.Fallback != "en0" || !slices.Equal(plan.Failed, []string{"en7"}) || g.Status().Mechanism != "interface_rank" {
		t.Fatal("bad interface was not scoped")
	}
	services, _ := g.List()
	if services[0].Name != "iPhone" {
		t.Fatal("automatic USB tether startup priority changed")
	}
	if e := g.Step(connected(true), "en0"); e != nil {
		t.Fatal(e)
	}
	if g.Status().Active || plan.Fallback != "" {
		t.Fatal("healthy phone could not regain normal routing")
	}
}
func TestMissingPrivilegedHelperPreservesWorkingCompatibilityGuard(t *testing.T) {
	g, routes, _ := guardFixture(t)
	g.Ranks = func(routeassert.Plan) error { return errors.New("helper unavailable") }
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	if len(*routes) != 2 || !g.Status().Active {
		t.Fatal("unavailable helper caused outage")
	}
}
func TestRankGuardAllFailedInterfacesAndBestThirdPath(t *testing.T) {
	g, _, _ := guardFixture(t)
	var plan routeassert.Plan
	g.List = func() ([]Service, error) {
		return []Service{{Name: "phone", Device: "en7"}, {Name: "Wi-Fi", Device: "en0"}, {Name: "LAN", Device: "en8"}, {Name: "Bluetooth", Device: "en9"}}, nil
	}
	g.Ranks = func(p routeassert.Plan) error { plan = p; return nil }
	paths := []RoutePath{{Device: "en7", Unusable: true}, {Device: "en0", Verified: true, Score: 5}, {Device: "en8", Verified: true, Score: 10}, {Device: "en9", Unusable: true}}
	if e := g.Step(paths, "en7"); e != nil {
		t.Fatal(e)
	}
	if plan.Fallback != "en8" || !slices.Equal(plan.Failed, []string{"en7", "en9"}) {
		t.Fatal("real quality or multiple failed paths ignored")
	}
	paths[2].Verified = false
	paths[2].Unusable = true
	if e := g.Step(paths, "en8"); e != nil {
		t.Fatal(e)
	}
	if plan.Fallback != "en0" || !slices.Contains(plan.Failed, "en8") {
		t.Fatal("third path failover waited an extra round")
	}
	g.Tunnel = func() (bool, error) { return true, nil }
	if e := g.Step(paths, "utun4"); e != nil {
		t.Fatal(e)
	}
	if plan.Fallback != "" || g.Status().Active {
		t.Fatal("VPN did not release owned assertions")
	}
}
func TestColdDaemonDoesNotClearExistingBridgeLease(t *testing.T) {
	g, _, _ := guardFixture(t)
	called := false
	g.Ranks = func(routeassert.Plan) error { called = true; return nil }
	paths := connected(false)
	paths[0].Verified = false
	if e := g.Step(paths, "en0"); e != nil {
		t.Fatal(e)
	}
	if called {
		t.Fatal("cold daemon cleared the live migration lease")
	}
}
func TestRankGuardKeepsProvisionalFallbackButReleasesDeadFallback(t *testing.T) {
	g, _, _ := guardFixture(t)
	var plan routeassert.Plan
	g.Ranks = func(p routeassert.Plan) error { plan = p; return nil }
	if e := g.Step(connected(false), "en7"); e != nil {
		t.Fatal(e)
	}
	paths := connected(false)
	paths[0].Verified = false
	if e := g.Step(paths, "en0"); e != nil {
		t.Fatal(e)
	}
	if plan.Fallback != "en0" || slices.Contains(plan.Failed, "en0") {
		t.Fatal("provisional fallback lost its lease or became scoped")
	}
	paths[0].Unusable = true
	if e := g.Step(paths, "en0"); e != nil {
		t.Fatal(e)
	}
	if plan.Fallback != "" {
		t.Fatal("known dead fallback kept priority")
	}
}
