package netcfg

import (
	"fmt"
	"math"
	"slices"

	"github.com/shaun/smartlb-mac/internal/routeassert"
)

// stepRanks switches to temporary macOS interface ranks only after the helper
// acknowledges them. Legacy split routes remain the compatibility fallback if
// the root helper is unavailable; old owned routes are removed after admission.
func (g *RouteGuard) stepRanks(paths []RoutePath, native string) (bool, error) {
	if g.Ranks == nil {
		return false, nil
	}
	services, err := g.List()
	if err != nil {
		return false, nil
	}
	byDevice := map[string]RoutePath{}
	for _, p := range paths {
		byDevice[p.Device] = p
	}
	var failed []string
	var candidates []Service
	for _, s := range services {
		p, exists := byDevice[s.Device]
		if s.Disabled || !exists || isTunnel(s.Device) {
			continue
		}
		if p.Verified && !p.Unusable {
			candidates = append(candidates, s)
		} else {
			failed = append(failed, s.Device)
		}
	}
	score := func(d string) float64 {
		n := byDevice[d].Score
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
			return 0
		}
		return n
	}
	slices.SortStableFunc(candidates, func(a, b Service) int {
		if score(a.Device) > score(b.Device) {
			return -1
		}
		if score(a.Device) < score(b.Device) {
			return 1
		}
		return 0
	})
	tunnel, err := g.Tunnel()
	if err != nil {
		return false, nil
	}
	p := routeassert.Plan{}
	if !tunnel && !isTunnel(native) && len(failed) > 0 {
		for _, s := range candidates {
			if _, err = g.Gateway(s.Device); err == nil {
				p.Fallback = s.Device
				break
			}
		}
		if p.Fallback != "" {
			p.Failed = failed
		} else if g.rankActive {
			// During cold/provisional rounds retain the lease if its fallback
			// has no fresh negative evidence. Never keep a known dead fallback.
			st := g.Status()
			fallback, present := byDevice[st.FallbackIface]
			if present && !fallback.Unusable {
				if _, err = g.Gateway(fallback.Device); err == nil {
					p.Fallback = fallback.Device
					p.Failed = slices.DeleteFunc(slices.Clone(failed), func(dev string) bool { return dev == fallback.Device })
					if len(p.Failed) == 0 {
						p = routeassert.Plan{}
					}
				}
			}
		}
	}
	// Cold startup must not clear another live client's bridge lease before
	// this daemon has a fresh verified alternative of its own.
	if p.Fallback == "" && len(failed) > 0 && !tunnel && !isTunnel(native) && !g.rankActive {
		return false, nil
	}
	if err = g.Ranks(p); err != nil {
		// Compatibility routes protect native traffic if the helper goes away.
		g.rankActive = false
		return false, nil
	}
	st := RouteGuardStatus{Enabled: true, NativeIface: native, Reason: "idle", Mechanism: "interface_rank"}
	if p.Fallback != "" {
		st.Active = true
		st.FallbackIface = p.Fallback
		st.FailedIface = p.Failed[0]
		st.Reason = "protected"
	}
	if tunnel || isTunnel(native) {
		st.Reason = "vpn_active"
	}
	if err = g.release(); err != nil {
		st.Error = fmt.Sprintf("legacy route cleanup: %v", err)
		g.publish(st)
		g.rankActive = st.Active
		return true, err
	}
	g.rankActive = st.Active
	g.publish(st)
	return true, nil
}
