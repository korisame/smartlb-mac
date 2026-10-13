package netcfg

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shaun/smartlb-mac/internal/routeassert"
)

// RoutePath describes fresh application-level evidence, never just link/DHCP.
type RoutePath struct {
	Device                     string
	Score                      float64
	Tether, Verified, Unusable bool
}
type RouteGuardStatus struct {
	Enabled       bool   `json:"enabled"`
	Active        bool   `json:"active"`
	NativeIface   string `json:"native_iface"`
	FallbackIface string `json:"fallback_iface,omitempty"`
	FailedIface   string `json:"failed_iface,omitempty"`
	Reason        string `json:"reason"`
	Error         string `json:"error,omitempty"`
	Mechanism     string `json:"mechanism,omitempty"`
}
type IPv4Route struct{ Destination, Mask, Gateway string }
type routeJournal struct {
	Version  int         `json:"version"`
	Applied  bool        `json:"applied"`
	Original []IPv4Route `json:"original"`
	Managed  []IPv4Route `json:"managed"`
	Owned    []IPv4Route `json:"owned"`
	Service  string      `json:"service"`
	Failed   string      `json:"failed_iface"`
	Phone    string      `json:"phone,omitempty"` // read-only migration from v2
	Fallback string      `json:"fallback"`
}

// RouteGuard prefers expiring macOS interface ranks: a verified alternative
// becomes primary while failed NICs retain scoped routes for recovery probes.
// Service order/DHCP stay untouched for automatic USB tether startup. Legacy
// split routes remain an outage-prevention fallback if the helper is absent;
// they cannot guarantee bound recovery probes, so migration removes them.
type RouteGuard struct {
	stepMu           sync.Mutex
	statusMu         sync.RWMutex
	status           RouteGuardStatus
	journal          *routeJournal
	path, suppressed string
	List             func() ([]Service, error)
	Read             func(string) ([]IPv4Route, error)
	Apply            func(string, []IPv4Route) error
	Gateway          func(string) (string, error)
	Tunnel           func() (bool, error)
	Ranks            func(routeassert.Plan) error
	rankActive       bool
}

func NewRouteGuard(path string) (*RouteGuard, error) {
	g := &RouteGuard{path: path, status: RouteGuardStatus{Enabled: true, Reason: "idle"}, List: guardList, Read: readRoutes, Apply: applyRoutes, Gateway: interfaceGateway, Tunnel: defaultTunnel, Ranks: routeassert.Client}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return g, nil
	}
	if err != nil {
		return nil, err
	}
	var j routeJournal
	if err = json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("invalid route journal: %w", err)
	}
	if j.Version == 2 {
		j.Version = 3
		j.Failed = j.Phone
		j.Phone = ""
	}
	if j.Version != 3 || j.Service == "" || j.Failed == "" || j.Fallback == "" || len(j.Owned) != 2 || !slices.Equal(j.Owned, bypassRoutes(j.Owned[0].Gateway)) || !slices.Equal(j.Managed, append(slices.Clone(j.Original), j.Owned...)) {
		return nil, fmt.Errorf("invalid route journal contract")
	}
	g.journal = &j
	return g, nil
}
func (g *RouteGuard) Status() RouteGuardStatus {
	g.statusMu.RLock()
	defer g.statusMu.RUnlock()
	return g.status
}
func (g *RouteGuard) publish(s RouteGuardStatus) {
	g.statusMu.Lock()
	g.status = s
	g.statusMu.Unlock()
}
func (g *RouteGuard) save(j *routeJournal) error {
	if err := os.MkdirAll(filepath.Dir(g.path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(g.path), ".route-bypass-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), g.path)
}
func (g *RouteGuard) clear() error {
	err := os.Remove(g.path)
	if os.IsNotExist(err) {
		err = nil
	}
	if err == nil {
		g.journal = nil
	}
	return err
}
func bypassRoutes(gateway string) []IPv4Route {
	return []IPv4Route{{"0.0.0.0", "128.0.0.0", gateway}, {"128.0.0.0", "128.0.0.0", gateway}}
}
func withoutOwned(routes, owned []IPv4Route) []IPv4Route {
	var keep []IPv4Route
	for _, r := range routes {
		if !slices.Contains(owned, r) {
			keep = append(keep, r)
		}
	}
	return keep
}
func (g *RouteGuard) release() error {
	if g.journal == nil {
		return nil
	}
	j := g.journal
	current, err := g.Read(j.Service)
	if err != nil {
		return err
	}
	keep := withoutOwned(current, j.Owned)
	if !slices.Equal(current, keep) {
		if err = g.Apply(j.Service, keep); err != nil {
			return err
		}
		readback, e := g.Read(j.Service)
		if e != nil {
			return e
		}
		if !slices.Equal(readback, keep) {
			return fmt.Errorf("route removal did not persist")
		}
	}
	return g.clear()
}

// Close restores only owned routes; a persisted journal retries failed cleanup.
func (g *RouteGuard) Close() error {
	g.stepMu.Lock()
	defer g.stepMu.Unlock()
	if g.rankActive && g.Ranks != nil {
		if err := g.Ranks(routeassert.Plan{}); err != nil {
			return err
		}
		g.rankActive = false
	}
	return g.release()
}

func (g *RouteGuard) Step(paths []RoutePath, native string) (err error) {
	g.stepMu.Lock()
	defer g.stepMu.Unlock()
	if handled, rankErr := g.stepRanks(paths, native); handled {
		return rankErr
	}
	st := RouteGuardStatus{Enabled: true, NativeIface: native, Reason: "idle"}
	defer func() {
		if err != nil {
			st.Error = err.Error()
		}
		g.publish(st)
	}()
	byDevice := make(map[string]RoutePath, len(paths))
	for _, p := range paths {
		byDevice[p.Device] = p
	}
	if g.suppressed != "" {
		if _, present := byDevice[g.suppressed]; present {
			st.Reason = "user_routes_changed"
			return nil
		}
		g.suppressed = ""
	}
	if g.journal == nil {
		primary, exists := byDevice[native]
		if !exists || primary.Verified {
			return nil
		}
	}
	tunnel, e := g.Tunnel()
	if e != nil {
		return e
	}
	if j := g.journal; j != nil {
		st.Active = j.Applied
		st.FallbackIface = j.Fallback
		st.FailedIface = j.Failed
		st.Reason = "protected"
		primary, primaryPresent := byDevice[j.Failed]
		fallback, fallbackPresent := byDevice[j.Fallback]
		if !primaryPresent || primary.Verified || tunnel || isTunnel(native) {
			if e = g.release(); e != nil {
				return e
			}
			st.Active = false
			st.FallbackIface = ""
			st.FailedIface = ""
			st.Reason = "restored"
			return nil
		}
		current, e := g.Read(j.Service)
		if e != nil {
			return e
		}
		if !slices.Equal(current, j.Managed) && !(!j.Applied && slices.Equal(current, j.Original)) {
			if e = g.release(); e != nil {
				return e
			}
			g.suppressed = j.Failed
			st.Active = false
			st.FallbackIface = ""
			st.Reason = "user_routes_changed"
			return nil
		}
		if !fallbackPresent || fallback.Unusable {
			// A third verified path must replace a failed fallback immediately,
			// rather than temporarily returning all native traffic to the bad primary.
			if e = g.release(); e != nil {
				return e
			}
			st.Active = false
			st.FallbackIface = ""
			return g.chooseFallback(byDevice, j.Failed, &st)
		}
		gateway, e := g.Gateway(j.Fallback)
		if e != nil {
			// DHCP/scoped-route disappearance is direct failure evidence even
			// if the latest cached application sample still looked healthy.
			if cleanup := g.release(); cleanup != nil {
				return cleanup
			}
			fallback.Verified = false
			fallback.Unusable = true
			byDevice[j.Fallback] = fallback
			st.Active = false
			st.FallbackIface = ""
			if replacement := g.chooseFallback(byDevice, j.Failed, &st); replacement != nil {
				return replacement
			}
			if !st.Active {
				return e
			}
			return nil
		}
		if gateway != j.Owned[0].Gateway {
			if e = g.release(); e != nil {
				return e
			}
			st.Active = false
			return g.acquire(j.Service, j.Failed, j.Fallback, gateway, &st)
		}
		if !j.Applied {
			if slices.Equal(current, j.Original) {
				if e = g.Apply(j.Service, j.Managed); e != nil {
					return e
				}
				current, e = g.Read(j.Service)
				if e != nil {
					return e
				}
			}
			if !slices.Equal(current, j.Managed) {
				return fmt.Errorf("protected routes did not persist")
			}
			j.Applied = true
			if e = g.save(j); e != nil {
				return e
			}
			st.Active = true
		}
		return nil
	}
	if tunnel || isTunnel(native) {
		st.Reason = "vpn_active"
		return nil
	}
	return g.chooseFallback(byDevice, native, &st)
}
func isTunnel(device string) bool {
	return strings.HasPrefix(device, "utun") || strings.HasPrefix(device, "ppp") || strings.HasPrefix(device, "ipsec")
}
func (g *RouteGuard) chooseFallback(paths map[string]RoutePath, failed string, st *RouteGuardStatus) error {
	services, err := g.List()
	if err != nil {
		return err
	}
	candidates := make([]Service, 0, len(services))
	for _, s := range services {
		p, present := paths[s.Device]
		if !s.Disabled && s.Device != failed && present && p.Verified && !p.Unusable {
			candidates = append(candidates, s)
		}
	}
	score := func(device string) float64 {
		v := paths[device].Score
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return 0
		}
		return v
	}
	slices.SortStableFunc(candidates, func(a, b Service) int {
		sa, sb := score(a.Device), score(b.Device)
		if sa > sb {
			return -1
		}
		if sa < sb {
			return 1
		}
		return 0
	})
	st.FailedIface = failed
	for _, s := range candidates {
		gateway, e := g.Gateway(s.Device)
		if e != nil {
			err = e
			continue
		}
		return g.acquire(s.Name, failed, s.Device, gateway, st)
	}
	st.Reason = "no_verified_alternative"
	if len(candidates) > 0 {
		st.Reason = "no_usable_gateway"
	}
	return err
}
func (g *RouteGuard) acquire(service, failed, fallback, gateway string, st *RouteGuardStatus) error {
	ip := net.ParseIP(gateway)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return fmt.Errorf("no IPv4 gateway on verified fallback")
	}
	original, err := g.Read(service)
	if err != nil {
		return err
	}
	owned := bypassRoutes(gateway)
	for _, r := range original {
		for _, o := range owned {
			if r.Destination == o.Destination && r.Mask == o.Mask {
				st.Reason = "existing_route_conflict"
				return nil
			}
		}
	}
	j := &routeJournal{Version: 3, Original: original, Managed: append(slices.Clone(original), owned...), Owned: owned, Service: service, Failed: failed, Fallback: fallback}
	if err = g.save(j); err != nil {
		return err
	}
	g.journal = j
	if err = g.Apply(service, j.Managed); err != nil {
		return err
	}
	readback, err := g.Read(service)
	if err != nil {
		return err
	}
	if !slices.Equal(readback, j.Managed) {
		return fmt.Errorf("protected routes did not persist")
	}
	j.Applied = true
	if err = g.save(j); err != nil {
		return err
	}
	st.Active = true
	st.FallbackIface = fallback
	st.FailedIface = failed
	st.Reason = "protected"
	return nil
}
func guardCommand(command string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, command, args...).Output()
	if err != nil {
		return "", fmt.Errorf("network helper %s: %w", filepath.Base(command), err)
	}
	return string(out), nil
}
func guardList() ([]Service, error) {
	out, err := guardCommand("/usr/sbin/networksetup", "-listnetworkserviceorder")
	if err != nil {
		return nil, err
	}
	return ParseOrder(out), nil
}
func parseRoutes(out string) ([]IPv4Route, error) {
	var routes []IPv4Route
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "There are no additional IPv4 routes on ") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 || net.ParseIP(f[0]).To4() == nil || net.ParseIP(f[1]).To4() == nil || net.ParseIP(f[2]).To4() == nil {
			return nil, fmt.Errorf("invalid additional-route response")
		}
		routes = append(routes, IPv4Route{f[0], f[1], f[2]})
	}
	return routes, nil
}
func readRoutes(service string) ([]IPv4Route, error) {
	out, err := guardCommand("/usr/sbin/networksetup", "-getadditionalroutes", service)
	if err != nil {
		return nil, err
	}
	return parseRoutes(out)
}
func applyRoutes(service string, routes []IPv4Route) error {
	args := []string{"-setadditionalroutes", service}
	for _, r := range routes {
		args = append(args, r.Destination, r.Mask, r.Gateway)
	}
	out, err := guardCommand("/usr/sbin/networksetup", args...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "" {
		return fmt.Errorf("additional-route helper rejected configuration")
	}
	return nil
}
func interfaceGateway(device string) (string, error) {
	out, err := guardCommand("/sbin/route", "-n", "get", "-ifscope", device, "default")
	if err != nil {
		return "", err
	}
	var gateway, actual string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if s, ok := strings.CutPrefix(line, "gateway:"); ok {
			gateway = strings.TrimSpace(s)
		}
		if s, ok := strings.CutPrefix(line, "interface:"); ok {
			actual = strings.TrimSpace(s)
		}
	}
	ip := net.ParseIP(gateway)
	if actual != device || ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return "", fmt.Errorf("verified interface has no scoped IPv4 gateway")
	}
	return gateway, nil
}
func hasDefaultTunnel(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		broad := f[0] == "default" || f[0] == "0/1" || f[0] == "128.0/1" || f[0] == "0/2" || f[0] == "64.0/2" || f[0] == "128.0/2" || f[0] == "192.0/2"
		// I denotes an interface-scoped default: Tailscale's local transport,
		// for example, is not an exit-node/VPN route for native Internet traffic.
		if broad && !strings.Contains(f[2], "I") && (strings.HasPrefix(f[3], "utun") || strings.HasPrefix(f[3], "ppp") || strings.HasPrefix(f[3], "ipsec")) {
			return true
		}
	}
	return false
}
func defaultTunnel() (bool, error) {
	out, err := guardCommand("/usr/sbin/netstat", "-rn", "-f", "inet")
	if err != nil {
		return false, err
	}
	return hasDefaultTunnel(out), nil
}
