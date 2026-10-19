// Package netcfg keeps macOS from undoing the very thing SmartLB exists for.
//
// Il 2026-08-06, con l'iPhone collegato in USB, il Mac restava senza internet
// anche con un Wi-Fi perfetto. Motivo: nell'ordine dei servizi di rete il
// telefono stava al primo posto, quindi macOS gli dava la route di default e,
// peggio, il suo resolver. Tutto cio' che non passa dal SOCKS di SmartLB (la
// risoluzione dei nomi di gran parte delle app, per esempio) finiva su un 3G
// che rispondeva timeout e NXDOMAIN.
//
// Qui si sistemano due cose con networksetup, senza sudo:
//
//  1. i servizi non tethering stanno sopra quelli tethering nell'ordine;
//  2. i servizi tethering hanno resolver pubblici espliciti, con il gateway
//     del telefono lasciato come ultima risorsa.
//
// SmartLB continua a usare il tethering: lo fa legando i socket a quella
// interfaccia, che e' esattamente il punto. Quello che non deve piu' succedere
// e' che il telefono decida per tutto il Mac.
package netcfg

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// Service is one entry of the macOS network service order.
type Service struct {
	Name     string
	Device   string
	Port     string
	Disabled bool
}

// Tether reports whether the service is a phone or modem style uplink. Nota:
// "usb" da solo non basta, un adattatore ethernet USB e' una LAN vera.
func (s Service) Tether() bool {
	hay := strings.ToLower(s.Name + " " + s.Port)
	for _, k := range []string{"iphone", "ipad", "cellular", "bluetooth pan", "modem"} {
		if strings.Contains(hay, k) {
			return true
		}
	}
	return false
}

// tetherResolvers keeps two public resolvers ahead of the phone's own gateway,
// which stays last so a network that blocks external DNS still has something.
var tetherResolvers = []string{"1.1.1.1", "8.8.8.8", "172.20.10.1"}

var run = func(args ...string) (string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", args...).Output()
	return string(out), err
}

// ParseOrder reads `networksetup -listnetworkserviceorder` output.
func ParseOrder(out string) []Service {
	var services []Service
	cur := -1
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		// La riga dell'hardware si controlla per prima: comincia anch'essa con
		// una parentesi e verrebbe scambiata per un servizio nuovo.
		case strings.HasPrefix(line, "(Hardware Port:"):
			if cur < 0 {
				continue
			}
			body := strings.TrimSuffix(strings.TrimPrefix(line, "(Hardware Port:"), ")")
			for _, part := range strings.Split(body, ",") {
				part = strings.TrimSpace(part)
				if dev, ok := strings.CutPrefix(part, "Device:"); ok {
					services[cur].Device = strings.TrimSpace(dev)
				} else if services[cur].Port == "" {
					services[cur].Port = part
				}
			}
			cur = -1
		case strings.HasPrefix(line, "("):
			// "(1) Wi-Fi" oppure "(*) Wi-Fi" se il servizio e' disattivato.
			end := strings.Index(line, ")")
			if end < 0 {
				continue
			}
			tag := line[1:end]
			name := strings.TrimSpace(line[end+1:])
			if name == "" {
				continue
			}
			services = append(services, Service{Name: name, Disabled: tag == "*"})
			cur = len(services) - 1
		}
	}
	return services
}

// NonTetherFirst returns the order with tether services moved after the
// others, preserving relative order inside each group. Returns nil when the
// current order is already correct.
func NonTetherFirst(services []Service) []string {
	var normal, tether []string
	misplaced := false
	seenTether := false
	for _, s := range services {
		if s.Tether() {
			seenTether = true
			tether = append(tether, s.Name)
			continue
		}
		if seenTether {
			misplaced = true
		}
		normal = append(normal, s.Name)
	}
	if !misplaced || len(normal) == 0 {
		return nil
	}
	return append(normal, tether...)
}

func List() ([]Service, error) {
	out, err := run("-listnetworkserviceorder")
	if err != nil {
		return nil, err
	}
	return ParseOrder(out), nil
}

// EnsureNonTetherFirst reorders services if a tether outranks a normal link.
// Reports the new order when it changed anything.
func EnsureNonTetherFirst() ([]string, error) {
	services, err := List()
	if err != nil {
		return nil, err
	}
	order := NonTetherFirst(services)
	if order == nil {
		return nil, nil
	}
	if _, err := run(append([]string{"-ordernetworkservices"}, order...)...); err != nil {
		return nil, err
	}
	return order, nil
}

// DefaultRouteIface reports which interface macOS is using as default route.
// E' l'informazione che mancava il 2026-08-06: sapere che la route era passata
// al telefono spiegava in una riga sia il DNS avvelenato sia il traffico non
// proxato che spariva.
func DefaultRouteIface() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return DefaultRouteIfaceContext(ctx)
}

// DefaultRouteIfaceContext reads the default route within the caller's lifetime.
// A failed or cancelled lookup is unknown, represented by the existing empty value.
func DefaultRouteIfaceContext(ctx context.Context) string {
	return defaultRouteIfaceCommand(ctx, "/sbin/route", "-n", "get", "default")
}

// The command is explicit so controlled fixtures can exercise cancellation
// without running a route tool or replacing a shared package-level variable.
func defaultRouteIfaceCommand(ctx context.Context, path string, args ...string) string {
	cmd := exec.CommandContext(ctx, path, args...)
	// Also bound pipe draining if a misbehaving command leaves stdout inherited.
	cmd.WaitDelay = 100 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// SystemResolvers reports the resolvers macOS is actually handing to the apps,
// in order and deduplicated.
func SystemResolvers() []string {
	out, err := exec.Command("/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		return nil
	}
	var servers []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "nameserver[") {
			continue
		}
		_, addr, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		addr = strings.TrimSpace(addr)
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		servers = append(servers, addr)
	}
	return servers
}

// EnsureTetherResolvers gives tether services explicit public resolvers, but
// only when they have none set: una scelta esplicita dell'utente non si tocca.
func EnsureTetherResolvers() ([]string, error) {
	services, err := List()
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, s := range services {
		if !s.Tether() || s.Disabled {
			continue
		}
		out, err := run("-getdnsservers", s.Name)
		if err != nil {
			continue
		}
		if !strings.Contains(out, "aren't any DNS Servers") {
			continue
		}
		if _, err := run(append([]string{"-setdnsservers", s.Name}, tetherResolvers...)...); err == nil {
			changed = append(changed, s.Name)
		}
	}
	return changed, nil
}
