// Package sysproxy installs/removes a system-wide SOCKS5 proxy via
// networksetup. SOCKS only: it never sets HTTP/HTTPS web proxy and never
// does MITM, so it coexists with content filters and can't wedge TLS flows.
package sysproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// BypassDomains: macOS defaults only. Adding captive-portal domains here
// broke captive detection in v1, so we keep it minimal.
var BypassDomains = []string{"*.local", "169.254/16"}

// Percorsi assoluti: le mutazioni di sistema non devono dipendere dal PATH del
// processo che le lancia (launchd, app e CLI hanno PATH diversi).
const (
	networksetupPath = "/usr/sbin/networksetup"
	routePath        = "/sbin/route"
	scutilPath       = "/usr/sbin/scutil"
)

// runCommand e' il confine verso i processi esterni e il seam dei test: i
// test lo sostituiscono con un finto esecutore, cosi' nessun networksetup
// vero parte mai da `go test`.
var runCommand = runRealCommand

func runRealCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return stdout.Bytes(), fmt.Errorf("%v: interrotto (%v)", cmd.Args, ctx.Err())
		}
		return stdout.Bytes(), fmt.Errorf("%v: %w (%s)", cmd.Args, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// CommandTimeout limita ogni singola invocazione di networksetup. Si somma al
// tetto complessivo del context passato dal coordinatore: vale il piu' stretto
// dei due.
var CommandTimeout = 5 * time.Second

func boundedRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()
	return runCommand(cctx, name, args...)
}

func runNS(ctx context.Context, args ...string) error {
	_, err := boundedRun(ctx, networksetupPath, args...)
	return err
}

// --- Captive portal detection ---
// CaptiveState probes captive.apple.com DIRECTLY (never via the proxy; Go's
// default client does not use the macOS system proxy). Returns:
//
//	"open"    internet is unrestricted (got the "Success" page)
//	"captive" a portal/redirect is intercepting (needs login)
//	"offline" no usable internet right now
func CaptiveState() string {
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get("http://captive.apple.com/hotspot-detect.html")
	if err != nil {
		return "offline"
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "captive"
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if strings.Contains(string(body), "Success") {
		return "open"
	}
	return "captive"
}

// IsListening reports whether something accepts TCP on the given addr.
// Used to refuse enabling the system proxy if the daemon isn't up.
func IsListening(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// EligibleServices elenca i servizi di rete abilitati. Il context del
// chiamante limita anche la fase di scoperta, non solo le mutazioni.
func EligibleServices(ctx context.Context) ([]string, error) {
	out, err := boundedRun(ctx, networksetupPath, "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var services []string
	for i, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if i == 0 || line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

// EnableSOCKS sets SOCKS5 on every eligible service and turns OFF any HTTP/
// HTTPS web proxy. Returns the configured/confirmed services. Current settings
// are read from networksetup, never cached: a safety-off can retain the desired
// endpoint and cleanup values, so rearming only needs to turn SOCKS back on.
func EnableSOCKS(ctx context.Context, host string, port int) ([]string, error) {
	services, err := EligibleServices(ctx)
	if err != nil {
		return nil, err
	}
	services = prioritizeDefaultService(services, defaultNetworkService(ctx))
	var modified []string
	for _, svc := range services {
		// La scadenza complessiva o una preemption del coordinatore fermano
		// l'accensione fra un servizio e l'altro: il chiamante fara' rollback.
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto prima di %q: %w", svc, err)
		}
		socks, socksKnown := currentProxySettings(ctx, "-getsocksfirewallproxy", svc)
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto su %q: %w", svc, err)
		}
		if !socksKnown || socks.server != host || socks.port != port || socks.authenticated {
			if err := runNS(ctx, "-setsocksfirewallproxy", svc, host, fmt.Sprint(port)); err != nil {
				return modified, fmt.Errorf("set SOCKS on %q: %w", svc, err)
			}
		}
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto su %q: %w", svc, err)
		}
		if !socksKnown || !socks.enabled {
			if err := runNS(ctx, "-setsocksfirewallproxystate", svc, "on"); err != nil {
				return modified, fmt.Errorf("enable SOCKS on %q: %w", svc, err)
			}
		}
		// SOCKS is configured or confirmed. Accessory cleanup errors remain
		// tolerated, and a preemption during cleanup must retain this receipt.
		modified = append(modified, svc)
		web, webKnown := currentProxySettings(ctx, "-getwebproxy", svc)
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto su %q: %w", svc, err)
		}
		if !webKnown || web.enabled {
			_ = runNS(ctx, "-setwebproxystate", svc, "off")
		}
		secureWeb, secureWebKnown := currentProxySettings(ctx, "-getsecurewebproxy", svc)
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto su %q: %w", svc, err)
		}
		if !secureWebKnown || secureWeb.enabled {
			_ = runNS(ctx, "-setsecurewebproxystate", svc, "off")
		}
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto su %q: %w", svc, err)
		}
		bypassOut, bypassErr := boundedRun(ctx, networksetupPath, "-getproxybypassdomains", svc)
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto su %q: %w", svc, err)
		}
		if bypassErr != nil || !proxyBypassMatches(bypassOut, BypassDomains) {
			_ = runNS(ctx, append([]string{"-setproxybypassdomains", svc}, BypassDomains...)...)
		}
		if err := ctx.Err(); err != nil {
			return modified, fmt.Errorf("enable interrotto su %q: %w", svc, err)
		}
	}
	return modified, nil
}

type proxySettings struct {
	enabled       bool
	server        string
	port          int
	authenticated bool
}

// A failed, incomplete or unfamiliar read is not evidence that a write can be
// skipped. In that case EnableSOCKS retains the previous unconditional write.
func currentProxySettings(ctx context.Context, getter, service string) (proxySettings, bool) {
	if ctx.Err() != nil {
		return proxySettings{}, false
	}
	out, err := boundedRun(ctx, networksetupPath, getter, service)
	if err != nil {
		return proxySettings{}, false
	}
	var settings proxySettings
	seen := make(map[string]bool, 4)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		key, value, ok := strings.Cut(line, ":")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || seen[key] {
			return proxySettings{}, false
		}
		seen[key] = true
		switch key {
		case "Enabled":
			if value != "Yes" && value != "No" {
				return proxySettings{}, false
			}
			settings.enabled = value == "Yes"
		case "Server":
			settings.server = value
		case "Port":
			port, err := strconv.Atoi(value)
			if err != nil || port < 0 || port > 65535 {
				return proxySettings{}, false
			}
			settings.port = port
		case "Authenticated Proxy Enabled":
			if value != "0" && value != "1" {
				return proxySettings{}, false
			}
			settings.authenticated = value == "1"
		default:
			return proxySettings{}, false
		}
	}
	if len(seen) != 4 || (settings.enabled && (settings.server == "" || settings.port == 0)) {
		return proxySettings{}, false
	}
	return settings, true
}

func proxyBypassMatches(out []byte, domains []string) bool {
	// An empty response (including a test runner's nil, nil response) carries
	// no proof. An empty desired list keeps the previous clearing command.
	if len(domains) == 0 || len(bytes.TrimSpace(out)) == 0 {
		return false
	}
	current := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(current) != len(domains) {
		return false
	}
	for i, domain := range current {
		if strings.TrimSpace(domain) != domains[i] || len(strings.Fields(domain)) != 1 {
			return false
		}
	}
	return true
}

// Disable turns off all proxy types on every eligible service and resets the
// bypass list to macOS default. Safe to call repeatedly.
//
// Fail-open con onesta': si passa su TUTTI i servizi anche se uno fallisce,
// perche' fermarsi al primo errore lascerebbe il resto del Mac dietro un proxy
// che non risponde. Gli errori pero' NON si buttano via come prima: tornano
// tutti insieme al chiamante, che cosi' non puo' dichiarare un successo che
// non c'e' stato.
func Disable(ctx context.Context) ([]string, error) {
	services, err := EligibleServices(ctx)
	if err != nil {
		return nil, err
	}
	// The service carrying the default route must be disabled first. This is
	// especially important on iPhone USB, which is often last in the macOS
	// service list: internet is restored after the first command, not after all
	// inactive services have been processed.
	services = prioritizeDefaultService(services, defaultNetworkService(ctx))
	var modified []string
	var failures []error
	// Prima passata: SOLO lo stato SOCKS, su tutti i servizi, attivo in testa.
	// E' il comando che decide se si naviga: se il budget di tempo finisce,
	// deve finire dopo questi, non dopo le ripuliture cosmetiche del primo
	// servizio della lista.
	for _, svc := range services {
		if cerr := ctx.Err(); cerr != nil {
			failures = append(failures, fmt.Errorf("disable SOCKS on %q: %w", svc, cerr))
			continue
		}
		if err := runNS(ctx, "-setsocksfirewallproxystate", svc, "off"); err != nil {
			failures = append(failures, fmt.Errorf("disable SOCKS on %q: %w", svc, err))
			continue
		}
		modified = append(modified, svc)
	}
	// Seconda passata: web proxy e bypass sono ripuliture accessorie, tollerate
	// in errore per non trasformare un servizio esotico in un guasto ogni volta.
	for _, svc := range modified {
		if ctx.Err() != nil {
			break
		}
		_ = runNS(ctx, "-setwebproxystate", svc, "off")
		_ = runNS(ctx, "-setsecurewebproxystate", svc, "off")
		_ = runNS(ctx, append([]string{"-setproxybypassdomains", svc}, BypassDomains...)...)
	}
	return modified, errors.Join(failures...)
}

func prioritizeDefaultService(services []string, active string) []string {
	out := append([]string(nil), services...)
	if active == "" {
		return out
	}
	for i, svc := range out {
		if svc == active {
			copy(out[1:i+1], out[0:i])
			out[0] = svc
			break
		}
	}
	return out
}

func defaultNetworkService(ctx context.Context) string {
	routeOut, err := boundedRun(ctx, routePath, "-n", "get", "default")
	if err != nil {
		return ""
	}
	device := ""
	for _, line := range strings.Split(string(routeOut), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "interface:" {
			device = fields[1]
			break
		}
	}
	if device == "" {
		return ""
	}
	orderOut, err := boundedRun(ctx, networksetupPath, "-listnetworkserviceorder")
	if err != nil {
		return ""
	}
	service := ""
	for _, line := range strings.Split(string(orderOut), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "(") && !strings.HasPrefix(line, "(Hardware Port:") {
			if end := strings.Index(line, ") "); end >= 0 {
				service = strings.TrimSpace(line[end+2:])
			}
			continue
		}
		if service != "" && strings.Contains(line, "Device: "+device+")") {
			return strings.TrimPrefix(service, "*")
		}
	}
	return ""
}

// AnySocksEnabled reports whether the system SOCKS proxy is on. Uses a
// single fast `scutil --proxy` call (global view) so the watchdog can react
// in well under a second, instead of one networksetup subprocess per service.
// Nota: scutil riflette il servizio ATTIVO, non tutti i servizi: un disable
// fallito su un servizio secondario puo' non comparire qui. Per questo il
// coordinatore non usa questa lettura per promuovere a successo uno
// spegnimento andato male.
func AnySocksEnabled() bool {
	ctx, cancel := context.WithTimeout(context.Background(), CommandTimeout)
	defer cancel()
	o, err := runCommand(ctx, scutilPath, "--proxy")
	if err != nil {
		return false
	}
	return strings.Contains(string(o), "SOCKSEnable : 1")
}

func Status() (map[string]string, error) {
	ctx := context.Background()
	services, err := EligibleServices(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, svc := range services {
		state := "off"
		o, err := boundedRun(ctx, networksetupPath, "-getsocksfirewallproxy", svc)
		if err == nil && strings.Contains(string(o), "Enabled: Yes") {
			state = "on"
		}
		out[svc] = state
	}
	return out, nil
}
