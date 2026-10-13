package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/proxyctl"
	"github.com/shaun/smartlb-mac/internal/sysproxy"
)

type ifaceStatus struct {
	Name         string  `json:"name"`
	HardwarePort string  `json:"hardware_port"`
	IPv4         string  `json:"ipv4"`
	Index        int     `json:"index"`
	RTTms        float64 `json:"rtt_ms"`
	JitterMs     float64 `json:"jitter_ms"`
	Loss         float64 `json:"loss"`
	Score        float64 `json:"score"`
	Samples      int     `json:"samples"`
	BwMbps       float64 `json:"bw_mbps"`
}
type status struct {
	Time   time.Time     `json:"time"`
	Ifaces []ifaceStatus `json:"ifaces"`
}

const (
	socksHost = "127.0.0.1"
	socksPort = 1080
	socksAddr = "127.0.0.1:1080"
)

// Codici di uscita distinti: un RIFIUTO (cooldown, decisione stantia, off
// manuale) non e' un guasto. L'app li tratta in modo diverso, e nei log
// "rifiutato" e "fallito" non devono mescolarsi.
const (
	exitFailed  = 1
	exitRefused = 3
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8473", "smartlbd status endpoint")
	flag.Parse()
	args := flag.Args()
	if len(args) > 0 {
		switch args[0] {
		case "sysproxy-on":
			doSysProxyOn(args[1:])
		case "sysproxy-off":
			doSysProxyOff(args[1:])
		case "sysproxy-status":
			doSysProxyStatus()
		case "proxy-state":
			doProxyState()
		case "check-connectivity":
			doCheckConnectivity(args[1:])
		case "proxy-pref":
			doProxyPref(args[1:])
		case "panic":
			doPanic()
		case "captive":
			doCaptive()
		case "help", "-h", "--help":
			printHelp()
		default:
			fmt.Fprintf(os.Stderr, "comando sconosciuto: %s\n\n", args[0])
			printHelp()
			os.Exit(exitFailed)
		}
		return
	}
	doStatus(*addr)
}

// Read-only end-to-end proof shared with the safety guard. The native menu
// consumes this structured result instead of using different curl deadlines.
func doCheckConnectivity(args []string) {
	options := flag.NewFlagSet("check-connectivity", flag.ContinueOnError)
	route := options.String("route", "socks", "percorso socks oppure direct")
	if err := options.Parse(args); err != nil || len(options.Args()) != 0 {
		os.Exit(exitFailed)
	}
	proxyAddress := socksAddr
	switch *route {
	case "socks":
	case "direct":
		proxyAddress = ""
	default:
		fmt.Fprintln(os.Stderr, "--route richiede socks oppure direct")
		os.Exit(exitFailed)
	}
	result := probe.CheckConnectivity(context.Background(), proxyAddress)
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		os.Exit(exitFailed)
	}
	if !result.Reachable {
		os.Exit(exitFailed)
	}
}

// controller costruisce il coordinatore condiviso. Ogni scrittore Go passa da
// qui: e' l'unico posto da cui parte una mutazione del proxy di sistema.
func controller() *proxyctl.Controller {
	c, err := proxyctl.New(proxyctl.Options{Host: socksHost, Port: socksPort})
	if err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitFailed)
	}
	return c
}

// parseIntent traduce le opzioni della riga di comando in un intento.
// Senza opzioni resta quello di sempre: un'azione manuale dell'utente.
func parseIntent(args []string, defaultReason string) (proxyctl.Request, error) {
	req := proxyctl.Request{Kind: proxyctl.KindManual, Reason: defaultReason}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--mode":
			if i+1 >= len(args) {
				return req, errors.New("--mode richiede un valore (manual|auto|safety)")
			}
			i++
			switch args[i] {
			case "manual":
				req.Kind = proxyctl.KindManual
			case "auto":
				req.Kind = proxyctl.KindAutomatic
			case "safety":
				req.Kind = proxyctl.KindSafety
			default:
				return req, fmt.Errorf("modo sconosciuto %q (manual|auto|safety)", args[i])
			}
		case "--generation":
			if i+1 >= len(args) {
				return req, errors.New("--generation richiede un numero")
			}
			i++
			g, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil {
				return req, fmt.Errorf("generation %q non valida: %w", args[i], err)
			}
			req.ExpectGeneration = g
		case "--reason":
			if i+1 >= len(args) {
				return req, errors.New("--reason richiede un testo")
			}
			i++
			req.Reason = args[i]
		case "--force":
			req.Force = true
		default:
			return req, fmt.Errorf("opzione sconosciuta %q", args[i])
		}
	}
	if req.Force && req.Kind != proxyctl.KindManual {
		// La forzatura scavalca il cooldown di sicurezza: e' una decisione
		// umana e basta. Un processo automatico che si dichiara forzato
		// sarebbe esattamente il buco che il cooldown deve chiudere.
		return req, errors.New("--force vale solo con --mode manual")
	}
	return req, nil
}

func exitCodeFor(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, proxyctl.ErrSafetyCooldown),
		errors.Is(err, proxyctl.ErrRearmCap),
		errors.Is(err, proxyctl.ErrManualOff),
		errors.Is(err, proxyctl.ErrStaleGeneration),
		errors.Is(err, proxyctl.ErrPreemptedBySafety),
		errors.Is(err, proxyctl.ErrInconsistentState):
		return exitRefused
	default:
		return exitFailed
	}
}

func doStatus(addr string) {
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/status")
	if err != nil {
		fmt.Fprintf(os.Stderr, "smartlbd non raggiungibile su %s: %v\n", addr, err)
		os.Exit(exitFailed)
	}
	defer resp.Body.Close()
	var s status
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		fmt.Fprintf(os.Stderr, "decode: %v\n", err)
		os.Exit(exitFailed)
	}
	sort.Slice(s.Ifaces, func(i, j int) bool { return s.Ifaces[i].Score > s.Ifaces[j].Score })
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "smartlbd status @ %s\n\n", s.Time.Format(time.RFC3339))
	fmt.Fprintln(tw, "IFACE\tPORT\tIP\tRTT\tJITTER\tLOSS\tBW\tSCORE\tN")
	for _, i := range s.Ifaces {
		port := i.HardwarePort
		if port == "" {
			port = "?"
		}
		bw := "?"
		if i.BwMbps > 0 {
			bw = fmt.Sprintf("%.0fMbps", i.BwMbps)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%.1fms\t%.1fms\t%.1f%%\t%s\t%.3f\t%d\n",
			i.Name, port, i.IPv4, i.RTTms, i.JitterMs, i.Loss*100, bw, i.Score, i.Samples)
	}
	tw.Flush()
}

func printHelp() {
	fmt.Println("smartlbctl [comando]")
	fmt.Println()
	fmt.Println("Senza comando: tabella stato live")
	fmt.Println()
	fmt.Println("  sysproxy-on       Attiva SOCKS5 di sistema (solo se il daemon e' vivo)")
	fmt.Println("  sysproxy-off      Disattiva il proxy di sistema")
	fmt.Println("  sysproxy-status   Stato proxy per ogni rete")
	fmt.Println("  proxy-state       Stato del coordinatore in JSON (lettura senza costo)")
	fmt.Println("  check-connectivity [--route socks|direct]  Prova payload HTTPS, sola lettura")
	fmt.Println("  proxy-pref        Preferenza persistente: automatic|on|off")
	fmt.Println("  captive           Helper captive portal (spegne proxy + apre login)")
	fmt.Println("  panic             Kill switch: ripristina internet a default")
	fmt.Println("  help              Questo help")
	fmt.Println()
	fmt.Println("Opzioni di sysproxy-on/off (di norma le usa solo l'app):")
	fmt.Println("  --mode manual|auto|safety   chi chiede la transizione (default: manual)")
	fmt.Println("  --generation N              generation catturata prima delle sonde")
	fmt.Println("  --reason TESTO              motivo registrato nello stato e nei log")
	fmt.Println("  --force                     scavalca il cooldown di sicurezza (solo manual)")
	fmt.Println()
	fmt.Println("Uscita: 0 fatto, 3 rifiutato (cooldown/decisione stantia/off manuale), 1 errore")
}

func doSysProxyOn(args []string) {
	req, err := parseIntent(args, "cli_sysproxy_on")
	if err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitFailed)
	}
	// SAFETY: rifiuta se il daemon non e' in ascolto, altrimenti spezzeresti
	// tutto il TCP del Mac puntando a un proxy morto.
	if !sysproxy.IsListening(socksAddr) {
		fmt.Fprintf(os.Stderr, "smartlbd NON in ascolto su %s. Avvia prima il daemon.\n", socksAddr)
		fmt.Fprintln(os.Stderr, "Non attivo il proxy per non bloccarti internet.")
		os.Exit(exitFailed)
	}
	res, err := controller().Enable(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy NON attivato: %v\n", err)
		if errors.Is(err, proxyctl.ErrSafetyCooldown) || errors.Is(err, proxyctl.ErrRearmCap) {
			fmt.Fprintln(os.Stderr, "Il proxy e' stato spento da poco per sicurezza.")
			fmt.Fprintln(os.Stderr, "Per accendere lo stesso: smartlbctl sysproxy-on --force")
		}
		os.Exit(exitCodeFor(err))
	}
	fmt.Println("SOCKS5 di sistema ATTIVATO su:")
	for _, s := range res.Services {
		fmt.Printf("  - %s\n", s)
	}
	if res.Overridden {
		fmt.Println()
		fmt.Println("ATTENZIONE: cooldown di sicurezza scavalcato su richiesta esplicita (--force).")
	}
	fmt.Printf("\ngeneration: %d\n", res.Generation)
	fmt.Println()
	fmt.Println("Il watchdog gestisce tutto in automatico:")
	fmt.Println("  - se il daemon cade, spegne il proxy (no blocco internet)")
	fmt.Println("  - su Wi-Fi con login, spegne il proxy per far uscire il popup, poi riaccende")
	fmt.Println("Per disattivare del tutto: smartlbctl sysproxy-off")
}

func doSysProxyOff(args []string) {
	req, err := parseIntent(args, "cli_sysproxy_off")
	if err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitFailed)
	}
	res, err := controller().Disable(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitCodeFor(err))
	}
	fmt.Println("Proxy di sistema DISATTIVATO su:")
	for _, s := range res.Services {
		fmt.Printf("  - %s\n", s)
	}
	fmt.Printf("\ngeneration: %d\n", res.Generation)
}

func doSysProxyStatus() {
	st, err := sysproxy.Status()
	if err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitFailed)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVICE\tSOCKS5")
	keys := make([]string, 0, len(st))
	for k := range st {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(tw, "%s\t%s\n", k, st[k])
	}
	tw.Flush()
	fmt.Println()
	fmt.Printf("daemon in ascolto su %s: %v\n", socksAddr, sysproxy.IsListening(socksAddr))
}

// doProxyState e' la lettura che l'app fa a ogni giro: un file, niente
// networksetup, niente lock.
func doProxyState() {
	snap, err := controller().Snapshot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitFailed)
	}
	out, err := json.Marshal(snap)
	if err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitFailed)
	}
	fmt.Println(string(out))
}

func doProxyPref(args []string) {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "uso: smartlbctl proxy-pref automatic|on|off")
		os.Exit(exitFailed)
	}
	if err := controller().SetPreference(args[0], "cli_proxy_pref"); err != nil {
		fmt.Fprintf(os.Stderr, "errore: %v\n", err)
		os.Exit(exitCodeFor(err))
	}
	fmt.Printf("preferenza: %s\n", args[0])
}

func doCaptive() {
	fmt.Println("CAPTIVE PORTAL HELPER")
	fmt.Println("[1/2] spengo il proxy di sistema...")
	// Passa dal coordinatore come tutti. Non e' pero' uno spegnimento di
	// sicurezza: il proxy si toglie di mezzo per far uscire il popup di login,
	// e dopo il login l'app deve poter rientrare subito. Registrarlo come
	// guasto imporrebbe un cooldown che qui non ha nessun senso, e non
	// toccando la preferenza l'automatismo resta libero di riaccendere.
	res, err := controller().Disable(proxyctl.Request{Kind: proxyctl.KindAutomatic, Reason: "captive_helper"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "  proxy NON spento: %v\n", err)
		fmt.Fprintln(os.Stderr, "  il login del portale potrebbe non comparire.")
	}
	for _, s := range res.Services {
		fmt.Printf("  %s: off\n", s)
	}
	fmt.Println("[2/2] apro Safari sul check captive (HTTP)...")
	for _, u := range []string{"http://captive.apple.com", "http://neverssl.com"} {
		if err := exec.Command("/usr/bin/open", "-a", "Safari", u).Run(); err == nil {
			fmt.Printf("  aperto: %s\n", u)
			break
		}
	}
	fmt.Println()
	fmt.Println("Fai il login. Poi, se vuoi SLB: smartlbctl sysproxy-on")
	if err != nil {
		os.Exit(exitCodeFor(err))
	}
}

func doPanic() {
	userHome, _ := os.UserHomeDir()
	script := filepath.Join(userHome, "ClaudeCode", "smartlb-mac", "scripts", "panic.sh")
	if _, err := os.Stat(script); err != nil {
		// Fallback: spegni il proxy passando dal coordinatore, cosi' lo stato
		// condiviso resta vero anche dopo un panic.
		fmt.Println("panic.sh non trovato, spengo il proxy direttamente...")
		if _, err := controller().Disable(proxyctl.Request{Kind: proxyctl.KindSafety, Reason: "panic"}); err != nil {
			fmt.Fprintf(os.Stderr, "proxy NON spento: %v\n", err)
			fmt.Fprintln(os.Stderr, "Emergenza: esegui a mano scripts/panic.sh")
			os.Exit(exitCodeFor(err))
		}
		fmt.Println("Proxy spento. Internet ripristinato.")
		return
	}
	// panic.sh resta la via di fuga di emergenza documentata: e' uno script di
	// shell che non dipende da nessuno stato, nemmeno da questo binario. E'
	// l'unico scavalcamento ammesso del coordinatore, e vale solo qui.
	cmd := exec.Command("/bin/bash", script)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	_ = cmd.Run()
	// Lo script ha spento il proxy alle spalle del coordinatore: si riallinea
	// lo stato condiviso, altrimenti resterebbe scritto "on" con il proxy giu'.
	// La chiamata e' idempotente e serve solo a dire la verita' nel file.
	if _, err := controller().Disable(proxyctl.Request{Kind: proxyctl.KindSafety, Reason: "panic_script"}); err != nil {
		fmt.Fprintf(os.Stderr, "stato del coordinatore non riallineato: %v\n", err)
	}
}
