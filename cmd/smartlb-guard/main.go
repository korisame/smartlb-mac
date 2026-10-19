// smartlb-guard: rete di sicurezza a piu' livelli.
//
// Garanzia assoluta: se SLB non e' in condizioni perfette, il proxy di
// sistema viene SPENTO e la connessione torna quella di default. Il guard
// non accende mai niente: puo' solo spegnere.
//
// Tre livelli di controllo (ogni secondo):
//
//	L1  app SmartLB non in esecuzione            -> proxy OFF
//	L2  daemon smartlbd non in ascolto           -> proxy OFF
//	L3  internet ROTTO attraverso il proxy ma OK
//	    in diretta (= SLB sta bloccando la rete) -> proxy OFF   [auto-heal]
//
// L3 e' la protezione contro i bug: qualunque cosa mandi in tilt il traffico
// mentre il proxy e' acceso, il guard lo rileva e ripristina internet da solo
// in pochi secondi, senza che tu debba fare nulla.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shaun/smartlb-mac/internal/logfile"
	"github.com/shaun/smartlb-mac/internal/obs"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/proxyctl"
	"github.com/shaun/smartlb-mac/internal/sysproxy"
)

const (
	daemonAddr = "127.0.0.1:1080"
	// One missed probe is common during DHCP and roaming. Two consecutive
	// end-to-end failures still fail open quickly, without turning a healthy
	// proxy off because a single captive endpoint blinked.
	l3FailuresRequired = 2
	// Only an old, otherwise valid timestamp gets a short confirmation window.
	// Missing/unreadable/malformed heartbeats and a dead listener fail open now.
	l1StaleConfirmation = 2 * time.Second
)

// heartbeatPath is written by the menubar app every ~2s while it's healthy.
// Using a heartbeat instead of matching the process name makes the kill
// switch immune to false positives (any shell/Finder command containing the
// app path would fool pgrep) and also catches a hung/frozen app.
func heartbeatPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "/tmp"
	}
	return filepath.Join(home, ".config", "smartlb", "app-heartbeat")
}

type heartbeatState uint8

const (
	heartbeatInvalid heartbeatState = iota
	heartbeatFresh
	heartbeatStale
)

func readAppHeartbeat() heartbeatState {
	b, err := os.ReadFile(heartbeatPath())
	return classifyHeartbeat(b, err, time.Now())
}

func classifyHeartbeat(b []byte, readErr error, now time.Time) heartbeatState {
	if readErr != nil {
		return heartbeatInvalid
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return heartbeatInvalid
	}
	if now.Unix()-ts <= 6 {
		return heartbeatFresh
	}
	return heartbeatStale
}

// appAlive keeps the existing six-second freshness check. It is read again
// immediately before submitting an L1 safety intent, never synthesized from PID.
func appAlive() bool { return readAppHeartbeat() == heartbeatFresh }

type l1Debounce struct {
	staleSince time.Time
}

func (l *l1Debounce) reset() { l.staleSince = time.Time{} }

func (l *l1Debounce) confirmed(now time.Time, heartbeat heartbeatState) bool {
	switch heartbeat {
	case heartbeatFresh:
		l.reset()
		return false
	case heartbeatStale:
		if l.staleSince.IsZero() {
			l.staleSince = now
			return false
		}
		return now.Sub(l.staleSince) >= l1StaleConfirmation
	default:
		l.reset()
		return true
	}
}

// The stale-heartbeat grace never hides L2, and returning no safety reason lets
// the caller continue its independent L3 checks. A final fresh heartbeat clears
// the suspicion before safetyOff deposits its irreversible-to-this-loop intent;
// it does not revoke a request already submitted to the proxy authority.
func evaluateSafety(l1 *l1Debounce, now time.Time, heartbeat heartbeatState, recheckAppAlive, daemonAlive func() bool) string {
	if l1.confirmed(now, heartbeat) {
		if !recheckAppAlive() {
			return "l1_app_down"
		}
		l1.reset()
	}
	if !daemonAlive() {
		return "l2_daemon_down"
	}
	return ""
}

func main() {
	every := flag.Duration("every", 1*time.Second, "intervallo controlli L1/L2")
	healthEvery := flag.Int("health", 2, "ogni quanti tick fare il controllo internet L3")
	logPath := flag.String("log", filepath.Join(logfile.Dir(), "smartlb-guard.log"), "file di log con rotazione")
	logMaxMB := flag.Int64("logmax", 4, "dimensione massima del log in MB prima della rotazione")
	flag.Parse()
	var out io.Writer = os.Stderr
	if *logPath != "" {
		if lw, err := logfile.Open(*logPath, *logMaxMB<<20); err == nil {
			out = lw
			defer lw.Close()
		}
	}
	events := obs.New(out, "guard")

	// Un solo guard per Mac. Due guard (launchd piu' un avvio a mano) sono due
	// scrittori indipendenti sullo stesso proxy: il lock dura quanto il
	// processo, quindi non resta niente da ripulire se questo muore male.
	release, err := proxyctl.AcquireSingleton("", "guard")
	if err != nil {
		events.Event("start_refused", obs.F("err", err))
		fmt.Fprintf(os.Stderr, "guard gia' in esecuzione: %v\n", err)
		os.Exit(1)
	}
	defer release()

	ctl, err := proxyctl.New(proxyctl.Options{})
	if err != nil {
		events.Event("start_refused", obs.F("err", err))
		fmt.Fprintf(os.Stderr, "coordinatore non disponibile: %v\n", err)
		os.Exit(1)
	}

	events.Event("start", obs.F("pid", os.Getpid()), obs.F("tick", *every),
		obs.F("health_every", *healthEvery), obs.F("log", *logPath))

	// Lo stato si stampa solo quando cambia, ma si conta sempre: cosi' il log
	// resta corto e a fine finestra si sa quanto e' durata ogni condizione.
	last := ""
	seen := map[string]int{}
	report := func(state string, fields ...obs.KV) {
		seen[state]++
		if state == last {
			return
		}
		last = state
		events.Event("verdict", append([]obs.KV{obs.F("state", state)}, fields...)...)
	}

	// Il riepilogo gira nello stesso ciclo dei controlli: niente goroutine e
	// niente accesso concorrente ai contatori.
	const summaryEvery = 5 * time.Minute
	lastSummary := time.Now()
	summarise := func() {
		if time.Since(lastSummary) < summaryEvery {
			return
		}
		lastSummary = time.Now()
		counts := make([]string, 0, len(seen))
		for k, v := range seen {
			counts = append(counts, fmt.Sprintf("%s:%d", k, v))
		}
		sort.Strings(counts)
		events.Event("heartbeat", obs.F("state", last), obs.F("window", summaryEvery),
			obs.F("checks", strings.Join(counts, ",")))
		seen = map[string]int{}
	}

	tick := 0
	l3Failures := 0
	var l1 l1Debounce
	var l3Generation uint64
	var pending *l3Check
	cancelPending := func() {
		if pending != nil {
			pending.cancel()
			pending = nil
		}
		l3Failures = 0
	}
	defer cancelPending()
	t := time.NewTicker(*every)
	defer t.Stop()
	for range t.C {
		tick++
		summarise()
		if !sysproxy.AnySocksEnabled() {
			l1.reset()
			cancelPending()
			report("proxy_off")
			continue
		}
		// A single old timestamp may reflect a delayed UI timer. Confirm it
		// across two observed seconds, while listener and payload safety stay
		// active. Missing or invalid heartbeat data gets no grace.
		heartbeat := readAppHeartbeat()
		reason := evaluateSafety(&l1, time.Now(), heartbeat, appAlive,
			func() bool { return sysproxy.IsListening(daemonAddr) })
		if reason != "" {
			cancelPending()
			o := safetyOff(ctl, reason)
			if reason == "l1_app_down" {
				report(reason, obs.F("action", o.action), obs.F("why", "heartbeat dell'app fermo"),
					obs.F("err", o.errText()))
			} else {
				report(reason, obs.F("action", o.action), obs.F("addr", daemonAddr),
					obs.F("err", o.errText()))
			}
			continue
		}
		if pending != nil {
			if observed, ready := pending.poll(); ready {
				pending = nil
				if observed.cancelled {
					continue
				}
				current, err := ctl.Snapshot()
				if err != nil || !current.Consistent || current.Generation != observed.generation || current.Proxy != proxyctl.ProxyOn {
					l3Failures = 0
					report("l3_stale", obs.F("action", "nessuna"), obs.F("generation", observed.generation), obs.F("err", err))
					continue
				}
				if observed.generation != l3Generation {
					l3Failures = 0
				}
				l3Generation = observed.generation
				v := classifyOutage(observed.viaProxy, observed.direct, observed.proxyByIP)
				if v.disable {
					var confirmed bool
					l3Failures, confirmed = confirmL3Failure(l3Failures, v)
					if !confirmed {
						report("l3_suspect", obs.F("action", "attesa"), obs.F("failures", l3Failures),
							obs.F("via_proxy", observed.viaProxy), obs.F("direct", observed.direct),
							obs.F("msg", "prima anomalia L3: attendo conferma"))
						continue
					}
				}
				if !v.disable || l3Failures >= l3FailuresRequired {
					l3Failures = 0
				}
				o := applyVerdict(ctl, v, observed.generation)
				state := v.state
				if o.action != "nessuna" && o.action != "proxy_off" {
					state += ":" + o.action
				}
				report(state, obs.F("action", o.action), obs.F("generation", observed.generation),
					obs.F("via_proxy", observed.viaProxy), obs.F("direct", observed.direct), obs.F("by_ip", observed.proxyByIP),
					obs.F("err", o.errText()), obs.F("msg", v.msg))
			}
		}
		if pending == nil && tick%*healthEvery == 0 {
			// Capture generation before starting probes. A slow or cancelled
			// result cannot disable a subsequently enabled system proxy.
			snap, err := ctl.Snapshot()
			if err != nil || !snap.Consistent || snap.Proxy != proxyctl.ProxyOn {
				report("l3_unknown", obs.F("action", "nessuna"), obs.F("err", err))
				continue
			}
			pending = startL3Check(snap.Generation, checkOutage)
		}
	}
}

// confirmL3Failure keeps the L3 debounce testable without invoking curl or
// mutating the macOS proxy state.
func confirmL3Failure(streak int, v verdict) (next int, confirmed bool) {
	if v.state != "l3_autoheal" {
		return 0, false
	}
	next = streak + 1
	return next, next >= l3FailuresRequired
}

// outcome e' cosa e' successo davvero quando il guard ha provato ad agire.
// "proxy_off" si scrive solo se il proxy e' stato spento sul serio.
type outcome struct {
	action string
	err    error
}

func (o outcome) errText() string {
	if o.err == nil {
		return ""
	}
	return o.err.Error()
}

// applyVerdict esegue il verdetto L3 tramite il coordinatore, ripresentando la
// generation catturata prima delle sonde. Se non corrisponde piu', la
// decisione e' vecchia: si scarta e si riprova al giro dopo con sonde fresche.
func applyVerdict(ctl *proxyctl.Controller, v verdict, gen uint64) outcome {
	if !v.disable {
		return outcome{action: "nessuna"}
	}
	res, err := ctl.Disable(proxyctl.Request{
		Kind:             proxyctl.KindSafety,
		Reason:           v.state,
		ExpectGeneration: gen,
	})
	switch {
	case errors.Is(err, proxyctl.ErrStaleGeneration):
		return outcome{action: "stale", err: err}
	case err != nil && !res.Applied:
		return outcome{action: "fallita", err: err}
	case err != nil:
		return outcome{action: "proxy_off_parziale", err: err}
	default:
		return outcome{action: "proxy_off"}
	}
}

// safetyOff e' lo spegnimento dei livelli L1 e L2. La loro prova e' istantanea
// (heartbeat fermo, porta chiusa), non nasce da una sonda lunga: non c'e'
// nessuna generation da ripresentare, e non ci sono condizioni da rispettare.
func safetyOff(ctl *proxyctl.Controller, reason string) outcome {
	res, err := ctl.Disable(proxyctl.Request{Kind: proxyctl.KindSafety, Reason: reason})
	switch {
	case err != nil && !res.Applied:
		return outcome{action: "fallita", err: err}
	case err != nil:
		return outcome{action: "proxy_off_parziale", err: err}
	default:
		return outcome{action: "proxy_off"}
	}
}

func httpOKViaSocks(ctx context.Context) bool {
	return probe.CheckConnectivity(ctx, daemonAddr).Reachable
}

func httpOKDirect(ctx context.Context) bool {
	return probe.CheckConnectivity(ctx, "").Reachable
}

// reachableByIPViaSocks talks to a literal IP, so it needs no name resolution.
// Combined with the checks above it separates "la rete e' giu'" da "i nomi non
// si risolvono", che sono guasti diversi e vanno trattati in modo diverso.
func reachableByIPViaSocks(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(parent, 2500*time.Millisecond)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/bin/curl", "--socks5-hostname", "127.0.0.1:1080",
		"-s", "--connect-timeout", "1", "--max-time", "2",
		"-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/").Output()
	code := strings.TrimSpace(string(out))
	return code != "" && code != "000"
}

type verdict struct {
	disable bool
	// state e' il nome stabile della condizione: si conta e si cerca nei log
	// anche quando il messaggio per l'umano cambia.
	state string
	msg   string
}

// classifyOutage decide cosa fare quando il percorso del proxy non risponde.
// La regola non cambia: il guard puo' solo spegnere, e spegne solo quando ha la
// prova che senza proxy si naviga e con il proxy no. Il caso nuovo e' il DNS di
// sistema avvelenato (un tethering senza piu' traffico che risponde NXDOMAIN a
// tutto): li' la rete per IP e' viva, la diretta e' morta quanto il proxy, e
// spegnere il proxy toglie l'unico componente capace di risolvere altrove.
func classifyOutage(viaProxy, direct, proxyByIP bool) verdict {
	switch {
	case viaProxy:
		return verdict{state: "ok", msg: "proxy on, internet verificato"}
	case direct:
		return verdict{disable: true, state: "l3_autoheal",
			msg: "SLB bloccava internet, proxy spento e connessione ripristinata"}
	case proxyByIP:
		return verdict{state: "dns_poisoned",
			msg: "i nomi non si risolvono ma la rete per IP e' viva: proxy acceso, risolve lui"}
	default:
		return verdict{state: "no_internet", msg: "nessun internet ne' via proxy ne' diretto: non tocco"}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
