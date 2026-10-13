package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/api"
	"github.com/shaun/smartlb-mac/internal/budget"
	"github.com/shaun/smartlb-mac/internal/classify"
	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/logfile"
	"github.com/shaun/smartlb-mac/internal/netcfg"
	"github.com/shaun/smartlb-mac/internal/netenv"
	"github.com/shaun/smartlb-mac/internal/netwatch"
	"github.com/shaun/smartlb-mac/internal/obs"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/proxy"
	"github.com/shaun/smartlb-mac/internal/proxyctl"
	"github.com/shaun/smartlb-mac/internal/rules"
	"github.com/shaun/smartlb-mac/internal/sysproxy"
	"github.com/shaun/smartlb-mac/internal/traffic"
)

// logOut e' la destinazione dei log: il file con rotazione se disponibile,
// altrimenti stderr come prima.
var logOut io.Writer = os.Stderr

func main() {
	interval := flag.Duration("interval", time.Second, "probe interval")
	window := flag.Duration("window", 10*time.Second, "scoreboard window")
	printEvery := flag.Duration("print", 0, "table print interval (0=off)")
	socksAddr := flag.String("socks", "127.0.0.1:1080", "SOCKS5 listen addr")
	statusAddr := flag.String("status", "127.0.0.1:8473", "HTTP status/dashboard endpoint")
	strategy := flag.String("strategy", "balanced", "balanced|latency|bandwidth|stability")
	cellCapGB := flag.Float64("cellcap", 0, "monthly cap (GB) on cellular interfaces, 0=unlimited (0 legge ~/.config/smartlb/cellcap-gb)")
	manageNet := flag.Bool("manage-netcfg", true, "da' resolver pubblici espliciti ai servizi tethering")
	manageOrder := flag.Bool("manage-order", false, "riordina i servizi di rete mettendo il tethering per ultimo (SPENTO: l'ordine lo decide l'utente, il tethering deve stare sopra per avviarsi)")
	protectRoute := flag.Bool("protect-native-route", true, "devia il traffico nativo da qualsiasi link non verificato verso un link verificato")
	flag.BoolVar(protectRoute, "protect-tether-route", true, "alias compatibile di protect-native-route")
	logPath := flag.String("log", filepath.Join(logfile.Dir(), "smartlbd.log"), "file di log con rotazione")
	logMaxMB := flag.Int64("logmax", 8, "dimensione massima del log in MB prima della rotazione")
	snapshotEvery := flag.Duration("snapshot", time.Minute, "ogni quanto scrivere lo stato completo nel log (0=mai)")
	logConns := flag.Bool("log-conns", true, "scrive una riga per connessione (spegnilo per tenere solo aggregati ed errori)")
	watchNet := flag.Bool("watch-net", true, "ascolta le variazioni di rete di macOS invece di aspettare il giro periodico")
	discoverEvery := flag.Duration("discover", 10*time.Second, "rete di sicurezza: riscoperta periodica delle interfacce")
	flag.Parse()

	// Il log gira su un file con tetto: un guasto di rete rumoroso non deve piu'
	// poter scrivere decine di MB come il 2026-08-06.
	if *logPath != "" {
		if lw, err := logfile.Open(*logPath, *logMaxMB<<20); err == nil {
			log.SetOutput(lw)
			defer lw.Close()
			logOut = lw
			fmt.Fprintf(os.Stderr, "log su %s (max %d MB, 1 backup)\n", lw.Path(), *logMaxMB)
		} else {
			fmt.Fprintf(os.Stderr, "log su file non disponibile (%v): resto su stderr\n", err)
		}
	}

	events := obs.New(logOut, "smartlbd")
	counters := obs.NewCounters()
	events.Event("start", obs.F("pid", os.Getpid()), obs.F("socks", *socksAddr),
		obs.F("status", *statusAddr), obs.F("strategy", *strategy), obs.F("log", *logPath))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigs
		fmt.Fprintln(os.Stderr, "\nshutting down, clearing system proxy")
		// Il daemon che se ne va e' la stessa condizione del livello L2 del
		// guard: senza SOCKS in ascolto il proxy di sistema blocca il Mac. Si
		// passa dal coordinatore per non correre con guard e app, e l'esito si
		// scrive per quello che e' invece di darlo per scontato come prima.
		action, errText := "proxy di sistema spento", ""
		// Host e porta non servono: da qui si spegne soltanto.
		ctl, err := proxyctl.New(proxyctl.Options{})
		if err != nil {
			action, errText = "spegnimento non riuscito", err.Error()
		} else if res, derr := ctl.Disable(proxyctl.Request{
			Kind: proxyctl.KindSafety, Reason: "daemon_shutdown",
		}); derr != nil {
			errText = derr.Error()
			if !res.Applied {
				action = "spegnimento non riuscito"
			} else {
				action = "proxy spento con errori"
			}
		}
		events.Event("shutdown", obs.F("signal", sig.String()), obs.F("action", action),
			obs.F("err", errText))
		if errText != "" {
			fmt.Fprintf(os.Stderr, "attenzione: %s (%s)\n", action, errText)
		}
		cancel()
	}()

	board := probe.NewScoreboard(*window)
	paths := &probe.Paths{}
	p := probe.New(board)
	p.Paths = paths
	p.Interval = *interval
	routeWake := make(chan struct{}, 1)
	wakeRoute := func() {
		select {
		case routeWake <- struct{}{}:
		default:
		}
	}
	p.OnInternetCheck = func(i iface.Interface, t probe.Target, err error, elapsed time.Duration) {
		events.Event("internet_probe", obs.F("iface", i.Name), obs.F("epoch", i.Epoch), obs.F("target", t.Name),
			obs.F("ok", err == nil), obs.F("class", obs.Class(err)), obs.F("elapsed", elapsed))
	}
	bw := probe.NewBandwidthProber(board)
	bw.Paths = paths
	meter := probe.NewPassiveMeter(board)
	meter.Paths = paths
	meter.Start()
	defer meter.Stop()

	engine := policy.NewEngine(board)
	engine.Default = policy.Strategy(*strategy)

	cls := classify.New("smartlbd")
	cls.Start(2 * time.Second)

	bud := budget.New(func() string { return budget.MonthKey(time.Now()) })
	// Telemetria in-memory limitata di questa esecuzione (byte per interfaccia
	// ed esiti di dial osservati), separata dal budget mensile persistito.
	traf := traffic.New()
	var curSSID atomic.Value
	curSSID.Store("")

	var (
		refreshMu sync.Mutex
		mu        sync.RWMutex
		current   []iface.Interface
		srv       *proxy.Server
	)
	getIfaces := func() []iface.Interface {
		mu.RLock()
		defer mu.RUnlock()
		out := make([]iface.Interface, len(current))
		copy(out, current)
		return out
	}
	refreshIfaces := func() []iface.Interface {
		refreshMu.Lock()
		defer refreshMu.Unlock()
		ifs, err := iface.Discover()
		if err != nil {
			events.Event("iface_discover_error", obs.F("err", err))
			return getIfaces()
		}
		before := getIfaces()
		ssid, _ := curSSID.Load().(string)
		for n := range ifs {
			if strings.Contains(strings.ToLower(ifs[n].HardwarePort), "wi-fi") {
				ifs[n].Network = ssid
			}
		}
		changed := false
		ifs = paths.Reconcile(ifs, func(name string) {
			changed = true
			board.Forget(name)
			engine.ResetPath(name)
			if srv != nil {
				srv.ResetPath(name)
			}
			old := interfaceNamed(before, name)
			events.Event("iface_epoch", obs.F("iface", name), obs.F("was_ip", old.IPv4))
		})
		mu.Lock()
		current = ifs
		mu.Unlock()
		if changed {
			select {
			case p.Wake <- struct{}{}:
			default:
			}
			wakeRoute()
		}
		out := make([]iface.Interface, len(ifs))
		copy(out, ifs)
		return out
	}
	portFor := func(name string) string {
		mu.RLock()
		defer mu.RUnlock()
		for _, i := range current {
			if i.Name == name {
				return i.HardwarePort
			}
		}
		return ""
	}
	// Nota: "usb" da solo diceva cellulare anche per un adattatore ethernet
	// USB, che avrebbe preso il tetto dati di un telefono.
	isCellular := func(name string) bool {
		hp := strings.ToLower(portFor(name))
		return strings.Contains(hp, "iphone") || strings.Contains(hp, "ipad") ||
			strings.Contains(hp, "cellular") || strings.Contains(hp, "bluetooth pan") ||
			strings.Contains(hp, "modem")
	}

	// Tetto dati sulle interfacce metered. Il valore arriva dal flag oppure, se
	// il flag e' zero, da ~/.config/smartlb/cellcap-gb, riletto ogni cinque
	// secondi: cambiare il tetto non richiede ne' rebuild ne' riavvio.
	capGB := func() float64 {
		if *cellCapGB > 0 {
			return *cellCapGB
		}
		data, err := os.ReadFile(cellCapPath())
		if err != nil {
			return 0
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
		if err != nil || v < 0 {
			return 0
		}
		return v
	}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		lastCap := float64(-1)
		apply := func() {
			gb := capGB()
			capBytes := int64(gb * 1024 * 1024 * 1024)
			for _, i := range getIfaces() {
				if isCellular(i.Name) {
					bud.SetCap(i.Name, capBytes)
				}
			}
			if gb != lastCap {
				events.Event("cellcap", obs.F("gb", gb), obs.F("source", capSource(*cellCapGB)))
				lastCap = gb
			}
		}
		apply()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				apply()
			}
		}
	}()

	// L'ordine dei servizi lo decide l'utente: su questo Mac il tethering deve
	// stare sopra il Wi-Fi, altrimenti l'hotspot dell'iPhone non si avvia. Il
	// prezzo e' che macOS affida al telefono la route di default e il resolver
	// di sistema. SOCKS lega i socket alla NIC scelta; il route guard protegge
	// anche DNS/UDP e applicazioni native da qualsiasi link non verificato. Al
	// servizio tethering si danno resolver pubblici espliciti.
	if *manageNet || *manageOrder {
		go func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			apply := func() {
				if *manageOrder {
					if order, err := netcfg.EnsureNonTetherFirst(); err != nil {
						events.Event("netcfg_error", obs.F("what", "ordine"), obs.F("err", err))
					} else if order != nil {
						events.Event("netcfg_order", obs.F("order", order))
					}
				}
				if *manageNet {
					if changed, err := netcfg.EnsureTetherResolvers(); err != nil {
						events.Event("netcfg_error", obs.F("what", "dns"), obs.F("err", err))
					} else if len(changed) > 0 {
						events.Event("netcfg_tether_dns", obs.F("services", changed))
					}
				}
			}
			apply()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					apply()
				}
			}
		}()
	}

	// Per-SSID dynamic base strategy.
	var baseStrat atomic.Value
	baseStrat.Store(policy.Strategy(*strategy))
	startSSID := func() {
		go func() {
			t := time.NewTicker(4 * time.Second)
			defer t.Stop()
			refresh := func() {
				ssid := netenv.SSID()
				previous, _ := curSSID.Load().(string)
				curSSID.Store(ssid)
				if ssid != "" && ssid != previous {
					refreshIfaces()
				}
				st := policy.Strategy(*strategy)
				if prof := netenv.ProfileFor(ssid); prof != nil && prof.Strategy != "" {
					st = policy.Strategy(prof.Strategy)
				}
				baseStrat.Store(st)
			}
			refresh()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					refresh()
				}
			}
		}()
	}

	// Scoperta delle interfacce: la sveglia arriva da macOS sul routing socket,
	// il giro periodico resta solo come rete di sicurezza. Prima era ogni
	// secondo, cioe' un processo networksetup al secondo tutto il giorno, e
	// comunque troppo lento nei due secondi che contano davvero.
	startDiscovery := func() {
		go func() {
			t := time.NewTicker(*discoverEvery)
			defer t.Stop()
			refreshIfaces()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					refreshIfaces()
				}
			}
		}()
		if *watchNet {
			go netwatch.Watch(ctx, 250*time.Millisecond, func(kind string) {
				before := ifaceNames(getIfaces())
				after := ifaceNames(refreshIfaces())
				select {
				case p.Wake <- struct{}{}:
				default:
				}
				ev := []obs.KV{obs.F("why", kind), obs.F("links", strings.Join(after, ","))}
				if strings.Join(before, ",") != strings.Join(after, ",") {
					ev = append(ev, obs.F("was", strings.Join(before, ",")))
				}
				events.Event("net_change", ev...)
			})
		}
	}

	// Persist budget periodically.
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				bud.Persist()
				return
			case <-t.C:
				bud.Persist()
			}
		}
	}()

	loadRules := func() *rules.Set { return rules.Load() }

	if *socksAddr != "" {
		srv = &proxy.Server{
			Paths:  paths,
			Engine: engine, Ifaces: getIfaces, RefreshIfaces: refreshIfaces,
			Strategy: policy.Strategy(*strategy),
			Logger:   log.New(logOut, "[socks] ", log.LstdFlags|log.Lmicroseconds),
			Obs:      events, Stats: counters, LogConns: *logConns, Meter: meter,
			Classify: cls, Rules: loadRules, Budget: bud, Cellular: isCellular,
			BaseStrategy: func() policy.Strategy { return baseStrat.Load().(policy.Strategy) },
			Traffic:      traf,
		}
		p.OnRound = func(i iface.Interface, successes, total int) {
			srv.ObserveRound(i, successes, total)
			wakeRoute()
		}
		go func() {
			if err := srv.ListenAndServe(ctx, *socksAddr); err != nil {
				events.Event("socks_error", obs.F("err", err))
			}
		}()
	}
	// Publish the fully initialized server before any discovery/probe callback.
	refreshIfaces()
	startDiscovery()
	startSSID()
	go p.Run(ctx, getIfaces)
	// Large speed tests can exhaust a tether allowance themselves. Cellular
	// capacity is observed passively; excluded paths receive only small proofs.
	bw.Skip = func(i iface.Interface) bool {
		return isCellular(i.Name) || (srv != nil && srv.PathHealth(i.Name) != "active")
	}
	go bw.Run(ctx, getIfaces)
	var routeGuard *netcfg.RouteGuard
	var routeStopped chan struct{}
	if *protectRoute && !*manageOrder {
		home, err := os.UserHomeDir()
		if err == nil {
			routeGuard, err = netcfg.NewRouteGuard(filepath.Join(home, ".config", "smartlb", "route-bypass.json"))
		}
		if err != nil {
			events.Event("route_guard_error", obs.F("err", err))
		}
		if routeGuard != nil {
			routeStopped = make(chan struct{})
			defer func() { cancel(); <-routeStopped }()
			go func() {
				defer close(routeStopped)
				defer func() {
					if err := routeGuard.Close(); err != nil {
						events.Event("route_cleanup_error", obs.F("err", err))
					}
				}()
				ticker := time.NewTicker(time.Second)
				defer ticker.Stop()
				var previous netcfg.RouteGuardStatus
				step := func() {
					var paths []netcfg.RoutePath
					for _, i := range getIfaces() {
						st := board.Stats(i.Name)
						verified := st.Count >= 3 && st.Loss < 0.45 && !st.Last.IsZero() && time.Since(st.Last) <= 4*time.Second
						unusable := st.Count > 0 && (st.Loss >= 0.45 || time.Since(st.Last) > 8*time.Second)
						if srv != nil {
							health := srv.PathHealth(i.Name)
							verified = verified && health == "active"
							unusable = unusable || health == "suspect" || health == "quarantined"
						}
						paths = append(paths, netcfg.RoutePath{Device: i.Name, Tether: isCellular(i.Name), Score: st.Score, Verified: verified, Unusable: unusable})
					}
					_ = routeGuard.Step(paths, netcfg.DefaultRouteIface())
					next := routeGuard.Status()
					if next != previous {
						events.Event("native_route", obs.F("iface", next.NativeIface), obs.F("protected", next.Active),
							obs.F("fallback", next.FallbackIface), obs.F("failed", next.FailedIface), obs.F("reason", next.Reason), obs.F("err", next.Error))
						previous = next
					}
				}
				step()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						step()
					case <-routeWake:
						step()
					}
				}
			}()
		}
	}
	if *statusAddr != "" {
		prov := &api.Provider{
			RTTMetric: func() string { return "https_data_transfer" },
			Ifaces:    getIfaces, Board: board, Budget: bud,
			SSID:     func() string { s, _ := curSSID.Load().(string); return s },
			Strategy: func() string { return string(baseStrat.Load().(policy.Strategy)) },
			Cellular: isCellular,
		}
		if routeGuard != nil {
			prov.RouteProtection = routeGuard.Status
		}
		if srv != nil {
			// L'app deve poter dire perche' sta funzionando: DNS di sistema
			// aggirato, oppure un link in quarantena perche' ha fallito davvero.
			prov.DNSFallback = srv.SystemResolverDegraded
			prov.Quarantined = srv.Quarantined
			prov.Health = srv.PathHealth
		}
		// In riserva: link sano ma troppo peggiore del migliore per prendersi
		// traffico utente. Resta pronto per il failover.
		prov.Standby = func(name string) bool { return engine.Standby(name, getIfaces()) }
		prov.Shares = engine.Shares
		prov.Traffic = traf.Snapshot
		go func() {
			if err := api.ListenAndServe(ctx, *statusAddr, prov); err != nil && ctx.Err() == nil {
				events.Event("status_error", obs.F("err", err))
			}
		}()
	}

	// Foto periodica dello stato piu' gli aggregati della finestra. E' la riga
	// che il 2026-08-06 non c'era e che avrebbe raccontato l'incidente da sola:
	// route di default sul telefono, resolver del telefono, quote di traffico.
	if *snapshotEvery > 0 {
		go func() {
			t := time.NewTicker(*snapshotEvery)
			defer t.Stop()
			// L'ambiente si fotografa a campi separati: quando cambia si vede
			// subito CHE COSA e' cambiato, non due stringhe da confrontare a
			// occhio. La prima lettura arma soltanto il confronto.
			var lastRoute, lastResolvers, lastIfaces string
			primed := false
			checkEnv := func() {
				route := netcfg.DefaultRouteIface()
				resolvers := strings.Join(netcfg.SystemResolvers(), ",")
				ifs := strings.Join(ifaceNames(getIfaces()), ",")
				if primed && route == lastRoute && resolvers == lastResolvers && ifs == lastIfaces {
					return
				}
				if primed {
					fields := []obs.KV{}
					if route != lastRoute {
						fields = append(fields, obs.F("default_iface", lastRoute+"->"+route))
					}
					if resolvers != lastResolvers {
						fields = append(fields, obs.F("resolvers", lastResolvers+" -> "+resolvers))
					}
					if ifs != lastIfaces {
						fields = append(fields, obs.F("links", lastIfaces+" -> "+ifs))
					}
					events.Event("env_change", fields...)
				}
				lastRoute, lastResolvers, lastIfaces, primed = route, resolvers, ifs, true
			}
			// La foto si scrive quando c'e' qualcosa da dire: traffico nella
			// finestra, oppure uno stato diverso dall'ultima volta. Se il Mac sta
			// fermo con un collegamento solo basta una riga ogni tanto, altrimenti
			// il log e' fatto all'85% di foto identiche e la rotazione mangia i
			// giorni in cui e' successo qualcosa.
			const quietSnapshot = 10 * time.Minute
			lastSig, lastSnap := "", time.Time{}
			snapshot := func() {
				ifs := getIfaces()
				dnsFallback := false
				if srv != nil {
					dnsFallback = srv.SystemResolverDegraded()
				}
				ssid, _ := curSSID.Load().(string)
				proxyOn := sysproxy.AnySocksEnabled()
				route := netcfg.DefaultRouteIface()
				resolvers := netcfg.SystemResolvers()
				shares := engine.Shares()

				type linkLine struct {
					i     iface.Interface
					st    probe.Stats
					state string
				}
				links := make([]linkLine, 0, len(ifs))
				sig := fmt.Sprintf("%v|%s|%s|%v|%s", proxyOn, route, strings.Join(resolvers, ","), dnsFallback, ssid)
				for _, i := range ifs {
					st := board.Stats(i.Name)
					state := "active"
					if srv != nil {
						state = srv.PathHealth(i.Name)
					}
					switch {
					case state != "active":
					case srv != nil && srv.Quarantined(i.Name):
						state = "quarantined"
					case engine.Standby(i.Name, ifs):
						state = "standby"
					}
					links = append(links, linkLine{i: i, st: st, state: state})
					// L'RTT si arrotonda a scaglioni: un millisecondo di differenza
					// non e' una notizia e non deve far ripartire la scrittura.
					sig += fmt.Sprintf("|%s:%s:%d:%d", i.Name, state,
						st.RTT.Milliseconds()/25, int(st.Loss*4))
				}

				fields, active := counters.Drain()
				if !active && sig == lastSig && time.Since(lastSnap) < quietSnapshot {
					return
				}
				lastSig, lastSnap = sig, time.Now()

				events.Event("snapshot",
					obs.F("proxy", onOff(proxyOn)),
					obs.F("default_iface", route),
					obs.F("resolvers", resolvers),
					obs.F("dns_fallback", dnsFallback),
					obs.F("strategy", string(baseStrat.Load().(policy.Strategy))),
					obs.F("ssid", ssid),
					obs.F("links", len(ifs)))
				for _, l := range links {
					events.Event("link", obs.F("iface", l.i.Name), obs.F("port", l.i.HardwarePort),
						obs.F("ip", l.i.IPv4.String()), obs.F("state", l.state),
						obs.F("rtt", l.st.RTT), obs.F("jitter", l.st.Jitter),
						obs.F("loss", l.st.Loss), obs.F("bw_mbps", l.st.BwMbps),
						obs.F("share_pct", shares[l.i.Name]), obs.F("samples", l.st.Count),
						obs.F("cellular", isCellular(l.i.Name)),
						obs.F("used_gb", float64(bud.Used(l.i.Name))/(1024*1024*1024)))
				}
				if active {
					events.Event("stats", fields...)
				}
			}

			// La prima foto si aspetta qualche secondo: appena avviati le
			// interfacce non sono ancora state scoperte e uscirebbe una riga
			// che dice zero collegamenti senza che sia vero.
			warmup := time.NewTimer(5 * time.Second)
			defer warmup.Stop()
			// L'ambiente si controlla piu' spesso della foto completa: un
			// cambio di route o di resolver e' esattamente il momento da datare.
			envTick := time.NewTicker(5 * time.Second)
			defer envTick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-warmup.C:
					checkEnv()
					snapshot()
				case <-envTick.C:
					checkEnv()
				case <-t.C:
					snapshot()
				}
			}
		}()
	}

	if *printEvery > 0 {
		pt := time.NewTicker(*printEvery)
		defer pt.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-pt.C:
				printTable(getIfaces(), board)
			}
		}
	}
	<-ctx.Done()
}

// readdressedIfaces returns interfaces that kept their name but changed their
// effective socket identity. DHCP renewals and Wi-Fi roams do exactly this;
// comparing names alone leaves stale failure samples and quarantines alive.
func readdressedIfaces(before, after []iface.Interface) []iface.Interface {
	oldByName := make(map[string]iface.Interface, len(before))
	for _, old := range before {
		oldByName[old.Name] = old
	}
	changed := make([]iface.Interface, 0)
	for _, current := range after {
		old, ok := oldByName[current.Name]
		if !ok {
			continue
		}
		if old.Index != current.Index || !old.IPv4.Equal(current.IPv4) {
			changed = append(changed, current)
		}
	}
	return changed
}

func interfaceNamed(ifaces []iface.Interface, name string) iface.Interface {
	for _, ifc := range ifaces {
		if ifc.Name == name {
			return ifc
		}
	}
	return iface.Interface{}
}

// capSource dice da dove arriva il tetto dati, cosi' non si finisce a cercare
// per mezz'ora perche' il valore non e' quello del file.
func capSource(flagGB float64) string {
	if flagGB > 0 {
		return "flag"
	}
	return cellCapPath()
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func ifaceNames(ifs []iface.Interface) []string {
	out := make([]string, 0, len(ifs))
	for _, i := range ifs {
		out = append(out, i.Name)
	}
	return out
}

// cellCapPath e' il file con il tetto mensile in GB, accanto a usage.json.
func cellCapPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "/tmp"
	}
	return filepath.Join(home, ".config", "smartlb", "cellcap-gb")
}

func printTable(ifs []iface.Interface, board *probe.Scoreboard) {
	sort.Slice(ifs, func(i, j int) bool { return ifs[i].Name < ifs[j].Name })
	for _, i := range ifs {
		s := board.Stats(i.Name)
		fmt.Printf("%-6s %-12s rtt=%v loss=%.0f%% bw=%.0f n=%d\n",
			i.Name, i.HardwarePort, s.RTT, s.Loss*100, s.BwMbps, s.Count)
	}
}
