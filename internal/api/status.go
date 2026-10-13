package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"time"

	"github.com/shaun/smartlb-mac/internal/budget"
	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/netcfg"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/traffic"
)

type Provider struct {
	RTTMetric       func() string
	RouteProtection func() netcfg.RouteGuardStatus
	Ifaces          func() []iface.Interface
	Board           *probe.Scoreboard
	Budget          *budget.Budget
	SSID            func() string
	Strategy        func() string
	Cellular        func(name string) bool
	DNSFallback     func() bool
	Quarantined     func(name string) bool
	Health          func(name string) string
	Standby         func(name string) bool
	Shares          func() map[string]float64
	// Traffic returns the current bounded, in-memory telemetry snapshot: real
	// SOCKS bytes per interface and observed dial outcomes since this daemon
	// started. nil (or a nil func) means an older daemon build without this
	// capability; the JSON simply omits the new fields rather than fabricating
	// zeros.
	Traffic func() *traffic.Snapshot
}

type IfaceStatus struct {
	Health       string  `json:"health,omitempty"`
	SampleAgeMs  int64   `json:"sample_age_ms"`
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
	Cellular     bool    `json:"cellular"`
	UsedBytes    int64   `json:"used_bytes"`
	CapBytes     int64   `json:"cap_bytes"`
	Quarantined  bool    `json:"quarantined"`
	// Standby: sano e pronto, ma troppo peggiore del migliore per prendersi
	// traffico utente. Serve al failover, non alla navigazione di adesso.
	Standby bool `json:"standby"`
	// SharePct: quota delle SCELTE di policy dell'ultimo minuto finite qui.
	// Campo storico mantenuto per compatibilita': conta dove la policy ha
	// puntato, non necessariamente il socket che poi si e' davvero stabilito
	// (un failover puo' far vincere un'altra interfaccia). Per il traffico
	// realmente passato, vedi UpBytes/DownBytes/BytesSharePct; per la quota
	// dei socket davvero stabiliti vedi ConnSharePct.
	SharePct float64 `json:"share_pct"`
	// UpBytes/DownBytes: byte SOCKS realmente scritti su questa interfaccia
	// dall'avvio del daemon (StartedAt), non l'intero traffico del Mac.
	UpBytes   int64 `json:"up_bytes"`
	DownBytes int64 `json:"down_bytes"`
	// BytesSharePct/ConnSharePct: quota reale nella finestra rolling (vedi
	// Telemetry.WindowSeconds). nil quando la finestra non ha traffico o
	// connessioni misurabili: assenza dichiarata, non uno zero inventato.
	BytesSharePct *float64 `json:"bytes_share_pct,omitempty"`
	ConnSharePct  *float64 `json:"conn_share_pct,omitempty"`
}

// TelemetryStatus e' l'istantanea degli esiti di dial osservati e dei byte
// complessivi da quando il daemon e' partito. Assente nella risposta se il
// daemon non espone telemetria (build precedente): il client deve trattarla
// come non disponibile, non come zero.
type TelemetryStatus struct {
	StartedAt time.Time `json:"started_at"`
	// WindowSeconds e' l'ampiezza della finestra rolling usata per
	// BytesSharePct/ConnSharePct in ogni IfaceStatus.
	WindowSeconds int   `json:"window_seconds"`
	Attempts      int64 `json:"attempts"`
	Successes     int64 `json:"successes"`
	// Failures conta solo i tentativi finiti senza nessun percorso utilizzabile.
	// Non include cancellazioni pure ne' i blocchi DNS sinkhole voluti.
	Failures int64 `json:"failures"`
	// Recovered: il percorso scelto dalla policy aveva gia' segnalato un errore
	// osservato e un'alternativa (o il fallback IPv6 diretto) ha avuto successo.
	Recovered int64 `json:"recovered"`
	// HedgeWins: un'alternativa ha risposto per prima mentre il percorso scelto
	// era ancora in corso (non aveva ancora fallito): non e' un recupero da
	// un guasto, e' un primario sano ma piu' lento battuto dall'hedge.
	HedgeWins int64 `json:"hedge_wins"`
	Cancelled int64 `json:"cancelled"`
	Blocked   int64 `json:"blocked"`
	// LastRecoveryMs: durata dell'ultimo recupero osservato, dall'inizio del
	// dial al socket alternativo riuscito. E' un tempo di recupero della
	// connessione TCP, non una misura di downtime fisico. nil finche' non se
	// n'e' osservato nessuno.
	LastRecoveryMs *float64 `json:"last_recovery_ms,omitempty"`
}

type Status struct {
	RTTMetric       string                   `json:"rtt_metric,omitempty"`
	RouteProtection *netcfg.RouteGuardStatus `json:"route_protection,omitempty"`
	Time            time.Time                `json:"time"`
	SSID            string                   `json:"ssid"`
	Strategy        string                   `json:"strategy"`
	Month           string                   `json:"month"`
	// DNSFallback e' vero quando il resolver di macOS e' stato aggirato di
	// recente perche' non rispondeva nulla di usabile.
	DNSFallback bool          `json:"dns_fallback"`
	Ifaces      []IfaceStatus `json:"ifaces"`
	// Telemetry e' assente quando il daemon non la espone: vedi TelemetryStatus.
	Telemetry *TelemetryStatus `json:"telemetry,omitempty"`
}

func (p *Provider) status() Status {
	out := Status{Time: time.Now()}
	if p.RTTMetric != nil {
		out.RTTMetric = p.RTTMetric()
	}
	if p.RouteProtection != nil {
		status := p.RouteProtection()
		out.RouteProtection = &status
	}
	if p.SSID != nil {
		out.SSID = p.SSID()
	}
	if p.Strategy != nil {
		out.Strategy = p.Strategy()
	}
	if p.DNSFallback != nil {
		out.DNSFallback = p.DNSFallback()
	}
	var used, caps map[string]int64
	if p.Budget != nil {
		out.Month, used, caps = p.Budget.Snapshot()
	}
	var shares map[string]float64
	if p.Shares != nil {
		shares = p.Shares()
	}
	var trafficSnap *traffic.Snapshot
	if p.Traffic != nil {
		trafficSnap = p.Traffic()
	}
	if trafficSnap != nil {
		out.Telemetry = &TelemetryStatus{
			StartedAt:      trafficSnap.StartedAt,
			WindowSeconds:  trafficSnap.WindowSeconds,
			Attempts:       trafficSnap.Attempts,
			Successes:      trafficSnap.Successes,
			Failures:       trafficSnap.Failures,
			Recovered:      trafficSnap.Recovered,
			HedgeWins:      trafficSnap.HedgeWins,
			Cancelled:      trafficSnap.Cancelled,
			Blocked:        trafficSnap.Blocked,
			LastRecoveryMs: trafficSnap.LastRecoveryMs,
		}
	}
	known := map[string]bool{}
	for _, i := range p.Ifaces() {
		s := p.Board.Stats(i.Name)
		st := IfaceStatus{
			SampleAgeMs: -1,
			Name:        i.Name, HardwarePort: i.HardwarePort, IPv4: i.IPv4.String(), Index: i.Index,
			RTTms:    float64(s.RTT.Microseconds()) / 1000.0,
			JitterMs: float64(s.Jitter.Microseconds()) / 1000.0,
			Loss:     s.Loss, Score: s.Score, Samples: s.Count, BwMbps: s.BwMbps,
		}
		if !s.Last.IsZero() {
			st.SampleAgeMs = time.Since(s.Last).Milliseconds()
		}
		if p.Health != nil {
			st.Health = p.Health(i.Name)
		}
		if st.Health == "active" && (st.SampleAgeMs < 0 || st.SampleAgeMs > 4000 || st.Samples < 3) {
			st.Health = "probing"
		}
		if p.Cellular != nil {
			st.Cellular = p.Cellular(i.Name)
		}
		if used != nil {
			st.UsedBytes = used[i.Name]
		}
		if caps != nil {
			st.CapBytes = caps[i.Name]
		}
		if p.Quarantined != nil {
			st.Quarantined = p.Quarantined(i.Name)
		}
		if p.Standby != nil {
			st.Standby = p.Standby(i.Name)
		}
		if shares != nil {
			st.SharePct = shares[i.Name]
		}
		if trafficSnap != nil {
			if it, ok := trafficSnap.Ifaces[i.Name]; ok {
				st.UpBytes, st.DownBytes = it.UpBytes, it.DownBytes
				st.BytesSharePct, st.ConnSharePct = it.BytesSharePct, it.ConnSharePct
			}
		}
		known[i.Name] = true
		out.Ifaces = append(out.Ifaces, st)
	}
	// Traffic can carry paths that are not physical interfaces reported by
	// Ifaces(), most notably the unbound IPv6 default-route fallback. Give
	// each one its own labelled row instead of leaving it invisible or, worse,
	// folding its bytes silently into Wi-Fi's card.
	if trafficSnap != nil {
		extra := make([]string, 0)
		for name := range trafficSnap.Ifaces {
			if !known[name] {
				extra = append(extra, name)
			}
		}
		sort.Strings(extra)
		for _, name := range extra {
			it := trafficSnap.Ifaces[name]
			out.Ifaces = append(out.Ifaces, IfaceStatus{
				Name: name, HardwarePort: fallbackLabel(name),
				UpBytes: it.UpBytes, DownBytes: it.DownBytes,
				BytesSharePct: it.BytesSharePct, ConnSharePct: it.ConnSharePct,
			})
		}
	}
	return out
}

// fallbackLabel names traffic paths that are not one of the discovered
// physical interfaces, so the UI never has to guess or misattribute them.
func fallbackLabel(name string) string {
	if name == "system-ipv6" {
		return "Percorso IPv6 diretto (fallback)"
	}
	return name
}

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/status", "/":
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(dashboardHTML))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p.status())
	case "/dashboard":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(dashboardHTML))
	default:
		http.NotFound(w, r)
	}
}

func ListenAndServe(ctx context.Context, addr string, p *Provider) error {
	mux := http.NewServeMux()
	mux.Handle("/", p)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(sh)
	}()
	return srv.Serve(ln)
}
