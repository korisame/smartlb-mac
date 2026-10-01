// Package proxy implements a SOCKS5 server that dispatches each outbound TCP
// CONNECT through a per-flow chosen physical interface. No TLS termination,
// no MITM: it just forwards the raw TCP stream out of the selected link, so
// it coexists with content filters (Wipr/AdGuard) without conflict.
package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/budget"
	"github.com/shaun/smartlb-mac/internal/classify"
	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/obs"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/rules"
	"github.com/shaun/smartlb-mac/internal/traffic"
)

const (
	socksVer5      = 0x05
	methodNoAuth   = 0x00
	cmdConnect     = 0x01
	atypIPv4       = 0x01
	atypDomain     = 0x03
	atypIPv6       = 0x04
	repSuccess     = 0x00
	repGeneralErr  = 0x01
	repNetUnreach  = 0x03
	repHostUnreach = 0x04
)

type IfaceProvider func() []iface.Interface
type InterfaceDialer func(context.Context, string, iface.Interface) (net.Conn, error)

type Server struct {
	Now    func() time.Time // test clock for path health only
	Paths  *probe.Paths
	Engine *policy.Engine
	Ifaces IfaceProvider
	// RefreshIfaces performs an immediate physical-interface discovery. It is
	// used only after a bound dial fails, which is exactly the short window in
	// which macOS may have moved from Wi-Fi to tethering while the periodic
	// snapshot still contains the old interface.
	RefreshIfaces IfaceProvider
	DialInterface InterfaceDialer // test hook; nil uses the bound macOS dialer
	Strategy      policy.Strategy // base default (may be SSID-adjusted)
	Logger        *log.Logger
	Obs           *obs.Logger   // eventi strutturati (chiave=valore)
	Stats         *obs.Counters // aggregati della finestra corrente
	LogConns      bool          // una riga per connessione (gli aggregati restano sempre)
	// Ganci di test per la risoluzione dei nomi; a zero si usano quelli reali.
	SystemLookup    systemLookupFunc
	InterfaceLookup ifaceLookupFunc
	Meter           *probe.PassiveMeter
	Classify        *classify.Classifier   // per-app: local port -> process
	Rules           func() *rules.Set      // per-app/host/port -> strategy
	Budget          *budget.Budget         // data accounting + cellular cap
	Cellular        func(name string) bool // reports if an iface is metered (cellular)
	BaseStrategy    func() policy.Strategy // dynamic default (per-SSID), optional
	// Traffic e' la telemetria in-memory limitata di questa esecuzione: byte
	// realmente scritti per interfaccia ed esiti dei dial osservati. E'
	// separata dal budget mensile persistito e non viene mai azzerata dal
	// Drain degli obs.Counters: si azzera solo al riavvio del processo.
	Traffic *traffic.Telemetry
	pathMu  sync.Mutex
	blocked map[string]pathState
	// sysResolverBadUntil arms the parallel DNS fast path for a while after the
	// macOS resolver has been caught answering nothing usable.
	sysResolverBadUntil time.Time
}

// pathState is the circuit breaker memory of one interface. streak survives the
// expiry of until, so a link that keeps failing is quarantined for longer and
// longer instead of being retried as primary every few seconds.
type pathState struct {
	until         time.Time
	streak        int
	lastFail      time.Time
	phase         string
	goodRounds    int
	badRounds     int
	lastRound     time.Time
	recoveryAt    time.Time
	canarySuccess bool
	failedDst     string
	softFailures  int
}

func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = ln.Close() }()
	s.ev("listen", obs.F("addr", addr))
	s.logf("socks5 listening on %s", addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.logf("accept: %v", err)
			continue
		}
		go s.handle(ctx, c)
	}
}

func (s *Server) handle(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	if err := s.handshake(client); err != nil {
		return
	}
	dstHost, dstPort, atyp, err := s.readRequest(client)
	if err != nil {
		writeReply(client, repGeneralErr, atypIPv4, net.IPv4zero, 0)
		return
	}
	flowKey := fmt.Sprintf("%s|%s:%d", client.RemoteAddr().String(), dstHost, dstPort)
	dst := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))

	// Per-app classification -> per-app/host/port rule -> strategy.
	base := s.Strategy
	if s.BaseStrategy != nil {
		if b := s.BaseStrategy(); b != "" {
			base = b
		}
	}
	strategy := base
	app := ""
	if s.Classify != nil {
		if ta, ok := client.RemoteAddr().(*net.TCPAddr); ok {
			app = s.Classify.Process(ta.Port)
		}
	}
	if s.Rules != nil {
		if st := s.Rules().Match(app, dstHost, int(dstPort)); st != "" {
			strategy = policy.Strategy(st)
		}
	}

	ifaces := s.Ifaces()
	// Cellular data budget: drop over-cap metered interfaces from the pool,
	// unless that would leave nothing.
	if s.Budget != nil {
		kept := ifaces[:0:0]
		for _, i := range ifaces {
			if s.Budget.OverCap(i.Name) {
				continue
			}
			kept = append(kept, i)
		}
		if len(kept) > 0 {
			ifaces = kept
		}
	}
	if len(ifaces) == 0 {
		writeReply(client, repNetUnreach, atyp, net.IPv4zero, 0)
		return
	}
	ifaces = s.availableIfaces(ifaces)
	chosen := s.Engine.Decide(flowKey, dst, strategy, ifaces)
	started := time.Now()
	upstream, used, err := s.dialWithFailover(ctx, dst, chosen, ifaces)
	if err != nil {
		class := obs.Class(err)
		// Un sinkhole non e' un guasto: e' il blocco pubblicita' che funziona.
		// Tenerlo separato serve a poter guardare i guasti veri.
		if class == "dns_sinkhole" {
			s.ev("blocked", obs.F("dst", dst), obs.F("app", appOr(app)), obs.F("class", class))
			if s.Stats != nil {
				s.Stats.Blocked(class)
			}
		} else {
			s.ev("dial_fail", obs.F("dst", dst), obs.F("class", class), obs.F("app", appOr(app)),
				obs.F("chosen", chosen.Name), obs.F("tried", ifaceNames(ifaces)),
				obs.F("dur", time.Since(started)), obs.F("err", err))
			if s.Stats != nil {
				s.Stats.Fail(class)
			}
		}
		writeReply(client, repHostUnreach, atyp, net.IPv4zero, 0)
		return
	}
	chosen = used
	defer upstream.Close()
	local := upstream.LocalAddr().(*net.TCPAddr)
	rAtyp := atypIPv4
	rIP := local.IP.To4()
	if rIP == nil {
		rAtyp = atypIPv6
		rIP = local.IP.To16()
	}
	if err := writeReply(client, repSuccess, byte(rAtyp), rIP, uint16(local.Port)); err != nil {
		return
	}
	if s.LogConns {
		s.ev("connect", obs.F("dst", dst), obs.F("iface", chosen.Name), obs.F("port", chosen.HardwarePort),
			obs.F("app", appOr(app)), obs.F("strategy", string(strategy)), obs.F("dur", time.Since(started)))
	}
	// I conteggi si tengono comunque: gli aggregati devono restare veri anche
	// quando la riga per connessione e' spenta.
	if s.Stats != nil {
		s.Stats.Conn(chosen.Name)
	}
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	pipeWithMeter(client, upstream, chosen.Name, s.Meter, s.Budget, s.Traffic, chosen)
}

// dialWithFailover keeps an interface transition from becoming a visible
// outage. The policy choice starts immediately; alternative interfaces start
// 250ms apart and the first successful TCP connection wins. Healthy fast paths
// normally complete before the hedge starts, while a half-dead Wi-Fi cannot
// hold every new connection hostage for several seconds.
func (s *Server) dialWithFailover(ctx context.Context, dst string, chosen iface.Interface, initial []iface.Interface) (net.Conn, iface.Interface, error) {
	started := time.Now()
	if s.Traffic != nil {
		s.Traffic.Attempt()
	}
	candidates := orderedUnique(chosen, initial)
	deadline := time.Now().Add(5 * time.Second)
	rctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	dialDst := dst
	if s.DialInterface == nil {
		var err error
		dialDst, err = s.resolveDestination(rctx, dst, candidates)
		if err != nil {
			s.recordDialOutcome(ctx, err)
			return nil, iface.Interface{}, err
		}
	}

	conn, used, errs := s.raceInterfaces(rctx, dialDst, candidates)
	if conn != nil {
		s.recordDialSuccess(chosen.Name, used.Name, errs, time.Since(started))
		if used.Name != chosen.Name {
			s.ev("failover", obs.F("dst", dst), obs.F("from", chosen.Name), obs.F("to", used.Name),
				obs.F("why", joinFailures(errs)))
			if s.Stats != nil {
				s.Stats.Failover()
			}
		}
		return conn, used, nil
	}

	// If the cached set was stale, refresh immediately and give newly appeared
	// paths the remaining part of the same strict five-second budget.
	if s.RefreshIfaces != nil && time.Now().Before(deadline) {
		fresh := preferCurrent(chosen.Name, s.availableIfaces(s.RefreshIfaces()))
		if !sameInterfaces(candidates, fresh) {
			conn, used, retryErrs := s.raceInterfaces(rctx, dialDst, fresh)
			errs = append(errs, retryErrs...)
			if conn != nil {
				s.recordDialSuccess(chosen.Name, used.Name, errs, time.Since(started))
				s.ev("failover", obs.F("dst", dst), obs.F("from", chosen.Name), obs.F("to", used.Name),
					obs.F("refresh", true), obs.F("why", joinFailures(errs)))
				if s.Stats != nil {
					s.Stats.Failover()
				}
				return conn, used, nil
			}
		}
	}
	// Some macOS clients resolve locally and send an IPv6 literal to SOCKS.
	// iPhone USB often exposes only link-local IPv6, so IPV6_BOUND_IF has no
	// route even though macOS can still reach IPv6 through its active system
	// tunnel/NAT64 path. Preserve connectivity with an unbound default-route
	// fallback; IPv4 traffic remains strictly interface-balanced. This path is
	// accounted under its own "system-ipv6" label, never folded into Wi-Fi or
	// any other physical interface's traffic.
	if destinationIsIPv6(dst) && time.Now().Before(deadline) {
		attempt := time.Until(deadline)
		dctx, cancel := context.WithTimeout(ctx, attempt)
		conn, err := (&net.Dialer{Timeout: attempt}).DialContext(dctx, "tcp6", dst)
		cancel()
		if err == nil {
			s.ev("ipv6_default_fallback", obs.F("dst", dst))
			if s.Traffic != nil {
				s.Traffic.RecordConnSuccess("system-ipv6")
				s.Traffic.Recovered(time.Since(started))
			}
			return conn, iface.Interface{Name: "system-ipv6", Index: 1, HardwarePort: "macOS default"}, nil
		}
		errs = append(errs, dialFailure{Name: "system-ipv6", Err: err})
	}
	finalErr := errors.New(joinFailures(errs))
	s.recordDialOutcome(ctx, finalErr)
	return nil, iface.Interface{}, finalErr
}

// recordDialOutcome classifies a failed dial attempt into telemetry. The
// sinkhole check reuses the same obs.Class heuristic handle() already uses to
// keep deliberate ad-blocking out of "fails"; the cancellation check looks
// only at whether the caller's own context was cancelled, never at error
// text, so a total network failure can never be mistaken for a cancellation.
func (s *Server) recordDialOutcome(ctx context.Context, err error) {
	if s.Traffic == nil || err == nil {
		return
	}
	switch {
	case obs.Class(err) == "dns_sinkhole":
		s.Traffic.Blocked()
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled):
		s.Traffic.Cancelled()
	default:
		s.Traffic.Failure()
	}
}

// recordDialSuccess classifies a successful dial. It never inspects error
// text: whether the original chosen path "failed" is decided purely by
// whether that named candidate shows up among the race's own structured
// failures, which is exactly the interface race result already computed by
// raceInterfaces.
func (s *Server) recordDialSuccess(chosenName, usedName string, errs []dialFailure, dur time.Duration) {
	if s.Traffic == nil {
		return
	}
	s.Traffic.RecordConnSuccess(usedName)
	if usedName == chosenName {
		s.Traffic.Success()
		return
	}
	for _, f := range errs {
		if f.Name == chosenName {
			s.Traffic.Recovered(dur)
			return
		}
	}
	s.Traffic.HedgeWin()
}

const (
	// systemResolverTimeout is how long macOS gets to answer before we go and
	// ask the network ourselves.
	systemResolverTimeout = 400 * time.Millisecond
	// degradedResolverTimeout applies once the macOS resolver has been caught
	// answering nothing usable: the interface race then runs alongside it, so
	// no connection pays the full timeout again.
	degradedResolverTimeout = 150 * time.Millisecond
	degradedResolverFor     = 30 * time.Second
	resolverRaceTimeout     = 1400 * time.Millisecond
)

// fallbackQueries are the interface-bound lookups used when the system resolver
// cannot answer. Three independent public resolvers cover an operator that
// blackholes one of them; the TCP entry covers a network that refuses UDP/53.
var fallbackQueries = []struct{ server, network string }{
	{"1.1.1.1:53", "udp4"},
	{"8.8.8.8:53", "udp4"},
	{"9.9.9.9:53", "udp4"},
	{"1.1.1.1:53", "tcp4"},
}

type systemLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)
type ifaceLookupFunc func(ctx context.Context, host string, ifc iface.Interface, server, network string) ([]netip.Addr, error)

// I due lookup stanno anche come campi del Server, cosi' i test li sostituiscono
// per istanza: niente stato globale, niente interferenze fra test paralleli.
func defaultSystemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
}

func defaultInterfaceLookup(ctx context.Context, host string, ifc iface.Interface, server, network string) ([]netip.Addr, error) {
	resolver := &net.Resolver{PreferGo: true, Dial: func(c context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: time.Second, Control: iface.BindControl(ifc.Index)}
		return d.DialContext(c, network, server)
	}}
	return resolver.LookupNetIP(ctx, "ip4", host)
}

func (s *Server) systemLookup() systemLookupFunc {
	if s.SystemLookup != nil {
		return s.SystemLookup
	}
	return defaultSystemLookup
}

func (s *Server) interfaceLookup() ifaceLookupFunc {
	if s.InterfaceLookup != nil {
		return s.InterfaceLookup
	}
	return defaultInterfaceLookup
}

type raceAnswer struct {
	ip   netip.Addr
	ifc  iface.Interface
	err  error
	gone bool // almeno una query e' fallita perche' la scheda e' sparita
}

// resolveDestination first respects macOS DNS, including deliberate 0.0.0.0
// sinkholes, which are policy and are never routed around. Any other answer
// that cannot be used (timeout, SERVFAIL, and crucially NXDOMAIN) is only ever
// one resolver's opinion: a tethered phone that has run out of data answers
// NXDOMAIN for the whole internet while Wi-Fi is perfectly healthy. So the name
// is asked again on public resolvers bound to each candidate interface, and a
// lookup fails only when every path agrees that it fails.
func (s *Server) resolveDestination(ctx context.Context, dst string, candidates []iface.Interface) (string, error) {
	host, port, err := net.SplitHostPort(dst)
	if err != nil || net.ParseIP(host) != nil {
		return dst, nil
	}

	started := time.Now()
	timeout := systemResolverTimeout
	var race <-chan raceAnswer
	var stopRace context.CancelFunc
	if s.systemResolverDegraded() {
		timeout = degradedResolverTimeout
		race, stopRace = s.startResolverRace(ctx, host, candidates)
		defer stopRace()
	}

	sctx, cancel := context.WithTimeout(ctx, timeout)
	ips, sysErr := s.systemLookup()(sctx, host)
	cancel()
	if ip, sinkholed := selectIPv4(ips); ip.IsValid() {
		return net.JoinHostPort(ip.String(), port), nil
	} else if sinkholed {
		return "", fmt.Errorf("DNS sinkhole for %s", host)
	}

	if race == nil {
		race, stopRace = s.startResolverRace(ctx, host, candidates)
		defer stopRace()
	}
	ans := <-race
	if !ans.ip.IsValid() && ans.gone {
		// Una scheda e' sparita sotto i piedi (telefono staccato). Non si
		// aspetta il giro periodico: si riscopre subito e si riprova sulla
		// lista fresca, che e' la differenza fra due secondi di rete rotta e
		// nessun disturbo visibile.
		if fresh, ok := s.refreshAfterInterfaceGone("dns", candidates); ok {
			retry, stopRetry := s.startResolverRace(ctx, host, fresh)
			defer stopRetry()
			ans = <-retry
		}
	}
	if ans.ip.IsValid() {
		s.markSystemResolverDegraded()
		s.ev("dns_fallback", obs.F("host", host), obs.F("ip", ans.ip.String()), obs.F("iface", ans.ifc.Name),
			obs.F("sys_class", obs.Class(sysErr)), obs.F("dur", time.Since(started)), obs.F("sys_err", sysErr))
		if s.Stats != nil {
			s.Stats.DNSFallback()
		}
		return net.JoinHostPort(ans.ip.String(), port), nil
	}
	switch {
	case ans.err != nil:
		return "", ans.err
	case sysErr != nil:
		return "", sysErr
	default:
		return "", errors.New("DNS returned no IPv4 address")
	}
}

// startResolverRace asks every candidate interface in parallel and delivers the
// first usable address, or the last error once every query has failed. A single
// NXDOMAIN never ends the race: an operator can hijack port 53 and forge one,
// which is exactly the failure this whole path exists to survive.
func (s *Server) startResolverRace(ctx context.Context, host string, candidates []iface.Interface) (<-chan raceAnswer, context.CancelFunc) {
	rctx, cancel := context.WithTimeout(ctx, resolverRaceTimeout)
	out := make(chan raceAnswer, 1)
	if len(candidates) == 0 {
		out <- raceAnswer{err: errors.New("no interface available for DNS")}
		return out, cancel
	}
	replies := make(chan raceAnswer, len(candidates)*len(fallbackQueries))
	queries := 0
	for _, ifc := range candidates {
		for _, q := range fallbackQueries {
			queries++
			go func(ifc iface.Interface, server, network string) {
				found, err := s.interfaceLookup()(rctx, host, ifc, server, network)
				ip, sinkholed := selectIPv4(found)
				if sinkholed {
					ip, err = netip.Addr{}, fmt.Errorf("DNS sinkhole for %s", host)
				}
				select {
				case replies <- raceAnswer{ip: ip, ifc: ifc, err: err, gone: isInterfaceGone(err)}:
				case <-rctx.Done():
				}
			}(ifc, q.server, q.network)
		}
	}
	go func() {
		var last raceAnswer
		gone := false
		for range queries {
			select {
			case <-rctx.Done():
				if last.err == nil {
					last.err = rctx.Err()
				}
				last.gone = last.gone || gone
				out <- last
				return
			case r := <-replies:
				if r.ip.IsValid() {
					out <- r
					return
				}
				gone = gone || r.gone
				if r.err != nil {
					last = raceAnswer{err: r.err}
				}
			}
		}
		last.gone = last.gone || gone
		out <- last
	}()
	return out, cancel
}

// SystemResolverDegraded reports whether the macOS resolver has recently had to
// be bypassed. The menubar app shows it, so a DNS problem is visible instead of
// looking like "the internet is slow today".
func (s *Server) SystemResolverDegraded() bool { return s.systemResolverDegraded() }

// Quarantined reports whether an interface is currently benched by the circuit
// breaker after failing real traffic.
func (s *Server) Quarantined(name string) bool {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	st, ok := s.blocked[name]
	return ok && st.phase == "quarantined"
}

// ResetPath forgets a circuit-breaker verdict tied to a previous incarnation
// of an interface. A DHCP readdress does not change en0's name, but a timeout
// from the old address must not quarantine the newly leased Wi-Fi.
func (s *Server) ResetPath(name string) {
	if name == "" {
		return
	}
	s.pathMu.Lock()
	delete(s.blocked, name)
	s.pathMu.Unlock()
}

// refreshAfterInterfaceGone riscopre le interfacce all'istante e restituisce
// la lista nuova se e' davvero cambiata. Quarantena la scheda sparita, cosi'
// le connessioni successive non ci provano nemmeno.
func (s *Server) refreshAfterInterfaceGone(stage string, was []iface.Interface) ([]iface.Interface, bool) {
	if s.RefreshIfaces == nil {
		return nil, false
	}
	fresh := s.availableIfaces(s.RefreshIfaces())
	if len(fresh) == 0 || sameInterfaces(was, fresh) {
		return nil, false
	}
	for _, old := range was {
		if !containsIface(fresh, old.Name) {
			s.Paths.With(old, func() { s.markPathFailure(old.Name) })
		}
	}
	s.ev("iface_gone", obs.F("stage", stage), obs.F("was", ifaceNames(was)), obs.F("now", ifaceNames(fresh)))
	return fresh, true
}

func containsIface(list []iface.Interface, name string) bool {
	for _, i := range list {
		if i.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) systemResolverDegraded() bool {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	return time.Now().Before(s.sysResolverBadUntil)
}

func (s *Server) markSystemResolverDegraded() {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	s.sysResolverBadUntil = time.Now().Add(degradedResolverFor)
}

func selectIPv4(ips []netip.Addr) (netip.Addr, bool) {
	sinkholed := false
	for _, ip := range ips {
		if !ip.Is4() {
			continue
		}
		if ip.IsUnspecified() {
			sinkholed = true
			continue
		}
		return ip, false
	}
	return netip.Addr{}, sinkholed
}

type dialResult struct {
	conn net.Conn
	ifc  iface.Interface
	err  error
	dur  time.Duration
}

// dialFailure names exactly which candidate produced which error. Keeping the
// interface identity as a field (not baked into a string) is what lets
// recordDialSuccess tell a recovered primary failure apart from a hedge win
// without ever parsing or matching error text.
type dialFailure struct {
	Name string
	Err  error
}

func joinFailures(fails []dialFailure) string {
	if len(fails) == 0 {
		return ""
	}
	parts := make([]string, 0, len(fails))
	for _, f := range fails {
		parts = append(parts, f.Name+": "+f.Err.Error())
	}
	return strings.Join(parts, "; ")
}

func (s *Server) raceInterfaces(ctx context.Context, dst string, candidates []iface.Interface) (net.Conn, iface.Interface, []dialFailure) {
	if len(candidates) == 0 {
		return nil, iface.Interface{}, []dialFailure{{Name: "-", Err: errors.New("no interfaces")}}
	}
	// An unbuffered handoff gives each successful socket exactly one owner.
	// After cancellation a late winner must close its own socket.
	results := make(chan dialResult)
	advance := make(chan struct{}, len(candidates))
	hedgeDelay := s.hedgeDelay(candidates[0])
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for pos, ifc := range candidates {
		go func(pos int, ifc iface.Interface) {
			if pos > 0 {
				delay := time.NewTimer(time.Duration(pos) * hedgeDelay)
				defer delay.Stop()
				select {
				case <-rctx.Done():
					return
				case <-delay.C:
				case <-advance:
				}
			}
			started := time.Now()
			var conn net.Conn
			var err error
			if s.DialInterface != nil {
				conn, err = s.DialInterface(rctx, dst, ifc)
			} else {
				dialer := &net.Dialer{Timeout: 3 * time.Second, Control: iface.BindControl(ifc.Index)}
				conn, err = dialer.DialContext(rctx, "tcp", dst)
			}
			res := dialResult{conn: conn, ifc: ifc, err: err, dur: time.Since(started)}
			if rctx.Err() != nil {
				if conn != nil {
					_ = conn.Close()
				}
				return
			}
			select {
			case results <- res:
			case <-rctx.Done():
				if conn != nil {
					_ = conn.Close()
				}
			}
		}(pos, ifc)
	}

	errs := make([]dialFailure, 0, len(candidates))
	for range candidates {
		select {
		case <-ctx.Done():
			return nil, iface.Interface{}, append(errs, dialFailure{Name: "context", Err: ctx.Err()})
		case res := <-results:
			current := s.Paths.With(res.ifc, func() {
				if s.Engine != nil {
					s.Engine.RecordDial(res.ifc.Name, dst, res.dur, res.err == nil)
				}
				if res.err == nil {
					s.markPathSuccess(res.ifc.Name)
				} else if !destinationIsIPv6(dst) && isPathFailure(res.err) {
					s.recordPathFailure(res.ifc.Name, dst, res.err)
				}
			})
			if !current {
				if res.conn != nil {
					_ = res.conn.Close()
				}
				errs = append(errs, dialFailure{Name: res.ifc.Name, Err: syscall.EADDRNOTAVAIL})
				advance <- struct{}{}
				continue
			}
			if res.err == nil {
				cancel()
				return res.conn, res.ifc, errs
			}
			advance <- struct{}{}
			errs = append(errs, dialFailure{Name: res.ifc.Name, Err: res.err})
		}
	}
	return nil, iface.Interface{}, errs
}

// isInterfaceGone riconosce l'errore che macOS restituisce quando un socket
// viene legato a una scheda che non esiste piu': e' quello che si vede per un
// paio di secondi quando si stacca il telefono, ed e' inutile insistere.
func isInterfaceGone(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ENXIO) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "device not configured") ||
		strings.Contains(msg, "no such device")
}

func isPathFailure(err error) bool {
	if err == nil {
		return false
	}
	if isInterfaceGone(err) {
		return true
	}
	if errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

const (
	maxQuarantine = 60 * time.Second
	// streakDecay forgets an old failure streak, so a link that misbehaved once
	// this morning is not punished as a repeat offender tonight.
	streakDecay = 5 * time.Minute
)

// quarantineFor escalates while a path keeps failing real traffic. A dead link
// (a tether that ran out of data, an access point with no upstream) stops being
// retried as primary every few seconds, which is what makes browsing feel
// unstable even though a healthy path is available.
func quarantineFor(streak int) time.Duration {
	switch {
	case streak <= 1:
		return 8 * time.Second
	case streak == 2:
		return 20 * time.Second
	case streak == 3:
		return 45 * time.Second
	default:
		return maxQuarantine
	}
}

func (s *Server) markPathFailure(name string) {
	if name == "" {
		return
	}
	now := s.pathNow()
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	s.markPathFailureLocked(name, now)
}

func (s *Server) markPathFailureLocked(name string, now time.Time) {
	if s.blocked == nil {
		s.blocked = make(map[string]pathState)
	}
	st := s.blocked[name]
	if !st.lastFail.IsZero() && now.Sub(st.lastFail) > streakDecay {
		st.streak = 0
	}
	st.streak++
	st.phase = "quarantined"
	st.goodRounds = 0
	st.canarySuccess = false
	st.lastFail = now
	st.until = now.Add(quarantineFor(st.streak))
	s.blocked[name] = st
	s.ev("quarantine", obs.F("iface", name), obs.F("streak", st.streak),
		obs.F("for", quarantineFor(st.streak)))
}

func (s *Server) markPathSuccess(name string) {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	st, blocked := s.blocked[name]
	if !blocked || st.phase == "" {
		return
	}
	if st.phase == "suspect" {
		st.canarySuccess = true
		s.blocked[name] = st
		return
	}
	if st.phase != "recovering" {
		st.phase = "recovering"
		st.recoveryAt = s.pathNow()
		st.until = time.Time{}
	}
	st.canarySuccess = true
	s.blocked[name] = st
}

// availableIfaces keeps production on verified paths while newly attached,
// suspect and recovering links are checked by independent background probes.
// A quarantine timer is a backoff, never proof that Internet access returned.
// If no verified path remains, try the unquarantined set (or all paths as the
// last resort), so probation itself cannot create an outage.
func (s *Server) availableIfaces(in []iface.Interface) []iface.Interface {
	now := s.pathNow()
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	ready := make([]iface.Interface, 0, len(in))
	fallback := make([]iface.Interface, 0, len(in))
	for _, ifc := range in {
		st := s.blocked[ifc.Name]
		if st.phase == "quarantined" {
			continue
		}
		fallback = append(fallback, ifc)
		if st.phase != "" && st.phase != "active" {
			continue
		}
		if s.Engine != nil {
			stats := s.Engine.Board.Stats(ifc.Name)
			if stats.Count < 3 || stats.Loss >= 0.45 || stats.Last.IsZero() || now.Sub(stats.Last) > 4*time.Second {
				continue
			}
		}
		ready = append(ready, ifc)
	}
	if len(ready) > 0 {
		return ready
	}
	if len(fallback) > 0 {
		return fallback
	}
	return append([]iface.Interface(nil), in...)
}

// Preserve the preferred name only if its current incarnation is eligible.
// Re-adding the old chosen value after discovery resurrected removed or
// quarantined interfaces and could bind sockets to the wrong incarnation.
func preferCurrent(name string, in []iface.Interface) []iface.Interface {
	for _, i := range in {
		if i.Name == name {
			return orderedUnique(i, in)
		}
	}
	return orderedUnique(iface.Interface{}, in)
}

func sameInterfaces(a, b []iface.Interface) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Index != b[i].Index || a[i].Epoch != b[i].Epoch || !a[i].IPv4.Equal(b[i].IPv4) {
			return false
		}
	}
	return true
}

func destinationIsIPv6(dst string) bool {
	host, _, err := net.SplitHostPort(dst)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

func orderedUnique(first iface.Interface, rest []iface.Interface) []iface.Interface {
	out := make([]iface.Interface, 0, len(rest)+1)
	seen := make(map[string]bool, len(rest)+1)
	add := func(i iface.Interface) {
		if i.Name == "" || i.Index <= 0 || seen[i.Name] {
			return
		}
		seen[i.Name] = true
		out = append(out, i)
	}
	add(first)
	for _, i := range rest {
		add(i)
	}
	return out
}

func (s *Server) handshake(c net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(c, header); err != nil {
		return err
	}
	if header[0] != socksVer5 {
		return errors.New("not socks5")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	for _, m := range methods {
		if m == methodNoAuth {
			_, err := c.Write([]byte{socksVer5, methodNoAuth})
			return err
		}
	}
	_, _ = c.Write([]byte{socksVer5, 0xFF})
	return errors.New("no acceptable auth")
}

func (s *Server) readRequest(c net.Conn) (host string, port uint16, atyp byte, err error) {
	header := make([]byte, 4)
	if _, err = io.ReadFull(c, header); err != nil {
		return
	}
	if header[0] != socksVer5 || header[1] != cmdConnect {
		err = fmt.Errorf("bad request")
		return
	}
	atyp = header[3]
	switch atyp {
	case atypIPv4:
		buf := make([]byte, 4)
		if _, err = io.ReadFull(c, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	case atypIPv6:
		buf := make([]byte, 16)
		if _, err = io.ReadFull(c, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	case atypDomain:
		l := make([]byte, 1)
		if _, err = io.ReadFull(c, l); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err = io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	default:
		err = fmt.Errorf("bad atyp")
		return
	}
	pb := make([]byte, 2)
	if _, err = io.ReadFull(c, pb); err != nil {
		return
	}
	port = binary.BigEndian.Uint16(pb)
	return
}

func writeReply(c net.Conn, rep, atyp byte, ip net.IP, port uint16) error {
	buf := []byte{socksVer5, rep, 0x00, atyp}
	if ip == nil {
		ip = net.IPv4zero.To4()
	}
	buf = append(buf, ip...)
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, port)
	buf = append(buf, p...)
	_, err := c.Write(buf)
	return err
}

// pipeWithMeter shovels bytes both ways and counts what was really written,
// while the stream stays open, split by direction: download is upstream ->
// client (what the client receives), upload is client -> upstream (what the
// client sends). meter and bud keep counting combined bytes as before; traf
// additionally records the two directions separately for the new telemetry.
func pipeWithMeter(client, upstream net.Conn, ifaceName string, meter *probe.PassiveMeter, bud *budget.Budget, traf *traffic.Telemetry, paths ...iface.Interface) {
	path := iface.Interface{Name: ifaceName}
	if len(paths) > 0 {
		path = paths[0]
	}
	download := func(n int) {
		if meter != nil {
			meter.AddPath(path, n)
		}
		if bud != nil {
			bud.Add(ifaceName, n)
		}
		if traf != nil {
			traf.AddDown(ifaceName, n)
		}
	}
	upload := func(n int) {
		if meter != nil {
			meter.AddPath(path, n)
		}
		if bud != nil {
			bud.Add(ifaceName, n)
		}
		if traf != nil {
			traf.AddUp(ifaceName, n)
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = copyCount(client, upstream, download)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = copyCount(upstream, client, upload)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func copyCount(dst io.Writer, src io.Reader, count func(int)) (int64, error) {
	buf := make([]byte, 64*1024)
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if count != nil {
				count(w)
			}
			if werr != nil {
				return total, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

// ev emits a structured event. Il testo libero racconta un momento, l'evento
// si conta: e' quello che serve per capire una settimana dopo cosa e' successo.
func (s *Server) ev(name string, fields ...obs.KV) {
	if s.Obs != nil {
		s.Obs.Event(name, fields...)
	}
}

func appOr(app string) string {
	if app == "" {
		return "?"
	}
	return app
}

func ifaceNames(ifs []iface.Interface) []string {
	out := make([]string, 0, len(ifs))
	for _, i := range ifs {
		out = append(out, i.Name)
	}
	return out
}
