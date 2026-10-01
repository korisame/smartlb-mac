package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

var (
	testWifi = iface.Interface{Name: "en0", Index: 1, HardwarePort: "Wi-Fi"}
	testCell = iface.Interface{Name: "en7", Index: 7, HardwarePort: "iPhone USB"}
)

func nxdomain(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(list))
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// serverWith builds a Server whose name resolution is entirely under the test's
// control. I ganci stanno sul Server e non in variabili di pacchetto: le query
// perdenti di una gara possono sopravvivere alla fine del test, e con lo stato
// globale finivano per leggere i doppioni del test successivo.
func serverWith(sys systemLookupFunc, via ifaceLookupFunc) *Server {
	return &Server{SystemLookup: sys, InterfaceLookup: via}
}

func TestResolveUsesSystemAnswerAndSkipsTheRace(t *testing.T) {
	const host = "solo-sistema.example"
	var raced atomic.Bool
	s := serverWith(
		func(context.Context, string) ([]netip.Addr, error) { return addrs("1.2.3.4"), nil },
		func(_ context.Context, asked string, _ iface.Interface, _, _ string) ([]netip.Addr, error) {
			if asked == host {
				raced.Store(true)
			}
			return nil, errors.New("must not be called")
		})
	got, err := s.resolveDestination(context.Background(), host+":443", []iface.Interface{testWifi, testCell})
	if err != nil || got != "1.2.3.4:443" {
		t.Fatalf("system answer not used: got=%q err=%v", got, err)
	}
	if raced.Load() {
		t.Fatal("interface race ran while the system resolver was healthy")
	}
}

// Regression for the 2026-08-06 outage: the tethered iPhone ran out of data and
// its resolver answered NXDOMAIN for every name while Wi-Fi was carrying
// traffic normally. Trusting that single verdict took the whole Mac offline.
func TestResolveFallsBackToWorkingInterfaceOnNXDOMAIN(t *testing.T) {
	s := serverWith(
		func(_ context.Context, host string) ([]netip.Addr, error) { return nil, nxdomain(host) },
		func(_ context.Context, host string, ifc iface.Interface, _, _ string) ([]netip.Addr, error) {
			if ifc.Name == "en0" {
				return addrs("5.6.7.8"), nil
			}
			return nil, nxdomain(host)
		})
	got, err := s.resolveDestination(context.Background(), "captive.apple.com:80", []iface.Interface{testCell, testWifi})
	if err != nil {
		t.Fatalf("a working path existed but resolution failed: %v", err)
	}
	if got != "5.6.7.8:80" {
		t.Fatalf("unexpected address: %q", got)
	}
}

func TestResolveKeepsHonouringLocalSinkholes(t *testing.T) {
	const host = "telemetria-bloccata.example"
	var raced atomic.Bool
	s := serverWith(
		func(context.Context, string) ([]netip.Addr, error) { return addrs("0.0.0.0"), nil },
		func(_ context.Context, asked string, _ iface.Interface, _, _ string) ([]netip.Addr, error) {
			if asked == host {
				raced.Store(true)
			}
			return addrs("9.9.9.9"), nil
		})
	_, err := s.resolveDestination(context.Background(), host+":443", []iface.Interface{testWifi})
	if err == nil || !strings.Contains(err.Error(), "sinkhole") {
		t.Fatalf("deliberate local block was bypassed: err=%v", err)
	}
	if raced.Load() {
		t.Fatal("a local block must not be second-guessed on public resolvers")
	}
}

func TestResolveFailsOnlyWhenEveryPathAgrees(t *testing.T) {
	s := serverWith(
		func(_ context.Context, host string) ([]netip.Addr, error) { return nil, nxdomain(host) },
		func(_ context.Context, host string, _ iface.Interface, _, _ string) ([]netip.Addr, error) {
			return nil, nxdomain(host)
		})
	_, err := s.resolveDestination(context.Background(), "nope.invalid:443", []iface.Interface{testWifi, testCell})
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("a genuinely missing name must stay a not-found error: %v", err)
	}
}

// Once the macOS resolver has proven useless, every later lookup must not pay
// its timeout again: the interface race starts in parallel and wins.
func TestResolveStopsWaitingForAProvenBadSystemResolver(t *testing.T) {
	s := serverWith(
		func(ctx context.Context, host string) ([]netip.Addr, error) {
			<-ctx.Done()
			return nil, nxdomain(host)
		},
		func(_ context.Context, _ string, _ iface.Interface, _, _ string) ([]netip.Addr, error) {
			return addrs("5.6.7.8"), nil
		})
	if _, err := s.resolveDestination(context.Background(), "a.example:443", []iface.Interface{testWifi}); err != nil {
		t.Fatalf("first lookup failed: %v", err)
	}
	if !s.systemResolverDegraded() {
		t.Fatal("a system resolver that needed a fallback was not marked degraded")
	}
	started := time.Now()
	if _, err := s.resolveDestination(context.Background(), "b.example:443", []iface.Interface{testWifi}); err != nil {
		t.Fatalf("second lookup failed: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= systemResolverTimeout {
		t.Fatalf("degraded lookup still waited for the system resolver: %s", elapsed)
	}
}

func TestQuarantineEscalatesWhilePathKeepsFailing(t *testing.T) {
	s := &Server{}
	s.markPathFailure("en7")
	first := s.blocked["en7"]
	s.markPathFailure("en7")
	second := s.blocked["en7"]
	if !second.until.After(first.until) || second.streak != 2 {
		t.Fatalf("quarantine did not escalate: first=%v second=%v", first, second)
	}
	s.markPathSuccess("en7")
	if s.PathHealth("en7") != "recovering" {
		t.Fatal("a single success must start controlled recovery, not full readmission")
	}
}

func TestQuarantineStaysBoundedAndNeverBlocksEveryPath(t *testing.T) {
	if quarantineFor(99) != maxQuarantine {
		t.Fatalf("quarantine is unbounded: %s", quarantineFor(99))
	}
	s := &Server{}
	ifs := []iface.Interface{testWifi, testCell}
	s.markPathFailure("en0")
	s.markPathFailure("en7")
	if got := s.availableIfaces(ifs); len(got) != 2 {
		t.Fatalf("breaker created a total outage: %#v", got)
	}
}

// Regressione 2026-08-06 18:11: staccando l'iPhone le query DNS restavano
// legate a en7 che non esisteva piu' e per due secondi non si navigava. Ora la
// scheda sparita fa scattare subito la riscoperta e il tentativo si rifa'.
func TestResolveRetriesOnFreshListWhenAnInterfaceVanishes(t *testing.T) {
	s := serverWith(
		func(_ context.Context, host string) ([]netip.Addr, error) { return nil, nxdomain(host) },
		func(_ context.Context, host string, ifc iface.Interface, _, _ string) ([]netip.Addr, error) {
			if ifc.Name == "en7" {
				return nil, &net.OpError{Op: "dial", Err: syscall.ENODEV}
			}
			return addrs("5.6.7.8"), nil
		})
	s.RefreshIfaces = func() []iface.Interface { return []iface.Interface{testWifi} }

	got, err := s.resolveDestination(context.Background(), "captive.apple.com:80", []iface.Interface{testCell})
	if err != nil {
		t.Fatalf("nessun ritentativo dopo la scheda sparita: %v", err)
	}
	if got != "5.6.7.8:80" {
		t.Fatalf("indirizzo inatteso: %q", got)
	}
	if _, quarantined := s.blocked["en7"]; !quarantined {
		t.Fatal("la scheda sparita doveva finire in quarantena")
	}
}

func TestInterfaceGoneIsRecognisedFromMacOSError(t *testing.T) {
	gone := []error{
		syscall.ENODEV,
		&net.OpError{Op: "dial", Err: syscall.ENXIO},
		errors.New("dial udp4 1.1.1.1:53: setsockopt BOUND_IF: device not configured"),
	}
	for _, err := range gone {
		if !isInterfaceGone(err) {
			t.Fatalf("scheda sparita non riconosciuta: %v", err)
		}
		if !isPathFailure(err) {
			t.Fatalf("scheda sparita deve anche mettere il percorso in quarantena: %v", err)
		}
	}
	if isInterfaceGone(errors.New("connection refused")) {
		t.Fatal("un rifiuto del server non e' una scheda sparita")
	}
}
