package policy

import (
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/probe"
)

func addSamples(b *probe.Scoreboard, name string, ok ...bool) {
	for _, success := range ok {
		b.Add(name, probe.Sample{When: time.Now(), RTT: 20 * time.Millisecond, OK: success})
	}
}

func TestHealthyOnlyExcludesWarmingAndDegradedPaths(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addSamples(b, "en0", true, true, true)
	addSamples(b, "en7", false, false, true)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}, {Name: "en8", Index: 8}}
	got := healthyOnly(b, ifs)
	if len(got) != 1 || got[0].Name != "en0" {
		t.Fatalf("unexpected healthy paths: %#v", got)
	}
}

func TestDecideUsesProvenPathWhileOtherWarms(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addSamples(b, "en0", true, true, true)
	e := NewEngine(b)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	for n := 0; n < 20; n++ {
		got := e.Decide(string(rune(n)), "example.com:443", Balanced, ifs)
		if got.Name != "en0" {
			t.Fatalf("warming path selected: %#v", got)
		}
	}
}

func TestBandwidthShortBurstUsesEveryHealthyPath(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addSamples(b, "en0", true, true, true)
	addSamples(b, "en7", true, true, true)
	b.SetBandwidth("en0", 100)
	b.SetBandwidth("en7", 1)
	e := NewEngine(b)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	seen := map[string]bool{}
	for n := 0; n < 8; n++ {
		seen[e.Decide("flow", "speedtest.example:443", Bandwidth, ifs).Name] = true
	}
	if !seen["en0"] || !seen["en7"] {
		t.Fatalf("short burst starved a healthy path: %#v", seen)
	}
}

func addRTT(b *probe.Scoreboard, name string, rtt time.Duration, n int) {
	for i := 0; i < n; i++ {
		b.Add(name, probe.Sample{When: time.Now(), RTT: rtt, OK: true})
	}
}

// Regressione 2026-08-06: iPhone in 3G a 384 ms accanto a un Wi-Fi a 55 ms. Il
// link era "sano" e si prendeva un quarto delle connessioni per la quota di
// esplorazione, quindi una pagina su quattro si piantava.
func TestSlowLinkGoesToStandbyInsteadOfTakingTraffic(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addRTT(b, "en0", 55*time.Millisecond, 5)
	addRTT(b, "en7", 384*time.Millisecond, 5)
	e := NewEngine(b)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}

	if prod := e.Production(ifs); len(prod) != 1 || prod[0].Name != "en0" {
		t.Fatalf("il link lento e' rimasto in produzione: %#v", prod)
	}
	if !e.Standby("en7", ifs) {
		t.Fatal("en7 doveva risultare in riserva")
	}
	for n := 0; n < 40; n++ {
		if got := e.Decide(string(rune(n)), "example.com:443", Balanced, ifs); got.Name != "en0" {
			t.Fatalf("traffico mandato sul link lento al giro %d", n)
		}
	}
}

func TestComparableLinksStayBothInProduction(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addRTT(b, "en0", 20*time.Millisecond, 5)
	addRTT(b, "en7", 100*time.Millisecond, 5)
	e := NewEngine(b)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	if prod := e.Production(ifs); len(prod) != 2 {
		t.Fatalf("ridondanza persa su link comparabili: %#v", prod)
	}
}

func TestStandbyNeverLeavesTheMacWithoutAPath(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addRTT(b, "en7", 900*time.Millisecond, 5)
	e := NewEngine(b)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	// en0 non ha campioni: l'unico percorso provato e' quello lento, e va usato.
	if got := e.Decide("flow", "example.com:443", Balanced, ifs); got.Name != "en7" {
		t.Fatalf("unico percorso vivo scartato: %#v", got)
	}
}

func TestJitteryLinkIsBenchedEvenWhenAverageLooksFine(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addRTT(b, "en0", 60*time.Millisecond, 6)
	// Stessa media, ma alternanza violenta: e' il profilo di un 3G che va e viene.
	for i := 0; i < 6; i++ {
		rtt := 20 * time.Millisecond
		if i%2 == 0 {
			rtt = 800 * time.Millisecond
		}
		b.Add("en7", probe.Sample{When: time.Now(), RTT: rtt, OK: true})
	}
	e := NewEngine(b)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	if prod := e.Production(ifs); len(prod) != 1 || prod[0].Name != "en0" {
		t.Fatalf("link instabile tenuto in produzione: %#v", prod)
	}
}

func TestSharesReportWhereTrafficActuallyWent(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addRTT(b, "en0", 55*time.Millisecond, 5)
	addRTT(b, "en7", 384*time.Millisecond, 5)
	e := NewEngine(b)
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	for n := 0; n < 20; n++ {
		e.Decide(string(rune(n)), "example.com:443", Balanced, ifs)
	}
	shares := e.Shares()
	if shares["en0"] < 99 {
		t.Fatalf("quota misurata sbagliata: %#v", shares)
	}
	if _, used := shares["en7"]; used {
		t.Fatalf("il link in riserva risulta usato: %#v", shares)
	}
}

func TestSharesEmptyBeforeAnyDecision(t *testing.T) {
	e := NewEngine(probe.NewScoreboard(time.Second))
	if got := e.Shares(); len(got) != 0 {
		t.Fatalf("quote inventate senza traffico: %#v", got)
	}
}

func TestBalancedBandwidthWeightDampensOutlier(t *testing.T) {
	fast := balancedWeight(probe.Stats{RTT: 20 * time.Millisecond, Count: 3, BwMbps: 100})
	slow := balancedWeight(probe.Stats{RTT: 20 * time.Millisecond, Count: 3, BwMbps: 1})
	if ratio := fast / slow; ratio < 9.9 || ratio > 10.1 {
		t.Fatalf("unexpected damped ratio %.2f", ratio)
	}
}

// Regressione 2026-08-06 17:53-18:09: il telefono oscillava dentro e fuori
// dalla produzione a ogni misura, nove passaggi di consegne in un quarto d'ora.
func TestStandbyIsStickyUntilTheLinkProvesItself(t *testing.T) {
	b := probe.NewScoreboard(10 * time.Second)
	addRTT(b, "en0", 55*time.Millisecond, 5)
	addRTT(b, "en7", 900*time.Millisecond, 5)
	clock := time.Now()
	e := NewEngine(b)
	e.Now = func() time.Time { return clock }
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}

	if prod := e.Production(ifs); len(prod) != 1 {
		t.Fatalf("il link lento non e' andato in panchina: %#v", prod)
	}

	// Il link torna buono: non basta, deve dimostrarlo per un po'.
	b2 := probe.NewScoreboard(10 * time.Second)
	addRTT(b2, "en0", 55*time.Millisecond, 5)
	addRTT(b2, "en7", 60*time.Millisecond, 5)
	e.Board = b2
	if prod := e.Production(ifs); len(prod) != 1 {
		t.Fatalf("rientro immediato dopo una sola misura buona: %#v", prod)
	}
	clock = clock.Add(standbyRecovery - time.Second)
	if prod := e.Production(ifs); len(prod) != 1 {
		t.Fatalf("rientrato prima del tempo: %#v", prod)
	}
	clock = clock.Add(2 * time.Second)
	if prod := e.Production(ifs); len(prod) != 2 {
		t.Fatalf("dopo %s di misure buone doveva rientrare: %#v", standbyRecovery, prod)
	}
}

func TestAGoodRunInterruptedRestartsTheClock(t *testing.T) {
	good := probe.NewScoreboard(10 * time.Second)
	addRTT(good, "en0", 55*time.Millisecond, 5)
	addRTT(good, "en7", 60*time.Millisecond, 5)
	bad := probe.NewScoreboard(10 * time.Second)
	addRTT(bad, "en0", 55*time.Millisecond, 5)
	addRTT(bad, "en7", 900*time.Millisecond, 5)

	clock := time.Now()
	e := NewEngine(bad)
	e.Now = func() time.Time { return clock }
	ifs := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}

	e.Production(ifs) // en7 in panchina
	e.Board = good
	e.Production(ifs) // parte il conteggio dei 30 secondi
	clock = clock.Add(25 * time.Second)
	e.Board = bad
	e.Production(ifs) // ricade: il conteggio riparte da zero
	e.Board = good
	clock = clock.Add(10 * time.Second)
	if prod := e.Production(ifs); len(prod) != 1 {
		t.Fatalf("il conteggio non e' ripartito dopo la ricaduta: %#v", prod)
	}
}
