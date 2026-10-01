package main

import "testing"

func TestClassifyOutageOnlyDisablesWhenDirectProvesItIsTheProxy(t *testing.T) {
	cases := []struct {
		name                        string
		viaProxy, direct, proxyByIP bool
		wantDisable                 bool
	}{
		{"proxy sano", true, false, false, false},
		{"proxy rotto, diretta viva", false, true, false, true},
		{"DNS di sistema avvelenato", false, false, true, false},
		{"rete davvero giu'", false, false, false, false},
	}
	states := map[string]bool{}
	for _, c := range cases {
		got := classifyOutage(c.viaProxy, c.direct, c.proxyByIP)
		if got.disable != c.wantDisable {
			t.Fatalf("%s: disable=%v, atteso %v (%s)", c.name, got.disable, c.wantDisable, got.msg)
		}
		if got.msg == "" || got.state == "" {
			t.Fatalf("%s: verdetto senza messaggio o senza stato", c.name)
		}
		if states[got.state] {
			t.Fatalf("%s: stato %q gia' usato da un altro caso, non sono distinguibili nei log", c.name, got.state)
		}
		states[got.state] = true
	}
}

// Regression 2026-08-06: con l'iPhone senza piu' giga il resolver di sistema
// rispondeva NXDOMAIN a tutto, entrambe le sonde per nome cadevano e il guard
// concludeva "nessun internet", lasciando il Mac dietro un proxy muto senza
// dire perche'. Ora quel caso ha un verdetto suo e un messaggio diagnostico.
func TestPoisonedDNSIsNotReportedAsNoInternet(t *testing.T) {
	poisoned := classifyOutage(false, false, true)
	dead := classifyOutage(false, false, false)
	if poisoned.msg == dead.msg {
		t.Fatal("guasto DNS e rete giu' devono restare distinguibili nel log")
	}
}

func TestL3NeedsTwoConsecutiveFailuresBeforeSafetyShutdown(t *testing.T) {
	l3 := verdict{state: "l3_autoheal", disable: true}
	streak, confirmed := confirmL3Failure(0, l3)
	if streak != 1 || confirmed {
		t.Fatalf("prima anomalia: streak=%d confirmed=%v", streak, confirmed)
	}
	streak, confirmed = confirmL3Failure(streak, l3)
	if streak != 2 || !confirmed {
		t.Fatalf("seconda anomalia: streak=%d confirmed=%v", streak, confirmed)
	}
	streak, confirmed = confirmL3Failure(streak, verdict{state: "ok"})
	if streak != 0 || confirmed {
		t.Fatalf("un controllo sano deve azzerare: streak=%d confirmed=%v", streak, confirmed)
	}
}
