package netcfg

import "testing"

const sampleOrder = `An asterisk (*) denotes that a network service is disabled.
(1) iPhone
(Hardware Port: USB iPhone, Device: en7)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(3) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en8)

(*) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)
`

func TestParseOrderReadsNameDeviceAndState(t *testing.T) {
	got := ParseOrder(sampleOrder)
	if len(got) != 4 {
		t.Fatalf("servizi letti: %d, attesi 4 (%#v)", len(got), got)
	}
	if got[0].Name != "iPhone" || got[0].Device != "en7" || got[0].Port != "USB iPhone" {
		t.Fatalf("primo servizio sbagliato: %#v", got[0])
	}
	if got[1].Name != "Wi-Fi" || got[1].Device != "en0" {
		t.Fatalf("secondo servizio sbagliato: %#v", got[1])
	}
	if !got[3].Disabled {
		t.Fatalf("servizio disattivato non riconosciuto: %#v", got[3])
	}
}

func TestTetherRecognisesPhonesButNotUSBEthernet(t *testing.T) {
	svc := ParseOrder(sampleOrder)
	if !svc[0].Tether() {
		t.Fatal("iPhone USB non riconosciuto come tethering")
	}
	if svc[1].Tether() {
		t.Fatal("il Wi-Fi non e' un tethering")
	}
	if svc[2].Tether() {
		t.Fatal("un adattatore ethernet USB non e' un tethering")
	}
}

// Regressione 2026-08-06: con l'iPhone primo nell'ordine, macOS gli affidava
// route di default e resolver, e il Mac restava senza internet nonostante un
// Wi-Fi sano.
func TestNonTetherFirstMovesThePhoneBehind(t *testing.T) {
	got := NonTetherFirst(ParseOrder(sampleOrder))
	want := []string{"Wi-Fi", "USB 10/100/1000 LAN", "Thunderbolt Bridge", "iPhone"}
	if len(got) != len(want) {
		t.Fatalf("ordine proposto: %#v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ordine proposto: %#v, atteso %#v", got, want)
		}
	}
}

func TestNonTetherFirstLeavesAGoodOrderAlone(t *testing.T) {
	good := `(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(2) iPhone
(Hardware Port: USB iPhone, Device: en7)
`
	if got := NonTetherFirst(ParseOrder(good)); got != nil {
		t.Fatalf("riordino inutile proposto: %#v", got)
	}
}

func TestNonTetherFirstDoesNothingWithOnlyTethers(t *testing.T) {
	only := `(1) iPhone
(Hardware Port: USB iPhone, Device: en7)
`
	if got := NonTetherFirst(ParseOrder(only)); got != nil {
		t.Fatalf("con il solo tethering non si tocca niente: %#v", got)
	}
}
