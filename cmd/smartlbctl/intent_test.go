package main

import (
	"errors"
	"testing"

	"github.com/shaun/smartlb-mac/internal/proxyctl"
)

var errBoom = errors.New("networksetup: boom")

func TestParseIntentDefaultsToManualHumanIntent(t *testing.T) {
	req, err := parseIntent(nil, "cli")
	if err != nil {
		t.Fatalf("parseIntent: %v", err)
	}
	if req.Kind != proxyctl.KindManual {
		t.Fatalf("il comando senza opzioni deve restare manuale: %+v", req)
	}
	if req.ExpectGeneration != 0 || req.Force {
		t.Fatalf("nessuna forzatura o generation implicita: %+v", req)
	}
}

func TestParseIntentReadsModeGenerationAndForce(t *testing.T) {
	req, err := parseIntent([]string{"--mode", "auto", "--generation", "42", "--reason", "app_dwell"}, "cli")
	if err != nil {
		t.Fatalf("parseIntent: %v", err)
	}
	if req.Kind != proxyctl.KindAutomatic {
		t.Fatalf("modo automatico non riconosciuto: %+v", req)
	}
	if req.ExpectGeneration != 42 {
		t.Fatalf("generation attesa non letta: %+v", req)
	}
	if req.Reason != "app_dwell" {
		t.Fatalf("reason non letta: %+v", req)
	}
	forced, err := parseIntent([]string{"--force"}, "cli")
	if err != nil {
		t.Fatalf("parseIntent: %v", err)
	}
	if !forced.Force {
		t.Fatalf("--force non letto: %+v", forced)
	}
}

func TestParseIntentRefusesForcedAutomaticRequests(t *testing.T) {
	// La forzatura e' una decisione umana: un processo automatico non puo'
	// scavalcare il cooldown di sicurezza dicendo di essere un utente.
	if _, err := parseIntent([]string{"--mode", "auto", "--force"}, "cli"); err == nil {
		t.Fatal("forzatura automatica accettata")
	}
	if _, err := parseIntent([]string{"--mode", "sideways"}, "cli"); err == nil {
		t.Fatal("modo sconosciuto accettato")
	}
	if _, err := parseIntent([]string{"--generation", "no"}, "cli"); err == nil {
		t.Fatal("generation non numerica accettata")
	}
}

func TestExitCodeDistinguishesRefusalFromFailure(t *testing.T) {
	if code := exitCodeFor(proxyctl.ErrSafetyCooldown); code != exitRefused {
		t.Fatalf("un rifiuto per cooldown deve avere un codice suo: %d", code)
	}
	if code := exitCodeFor(proxyctl.ErrStaleGeneration); code != exitRefused {
		t.Fatalf("un rifiuto per generation stantia deve avere un codice suo: %d", code)
	}
	if code := exitCodeFor(errBoom); code != exitFailed {
		t.Fatalf("un guasto vero deve restare distinguibile: %d", code)
	}
	if code := exitCodeFor(nil); code != 0 {
		t.Fatalf("successo con codice %d", code)
	}
}
