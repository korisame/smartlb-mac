package main

import (
	"errors"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/proxyctl"
)

type recordingApplier struct {
	enables  int
	disables int
	on       bool
}

func (r *recordingApplier) Enable(string, int) ([]string, error) {
	r.enables++
	r.on = true
	return []string{"Wi-Fi"}, nil
}

func (r *recordingApplier) Disable() ([]string, error) {
	r.disables++
	r.on = false
	return []string{"Wi-Fi"}, nil
}

func (r *recordingApplier) Enabled() bool { return r.on }

func guardFixture(t *testing.T) (*proxyctl.Controller, *recordingApplier) {
	t.Helper()
	app := &recordingApplier{}
	now := time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)
	c, err := proxyctl.New(proxyctl.Options{
		Dir:         t.TempDir(),
		Applier:     app,
		Now:         func() time.Time { return now },
		LockTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("proxyctl.New: %v", err)
	}
	return c, app
}

// Regressione della corsa descritta il 2026-09-05: il guard lancia le sonde L3
// mentre il proxy e' acceso, l'app commuta nel frattempo, e il verdetto ormai
// vecchio spegneva un'accensione legittima contando un rientro fasullo.
func TestGuardDropsVerdictWhenGenerationMovedDuringProbes(t *testing.T) {
	ctl, app := guardFixture(t)
	if _, err := ctl.Enable(proxyctl.Request{Kind: proxyctl.KindManual, Reason: "test"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	snap, err := ctl.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	captured := snap.Generation
	// L'app commuta durante le sonde.
	if _, err := ctl.Disable(proxyctl.Request{Kind: proxyctl.KindAutomatic, Reason: "app"}); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if _, err := ctl.Enable(proxyctl.Request{Kind: proxyctl.KindManual, Reason: "app"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	before := app.disables

	outcome := applyVerdict(ctl, verdict{disable: true, state: "l3_autoheal"}, captured)
	if outcome.action != "stale" {
		t.Fatalf("verdetto stantio applicato: %+v", outcome)
	}
	if app.disables != before {
		t.Fatal("un verdetto stantio ha spento il proxy")
	}
	if outcome.err == nil || !errors.Is(outcome.err, proxyctl.ErrStaleGeneration) {
		t.Fatalf("l'errore stantio non e' riportato: %v", outcome.err)
	}
	if snapAfter, _ := ctl.Snapshot(); snapAfter.SecondsSinceSafety < 3600 {
		t.Fatal("un verdetto stantio non deve registrare uno spegnimento di sicurezza")
	}
}

func TestGuardAppliesFreshVerdictAndRecordsSafetyShutdown(t *testing.T) {
	ctl, app := guardFixture(t)
	if _, err := ctl.Enable(proxyctl.Request{Kind: proxyctl.KindManual, Reason: "test"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	snap, _ := ctl.Snapshot()
	outcome := applyVerdict(ctl, verdict{disable: true, state: "l3_autoheal"}, snap.Generation)
	if outcome.action != "proxy_off" || outcome.err != nil {
		t.Fatalf("verdetto fresco non applicato: %+v", outcome)
	}
	if app.disables != 1 {
		t.Fatalf("spegnimenti: %d, atteso 1", app.disables)
	}
	after, _ := ctl.Snapshot()
	if after.SecondsSinceSafety > 1 {
		t.Fatalf("spegnimento di sicurezza non registrato: %+v", after)
	}
}

func TestGuardReportsDisableFailureInsteadOfClaimingSuccess(t *testing.T) {
	ctl, _ := guardFixture(t)
	// Nessuna transizione: la generation attesa e' fuori tempo massimo.
	outcome := applyVerdict(ctl, verdict{disable: true, state: "l3_autoheal"}, 99)
	if outcome.action == "proxy_off" {
		t.Fatalf("azione dichiarata riuscita senza esserlo: %+v", outcome)
	}
	if outcome.err == nil {
		t.Fatal("errore non propagato")
	}
}

func TestGuardUnconditionalSafetyLevelsIgnoreGeneration(t *testing.T) {
	ctl, app := guardFixture(t)
	if _, err := ctl.Enable(proxyctl.Request{Kind: proxyctl.KindManual, Reason: "test"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	// L1/L2 non dipendono da una sonda: la loro prova e' istantanea e vale
	// sempre, quindi non passano nessuna generation attesa.
	outcome := safetyOff(ctl, "l1_app_down")
	if outcome.action != "proxy_off" || outcome.err != nil {
		t.Fatalf("L1 non applicato: %+v", outcome)
	}
	if app.disables != 1 {
		t.Fatalf("spegnimenti: %d, atteso 1", app.disables)
	}
}
