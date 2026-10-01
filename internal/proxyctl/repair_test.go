package proxyctl

// Test di regressione per i difetti provati dalla review avversariale del
// coordinatore (coordinator-adversarial.json, 2026-09-05). Ognuno riproduce
// il difetto come comportamento osservabile, non come dettaglio interno.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func intentFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "safety-intent*"))
	if err != nil {
		t.Fatalf("glob intenti: %v", err)
	}
	return m
}

// P1-1: uno spegnimento di sicurezza deve eseguire il fail-open FISICO anche
// quando lo stato non si puo' persistere, sempre sotto lock, e propagare
// l'errore invece di inventare un successo.
func TestSafetyDisableFailsOpenWhenStateCannotBePersisted(t *testing.T) {
	c, app, _, dir := newFixture(t)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	res, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l1"})
	if err == nil {
		t.Fatal("stato non scrivibile: l'errore deve essere propagato")
	}
	if res.Applied {
		t.Fatalf("successo dichiarato senza stato registrato: %+v", res)
	}
	if _, d := app.counts(); d == 0 {
		t.Fatal("nessuno spegnimento fisico: fail-open mancato con disco non scrivibile")
	}
	if app.enabled() {
		t.Fatal("il proxy e' rimasto acceso dietro un guasto di persistenza")
	}
}

// P1-1 (variante enable): se lo stato non si registra DOPO un'accensione
// fisica riuscita, si tenta il rollback sotto lo stesso lock e lo stato resta
// dichiarato inaffidabile. Mai un proxy acceso che nessun file racconta.
func TestSaveErrorAfterEnableRollsBackUnderLock(t *testing.T) {
	c, app, _, dir := newFixture(t)
	app.onEnable = func() { _ = os.Chmod(dir, 0o500) }
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	res, err := c.Enable(Request{Kind: KindManual, Reason: "cli"})
	if err == nil {
		t.Fatal("salvataggio fallito dopo l'accensione: serve un errore")
	}
	if res.Applied {
		t.Fatalf("successo dichiarato con stato non registrato: %+v", res)
	}
	if _, d := app.counts(); d == 0 {
		t.Fatal("nessun rollback fisico dopo il salvataggio fallito")
	}
	if app.enabled() {
		t.Fatal("proxy rimasto acceso senza nessuno stato che lo registri")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	snap, err := c.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Consistent {
		t.Fatalf("lo stato deve restare dichiarato inaffidabile: %+v", snap)
	}
}

// P2-1: un verdetto L3 stantio depositato come intento mentre un'accensione
// piu' recente e' in volo NON deve spegnerla attraverso il canale laterale.
func TestStaleSafetyIntentDoesNotPreemptNewerEnableThroughSideChannel(t *testing.T) {
	dir := t.TempDir()
	app := &fakeApplier{delay: 150 * time.Millisecond}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	enabler := newTestController(t, dir, app, clk)
	safety := newTestController(t, dir, app, clk)

	// La generation avanza oltre quella catturata dal guard prima delle sonde.
	if _, err := enabler.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if _, err := enabler.Disable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	staleGen := uint64(1)

	type enableOut struct {
		res Result
		err error
	}
	done := make(chan enableOut, 1)
	go func() {
		r, err := enabler.Enable(Request{Kind: KindManual, Reason: "cli"})
		done <- enableOut{r, err}
	}()
	time.Sleep(40 * time.Millisecond) // accensione in volo, lock occupato

	_, serr := safety.Disable(Request{Kind: KindSafety, Reason: "guard_l3", ExpectGeneration: staleGen})
	if !errors.Is(serr, ErrStaleGeneration) {
		t.Fatalf("il verdetto stantio doveva essere rifiutato: err=%v", serr)
	}

	out := <-done
	if out.err != nil {
		t.Fatalf("l'accensione legittima e' stata annullata da un verdetto stantio: %v", out.err)
	}
	if !out.res.Applied || out.res.Proxy != ProxyOn {
		t.Fatalf("accensione non applicata: %+v", out.res)
	}
	if !app.enabled() {
		t.Fatal("verdetto stantio applicato attraverso il canale laterale")
	}
	if m := intentFiles(t, dir); len(m) != 0 {
		t.Fatalf("file di intento residui: %v", m)
	}
}

// P2-2: uno scrittore il cui verdetto risulta stantio deve ritirare solo il
// PROPRIO intento, mai quello ancora valido di un altro scrittore.
func TestStaleWriterDoesNotDestroyAnotherWritersIntent(t *testing.T) {
	dir := t.TempDir()
	app := &fakeApplier{}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	c := newTestController(t, dir, app, clk)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}

	// Scrittore B (L1, senza generation): lock occupato, il suo intento resta
	// depositato in attesa che qualcuno lo applichi.
	short, err := New(Options{Dir: dir, Applier: app, Now: clk.now, LockTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	release, err := holdLockForTest(dir)
	if err != nil {
		t.Fatalf("lock esterno: %v", err)
	}
	if _, err := short.Disable(Request{Kind: KindSafety, Reason: "l1_app_down"}); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("atteso ErrLockTimeout: %v", err)
	}
	release()

	// Scrittore A: verdetto L3 stantio. Deve ricevere l'errore e NON deve
	// portarsi via l'intento di B.
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l3", ExpectGeneration: 1}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("atteso ErrStaleGeneration: %v", err)
	}

	// L'intento di B e' ancora li': la prossima accensione deve applicarlo.
	_, err = c.Enable(Request{Kind: KindManual, Reason: "cli"})
	if !errors.Is(err, ErrPreemptedBySafety) {
		t.Fatalf("l'intento L1 depositato e' andato perso: err=%v", err)
	}
	if app.enabled() {
		t.Fatal("proxy acceso nonostante un intento di sicurezza pendente")
	}
	if m := intentFiles(t, dir); len(m) != 0 {
		t.Fatalf("file di intento residui: %v", m)
	}
}

// P2-2 (accumulo): due scrittori concorrenti devono produrre DUE file di
// intento distinti, e uno spegnimento riuscito li consuma tutti.
func TestConcurrentIntentWritersGetDistinctFiles(t *testing.T) {
	dir := t.TempDir()
	app := &fakeApplier{}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	c := newTestController(t, dir, app, clk)

	b1, err := New(Options{Dir: dir, Applier: app, Now: clk.now, LockTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	b2, err := New(Options{Dir: dir, Applier: app, Now: clk.now, LockTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	release, err := holdLockForTest(dir)
	if err != nil {
		t.Fatalf("lock esterno: %v", err)
	}
	if _, err := b1.Disable(Request{Kind: KindSafety, Reason: "l1_app_down"}); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("atteso ErrLockTimeout: %v", err)
	}
	if _, err := b2.Disable(Request{Kind: KindSafety, Reason: "l2_daemon_down"}); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("atteso ErrLockTimeout: %v", err)
	}
	if m := intentFiles(t, dir); len(m) != 2 {
		t.Fatalf("attesi 2 intenti distinti, trovati %d: %v", len(m), m)
	}
	release()

	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "reconcile"}); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if m := intentFiles(t, dir); len(m) != 0 {
		t.Fatalf("intenti non consumati dopo lo spegnimento riuscito: %v", m)
	}
}

// Igiene: un intento orfano e scaduto non spegne niente e viene ripulito.
func TestExpiredIntentIsIgnoredAndRemoved(t *testing.T) {
	c, app, clk, dir := newFixture(t)
	old := strconv.FormatInt(clk.now().Add(-3*time.Minute).UnixNano(), 10)
	stale := filepath.Join(dir, "safety-intent-archeologia")
	if err := os.WriteFile(stale, []byte("0 "+old+" old_guard\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	res, err := c.Enable(Request{Kind: KindManual, Reason: "cli"})
	if err != nil {
		t.Fatalf("un intento archeologico ha spento l'accensione: %v", err)
	}
	if !res.Applied || !app.enabled() {
		t.Fatalf("accensione non applicata: %+v", res)
	}
	if m := intentFiles(t, dir); len(m) != 0 {
		t.Fatalf("intento scaduto non ripulito: %v", m)
	}
}

// P2-3: la preferenza manuale di spegnimento si registra PRIMA del comando
// fisico. Un apply fallito seguito da una riconciliazione di sicurezza non
// deve far riaccendere il proxy in automatico contro la volonta' dell'utente.
func TestManualOffSurvivesFailedApplyThenSafetyReconciliation(t *testing.T) {
	c, app, clk, _ := newFixture(t)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	app.disableErr = errors.New("networksetup: boom")
	if _, err := c.Disable(Request{Kind: KindManual, Reason: "cli"}); err == nil {
		t.Fatal("uno spegnimento fallito deve dare errore")
	}
	app.disableErr = nil
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "reconcile"}); err != nil {
		t.Fatalf("riconciliazione: %v", err)
	}
	clk.advance(31 * time.Second)
	if _, err := c.Enable(Request{Kind: KindAutomatic, Reason: "app"}); !errors.Is(err, ErrManualOff) {
		t.Fatalf("la scelta manuale di spegnere e' andata persa: err=%v", err)
	}
}

// slowCtxApplier simula una mutazione lunga che pero' rispetta il context:
// serve a verificare che il coordinatore interrompa un'accensione in corso
// appena arriva un intento di sicurezza, senza mai scavalcare il lock.
type slowCtxApplier struct {
	mu       sync.Mutex
	on       bool
	disables int
	block    time.Duration
}

func (a *slowCtxApplier) Enable(host string, port int) ([]string, error) {
	return a.EnableContext(context.Background(), host, port)
}

func (a *slowCtxApplier) EnableContext(ctx context.Context, host string, port int) ([]string, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(a.block):
	}
	a.mu.Lock()
	a.on = true
	a.mu.Unlock()
	return []string{"Wi-Fi"}, nil
}

func (a *slowCtxApplier) Disable() ([]string, error) {
	a.mu.Lock()
	a.on = false
	a.disables++
	a.mu.Unlock()
	return []string{"Wi-Fi"}, nil
}

func (a *slowCtxApplier) DisableContext(ctx context.Context) ([]string, error) {
	return a.Disable()
}

func (a *slowCtxApplier) Enabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.on
}

// P2-4: la sezione critica deve permettere il fail-open in tempi brevi anche
// se la mutazione in corso e' lunga: l'intento di sicurezza la interrompe via
// context, lo spegnimento avviene comunque sotto lock.
func TestSafetyIntentCancelsInFlightEnablePromptly(t *testing.T) {
	dir := t.TempDir()
	app := &slowCtxApplier{block: 5 * time.Second}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	enabler := newTestController(t, dir, app, clk)
	safety := newTestController(t, dir, app, clk)

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := enabler.Enable(Request{Kind: KindManual, Reason: "cli"})
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := safety.Disable(Request{Kind: KindSafety, Reason: "l2_daemon_down"}); err != nil {
		t.Fatalf("fail-open non tempestivo, lo spegnimento e' fallito: %v", err)
	}
	err := <-done
	if err == nil {
		t.Fatal("l'accensione doveva essere interrotta dall'intento di sicurezza")
	}
	if !errors.Is(err, ErrPreemptedBySafety) {
		t.Fatalf("attesa preemption di sicurezza: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("fail-open in %v: non tempestivo", elapsed)
	}
	if app.Enabled() {
		t.Fatal("proxy rimasto acceso")
	}
}
