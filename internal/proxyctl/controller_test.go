package proxyctl

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeApplier sostituisce networksetup. Registra le chiamate e, soprattutto,
// urla se due mutazioni fisiche si sovrappongono: e' esattamente la corsa che
// il coordinatore deve rendere impossibile.
type fakeApplier struct {
	mu       sync.Mutex
	inFlight int32
	overlap  int32
	enables  int
	disables int
	on       bool
	delay    time.Duration

	enableErr  error
	disableErr error

	// onEnable, se impostato PRIMA dell'uso, gira dentro Enable: serve a
	// simulare guasti che compaiono a meta' mutazione (es. disco in sola
	// lettura dopo il comando fisico).
	onEnable func()
}

func (f *fakeApplier) enter() {
	if atomic.AddInt32(&f.inFlight, 1) > 1 {
		atomic.AddInt32(&f.overlap, 1)
	}
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
}

func (f *fakeApplier) leave() { atomic.AddInt32(&f.inFlight, -1) }

func (f *fakeApplier) Enable(host string, port int) ([]string, error) {
	f.enter()
	defer f.leave()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onEnable != nil {
		f.onEnable()
	}
	f.enables++
	if f.enableErr != nil {
		return []string{"Wi-Fi"}, f.enableErr
	}
	f.on = true
	return []string{"Wi-Fi", "iPhone USB"}, nil
}

func (f *fakeApplier) Disable() ([]string, error) {
	f.enter()
	defer f.leave()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disables++
	if f.disableErr != nil {
		return []string{"Wi-Fi"}, f.disableErr
	}
	f.on = false
	return []string{"Wi-Fi", "iPhone USB"}, nil
}

func (f *fakeApplier) Enabled() bool { return f.enabled() }

func (f *fakeApplier) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enables, f.disables
}

func (f *fakeApplier) enabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestController(t *testing.T, dir string, app Applier, clk *fakeClock) *Controller {
	t.Helper()
	c, err := New(Options{Dir: dir, Applier: app, Now: clk.now, LockTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func newFixture(t *testing.T) (*Controller, *fakeApplier, *fakeClock, string) {
	t.Helper()
	dir := t.TempDir()
	app := &fakeApplier{}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	return newTestController(t, dir, app, clk), app, clk, dir
}

func TestEnableThenDisableAdvancesGeneration(t *testing.T) {
	c, app, _, _ := newFixture(t)
	r1, err := c.Enable(Request{Kind: KindManual, Reason: "cli"})
	if err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if !r1.Applied || r1.Proxy != ProxyOn {
		t.Fatalf("enable non applicato: %+v", r1)
	}
	r2, err := c.Disable(Request{Kind: KindManual, Reason: "cli"})
	if err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if r2.Generation <= r1.Generation {
		t.Fatalf("generation non avanzata: %d -> %d", r1.Generation, r2.Generation)
	}
	if app.enabled() {
		t.Fatal("il proxy risulta ancora acceso nell'applier")
	}
	snap, err := c.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Proxy != ProxyOff || snap.Generation != r2.Generation {
		t.Fatalf("snapshot incoerente: %+v", snap)
	}
}

func TestManualEnableSetsPreferenceAndAutomaticEnableDoesNot(t *testing.T) {
	c, _, _, _ := newFixture(t)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable manuale: %v", err)
	}
	if snap, _ := c.Snapshot(); snap.Preference != PreferenceOn {
		t.Fatalf("la preferenza manuale non e' stata registrata: %+v", snap)
	}
	if _, err := c.Disable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Disable manuale: %v", err)
	}
	if snap, _ := c.Snapshot(); snap.Preference != PreferenceOff {
		t.Fatalf("off manuale non registrato: %+v", snap)
	}
	// L'off manuale deve sopravvivere a qualunque richiesta automatica.
	if _, err := c.Enable(Request{Kind: KindAutomatic, Reason: "app"}); !errors.Is(err, ErrManualOff) {
		t.Fatalf("accensione automatica con off manuale: err=%v", err)
	}
}

func TestManualOffSurvivesRestart(t *testing.T) {
	c, app, clk, dir := newFixture(t)
	if _, err := c.Disable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	restarted := newTestController(t, dir, app, clk)
	if _, err := restarted.Enable(Request{Kind: KindAutomatic, Reason: "app"}); !errors.Is(err, ErrManualOff) {
		t.Fatalf("dopo il riavvio l'off manuale e' sparito: err=%v", err)
	}
}

func TestStaleAutomaticEnableIsRejectedWithoutTouchingTheSystem(t *testing.T) {
	c, app, _, _ := newFixture(t)
	snap, _ := c.Snapshot()
	captured := snap.Generation
	// Qualcun altro commuta nel frattempo: la generation cambia.
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if _, err := c.Disable(Request{Kind: KindAutomatic, Reason: "app"}); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	enables, disables := app.counts()
	_, err := c.Enable(Request{Kind: KindAutomatic, Reason: "app", ExpectGeneration: captured})
	if !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("accensione stantia accettata: err=%v", err)
	}
	e2, d2 := app.counts()
	if e2 != enables || d2 != disables {
		t.Fatalf("una richiesta stantia ha toccato il sistema: %d/%d -> %d/%d", enables, disables, e2, d2)
	}
}

func TestStaleSafetyVerdictIsRejected(t *testing.T) {
	c, app, _, _ := newFixture(t)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	snap, _ := c.Snapshot()
	stale := snap.Generation - 1
	_, disables := app.counts()
	_, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l3", ExpectGeneration: stale})
	if !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("verdetto L3 stantio accettato: err=%v", err)
	}
	if _, d2 := app.counts(); d2 != disables {
		t.Fatal("un verdetto stantio ha spento il proxy")
	}
	if !app.enabled() {
		t.Fatal("il proxy e' stato spento da un verdetto stantio")
	}
}

func TestSafetyShutdownBlocksAutomaticRearmDuringCooldown(t *testing.T) {
	c, _, clk, _ := newFixture(t)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l3"}); err != nil {
		t.Fatalf("Disable sicurezza: %v", err)
	}
	// Preferenza manuale "on" resta, ma il cooldown vale comunque.
	clk.advance(5 * time.Second)
	if _, err := c.Enable(Request{Kind: KindAutomatic, Reason: "app"}); !errors.Is(err, ErrSafetyCooldown) {
		t.Fatalf("rientro automatico durante il cooldown: err=%v", err)
	}
	clk.advance(30 * time.Second)
	if _, err := c.Enable(Request{Kind: KindAutomatic, Reason: "app"}); err != nil {
		t.Fatalf("passato il cooldown il rientro deve essere permesso: %v", err)
	}
}

func TestManualToggleDoesNotSilentlyBypassCooldown(t *testing.T) {
	c, app, clk, _ := newFixture(t)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l3"}); err != nil {
		t.Fatalf("Disable sicurezza: %v", err)
	}
	clk.advance(2 * time.Second)
	enables, _ := app.counts()
	_, err := c.Enable(Request{Kind: KindManual, Reason: "app_toggle"})
	if !errors.Is(err, ErrSafetyCooldown) {
		t.Fatalf("il toggle manuale ha scavalcato in silenzio il cooldown: err=%v", err)
	}
	if e2, _ := app.counts(); e2 != enables {
		t.Fatal("il toggle rifiutato ha comunque toccato il sistema")
	}
	// Con la forzatura esplicita si passa, ma resta scritto nello stato.
	res, err := c.Enable(Request{Kind: KindManual, Reason: "app_toggle", Force: true})
	if err != nil {
		t.Fatalf("forzatura esplicita rifiutata: %v", err)
	}
	if !res.Overridden {
		t.Fatal("la forzatura non e' stata registrata nel risultato")
	}
	snap, _ := c.Snapshot()
	if snap.LastReason == "" || !snap.LastOverride {
		t.Fatalf("la forzatura non e' tracciata nello stato: %+v", snap)
	}
}

func TestRearmCapSurvivesRestart(t *testing.T) {
	c, app, clk, dir := newFixture(t)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l3"}); err != nil {
			t.Fatalf("Disable %d: %v", i, err)
		}
		clk.advance(31 * time.Second)
		if _, err := c.Enable(Request{Kind: KindAutomatic, Reason: "app"}); err != nil {
			t.Fatalf("rearm %d: %v", i, err)
		}
	}
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l3"}); err != nil {
		t.Fatalf("Disable finale: %v", err)
	}
	clk.advance(31 * time.Second)
	restarted := newTestController(t, dir, app, clk)
	if _, err := restarted.Enable(Request{Kind: KindAutomatic, Reason: "app"}); !errors.Is(err, ErrRearmCap) {
		t.Fatalf("il tetto dei rientri non e' sopravvissuto al riavvio: err=%v", err)
	}
	snap, _ := restarted.Snapshot()
	if snap.RearmsInWindow < 3 {
		t.Fatalf("prove di rientro non persistite: %+v", snap)
	}
	// The hourly cap must not disappear when the five-minute cooldown ends.
	clk.advance(6 * time.Minute)
	if _, err := restarted.Enable(Request{Kind: KindAutomatic, Reason: "app"}); !errors.Is(err, ErrRearmCap) {
		t.Fatalf("hourly cap expired after only six minutes: %v", err)
	}
	clk.advance(time.Hour)
	if _, err := restarted.Enable(Request{Kind: KindAutomatic, Reason: "app"}); err != nil {
		t.Fatalf("fuori finestra il rientro deve essere permesso: %v", err)
	}
}

func TestFailedEnableRollsBackAndDoesNotPersistSuccess(t *testing.T) {
	c, app, _, _ := newFixture(t)
	app.enableErr = errors.New("networksetup: boom")
	_, err := c.Enable(Request{Kind: KindManual, Reason: "cli"})
	if err == nil {
		t.Fatal("un enable fallito deve restituire errore")
	}
	if _, disables := app.counts(); disables == 0 {
		t.Fatal("nessun rollback dopo un enable fallito")
	}
	snap, serr := c.Snapshot()
	if serr != nil {
		t.Fatalf("Snapshot: %v", serr)
	}
	if snap.Proxy != ProxyOff {
		t.Fatalf("stato bugiardo dopo un enable fallito: %+v", snap)
	}
	if !snap.Consistent {
		t.Fatalf("dopo un rollback riuscito lo stato deve tornare coerente: %+v", snap)
	}
}

func TestDisableErrorIsReturnedNotSwallowed(t *testing.T) {
	c, app, _, _ := newFixture(t)
	app.disableErr = errors.New("networksetup: no such service")
	_, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l1"})
	if err == nil {
		t.Fatal("gli errori di Disable non devono essere ingoiati")
	}
}

func TestCorruptedStateBlocksEnableButAllowsDisable(t *testing.T) {
	c, app, clk, dir := newFixture(t)
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte("{non json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	c = newTestController(t, dir, app, clk)
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); !errors.Is(err, ErrInconsistentState) {
		t.Fatalf("stato corrotto e accensione permessa: err=%v", err)
	}
	if e, _ := app.counts(); e != 0 {
		t.Fatal("stato corrotto: nessuna accensione doveva raggiungere il sistema")
	}
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l1"}); err != nil {
		t.Fatalf("lo spegnimento sicuro deve restare possibile: %v", err)
	}
	snap, err := c.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !snap.Consistent || snap.Proxy != ProxyOff {
		t.Fatalf("lo spegnimento non ha riparato lo stato: %+v", snap)
	}
	clk.advance(31 * time.Second) // fuori dal cooldown appena registrato
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); err != nil {
		t.Fatalf("dopo la riparazione l'accensione deve tornare possibile: %v", err)
	}
}

func TestInterruptedMutationIsNotReportedAsSuccess(t *testing.T) {
	c, app, clk, dir := newFixture(t)
	// Simula un processo morto a meta' mutazione: il marcatore in volo resta.
	if err := c.SetPreference(PreferenceAutomatic, "init"); err != nil {
		t.Fatalf("SetPreference: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	st.Pending = "enable"
	out, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, stateFileName), out, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	c = newTestController(t, dir, app, clk)
	snap, err := c.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Consistent {
		t.Fatal("una mutazione interrotta non puo' risultare coerente")
	}
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); !errors.Is(err, ErrInconsistentState) {
		t.Fatalf("accensione permessa su stato in volo: err=%v", err)
	}
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "reconcile"}); err != nil {
		t.Fatalf("lo spegnimento deve riconciliare: %v", err)
	}
	if snap, _ := c.Snapshot(); !snap.Consistent {
		t.Fatal("lo spegnimento non ha riconciliato lo stato")
	}
}

func TestConcurrentMutationsNeverOverlap(t *testing.T) {
	dir := t.TempDir()
	app := &fakeApplier{delay: 300 * time.Microsecond}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	// Piu' controller sullo stesso dir: ognuno apre il proprio descrittore di
	// lock, quindi si contendono davvero il file come farebbero due processi.
	const writers = 8
	const rounds = 25
	ctls := make([]*Controller, writers)
	for i := range ctls {
		ctls[i] = newTestController(t, dir, app, clk)
	}
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				if (i+r)%2 == 0 {
					_, _ = ctls[i].Enable(Request{Kind: KindManual, Reason: "stress", Force: true})
				} else {
					_, _ = ctls[i].Disable(Request{Kind: KindSafety, Reason: "stress"})
				}
			}
		}(i)
	}
	wg.Wait()
	if n := atomic.LoadInt32(&app.overlap); n != 0 {
		t.Fatalf("%d mutazioni fisiche sovrapposte: la corsa e' ancora li'", n)
	}
	snap, err := c0Snapshot(ctls[0])
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Generation == 0 {
		t.Fatal("nessuna transizione registrata")
	}
	if !snap.Consistent {
		t.Fatalf("stato incoerente dopo lo stress: %+v", snap)
	}
}

func c0Snapshot(c *Controller) (Snapshot, error) { return c.Snapshot() }

func TestSafetyIntentPreemptsAnEnableInFlight(t *testing.T) {
	dir := t.TempDir()
	app := &fakeApplier{delay: 150 * time.Millisecond}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	enabler := newTestController(t, dir, app, clk)
	safety := newTestController(t, dir, app, clk)

	done := make(chan error, 1)
	go func() {
		_, err := enabler.Enable(Request{Kind: KindManual, Reason: "cli"})
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	if _, err := safety.Disable(Request{Kind: KindSafety, Reason: "guard_l2"}); err != nil {
		t.Fatalf("lo spegnimento di sicurezza deve andare a buon fine: %v", err)
	}
	if err := <-done; err != nil && !errors.Is(err, ErrPreemptedBySafety) {
		t.Fatalf("errore inatteso sull'accensione: %v", err)
	}
	if app.enabled() {
		t.Fatal("il proxy e' rimasto acceso nonostante lo spegnimento di sicurezza")
	}
	snap, _ := safety.Snapshot()
	if snap.Proxy != ProxyOff {
		t.Fatalf("stato finale sbagliato: %+v", snap)
	}
	if n := atomic.LoadInt32(&app.overlap); n != 0 {
		t.Fatalf("%d mutazioni sovrapposte", n)
	}
}

func TestSnapshotIsReadOnlyAndCheap(t *testing.T) {
	c, app, _, _ := newFixture(t)
	for i := 0; i < 50; i++ {
		if _, err := c.Snapshot(); err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
	}
	if e, d := app.counts(); e != 0 || d != 0 {
		t.Fatalf("la lettura di stato ha invocato il sistema: %d enable, %d disable", e, d)
	}
}

func TestLockTimeoutReturnsErrorInsteadOfBypassing(t *testing.T) {
	dir := t.TempDir()
	app := &fakeApplier{}
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	c, err := New(Options{Dir: dir, Applier: app, Now: clk.now, LockTimeout: 120 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	release, err := holdLockForTest(dir)
	if err != nil {
		t.Fatalf("lock esterno: %v", err)
	}
	defer release()
	if _, err := c.Enable(Request{Kind: KindManual, Reason: "cli"}); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("accensione senza lock: err=%v", err)
	}
	if _, err := c.Disable(Request{Kind: KindSafety, Reason: "guard_l1"}); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("spegnimento eseguito senza lock: err=%v", err)
	}
	if e, d := app.counts(); e != 0 || d != 0 {
		t.Fatalf("mutazione eseguita fuori dal lock: %d enable, %d disable", e, d)
	}
}

func TestSingletonRefusesASecondHolder(t *testing.T) {
	dir := t.TempDir()
	release, err := AcquireSingleton(dir, "guard")
	if err != nil {
		t.Fatalf("primo singleton: %v", err)
	}
	if _, err := AcquireSingleton(dir, "guard"); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("secondo guard ammesso: err=%v", err)
	}
	release()
	release2, err := AcquireSingleton(dir, "guard")
	if err != nil {
		t.Fatalf("dopo il rilascio il singleton deve tornare disponibile: %v", err)
	}
	release2()
}

func TestLegacyAutohealMarkerIsAdopted(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeClock{t: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	legacy := clk.now().Add(-10 * time.Second).Unix()
	if err := os.WriteFile(filepath.Join(dir, legacyAutohealFile), []byte(strconv.FormatInt(legacy, 10)+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	app := &fakeApplier{}
	c := newTestController(t, dir, app, clk)
	if _, err := c.Enable(Request{Kind: KindAutomatic, Reason: "app"}); !errors.Is(err, ErrSafetyCooldown) {
		t.Fatalf("il marcatore legacy dell'auto-heal e' stato ignorato: err=%v", err)
	}
}

func TestSetPreferenceIsPersistedAndMigratedOnce(t *testing.T) {
	c, app, clk, dir := newFixture(t)
	if err := c.SetPreference(PreferenceOff, "migrazione"); err != nil {
		t.Fatalf("SetPreference: %v", err)
	}
	restarted := newTestController(t, dir, app, clk)
	snap, _ := restarted.Snapshot()
	if snap.Preference != PreferenceOff {
		t.Fatalf("preferenza non persistita: %+v", snap)
	}
	if e, d := app.counts(); e != 0 || d != 0 {
		t.Fatal("SetPreference non deve toccare la configurazione di rete")
	}
}
