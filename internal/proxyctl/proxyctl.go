// Package proxyctl e' l'unica autorita' che cambia il proxy di sistema.
//
// Prima esistevano quattro scrittori indipendenti (app, guard, CLI, daemon):
// ognuno lanciava networksetup servizio per servizio, quindi due transizioni
// sovrapposte potevano lasciare il Mac con meta' configurazione, e un verdetto
// nato da una sonda lenta poteva spegnere un'accensione decisa dopo di lui.
//
// Qui le mutazioni sono serializzate da un flock(2) fra processi e lo stato
// autorevole vive in un solo file scritto in modo atomico. Chi decide cattura
// una generation PRIMA di sondare la rete e la ripresenta al momento di agire:
// se nel frattempo il mondo e' cambiato, la sua decisione e' vecchia e viene
// rifiutata invece di essere applicata alla cieca.
//
// Regole non negoziabili:
//   - Uno spegnimento e' sempre ammesso quando lo stato e' incerto. Una
//     accensione no: nel dubbio si resta in rete diretta.
//   - Nessuno esegue networksetup fuori dal lock, nemmeno in emergenza.
//   - Un'accensione fallita non viene mai registrata come riuscita: si tenta
//     il rollback e si restituisce l'errore vero.
package proxyctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Kind distingue chi chiede la transizione, perche' le regole cambiano.
type Kind string

const (
	// KindAutomatic e' una decisione presa da un programma su base sonde:
	// rispetta preferenza manuale, cooldown e tetto dei rientri.
	KindAutomatic Kind = "automatic"
	// KindManual e' un'azione dell'utente: aggiorna la preferenza persistente
	// e puo' scavalcare il cooldown solo dichiarandolo (Force).
	KindManual Kind = "manual"
	// KindSafety e' uno spegnimento di protezione: ha la precedenza e non
	// aspetta nessuna soglia.
	KindSafety Kind = "safety"
)

// Request e' l'intento sottoposto al coordinatore.
type Request struct {
	Kind Kind
	// Reason finisce nello stato e nei log: serve a capire, mesi dopo, chi ha
	// spento cosa.
	Reason string
	// ExpectGeneration, se diverso da zero, e' la generation catturata prima
	// delle sonde. Se non corrisponde piu', la richiesta e' stantia.
	ExpectGeneration uint64
	// Force e' l'unico modo di scavalcare il cooldown di sicurezza, ed e'
	// riservato a un'azione umana esplicita. Resta scritto nello stato.
	Force bool
}

// Result descrive cosa e' successo davvero, non cosa era stato chiesto.
type Result struct {
	Applied    bool
	Proxy      string
	Generation uint64
	Services   []string
	Overridden bool
	Note       string
}

var (
	// ErrStaleGeneration: la decisione e' nata prima di una transizione altrui.
	ErrStaleGeneration = errors.New("proxyctl: decisione stantia, la configurazione e' cambiata durante le sonde")
	// ErrManualOff: l'utente ha spento a mano, nessun automatismo riaccende.
	ErrManualOff = errors.New("proxyctl: proxy spento manualmente")
	// ErrSafetyCooldown: troppo presto dopo uno spegnimento di sicurezza.
	ErrSafetyCooldown = errors.New("proxyctl: cooldown di sicurezza attivo")
	// ErrRearmCap: gia' troppi rientri dopo lo stesso guasto.
	ErrRearmCap = errors.New("proxyctl: troppi rientri dopo uno spegnimento di sicurezza")
	// ErrPreemptedBySafety: un'accensione e' stata annullata da uno spegnimento
	// di sicurezza depositato mentre era in corso.
	ErrPreemptedBySafety = errors.New("proxyctl: accensione annullata da uno spegnimento di sicurezza")
)

// Applier e' il confine verso il sistema operativo: e' quello che i test
// sostituiscono per non toccare la rete vera del Mac.
type Applier interface {
	Enable(host string, port int) ([]string, error)
	Disable() ([]string, error)
	// Enabled e' la lettura globale (scutil) usata dai chiamanti per la
	// diagnostica. NOTA: riflette solo il servizio attivo, quindi il
	// coordinatore non la usa per promuovere a successo uno spegnimento
	// fallito su un servizio secondario.
	Enabled() bool
}

// ContextApplier e' l'estensione facoltativa di Applier che accetta un
// context: porta il tetto di tempo dell'intera mutazione e la cancellazione
// quando un intento di sicurezza applicabile viene depositato durante una
// accensione. Gli applier senza context restano validi: perdono solo
// l'interruzione a meta' lista.
type ContextApplier interface {
	EnableContext(ctx context.Context, host string, port int) ([]string, error)
	DisableContext(ctx context.Context) ([]string, error)
}

func (c *Controller) applyEnable(ctx context.Context, host string, port int) ([]string, error) {
	if ca, ok := c.applier.(ContextApplier); ok {
		return ca.EnableContext(ctx, host, port)
	}
	return c.applier.Enable(host, port)
}

func (c *Controller) applyDisable(ctx context.Context) ([]string, error) {
	if ca, ok := c.applier.(ContextApplier); ok {
		return ca.DisableContext(ctx)
	}
	return c.applier.Disable()
}

// Options configura il coordinatore. I valori a zero prendono il default.
type Options struct {
	Dir          string
	Applier      Applier
	Now          func() time.Time
	LockTimeout  time.Duration
	Host         string
	Port         int
	Cooldown     time.Duration
	SafetyWindow time.Duration
	RearmWindow  time.Duration
	MaxRearms    int
	// MutationTimeout limita l'INTERA mutazione fisica (scoperta servizi
	// compresa), non il singolo comando. Un rollback ha lo stesso budget,
	// separato: la direzione sicura non resta mai senza tempo.
	MutationTimeout time.Duration
}

// Controller serializza le mutazioni e custodisce lo stato autorevole.
type Controller struct {
	dir          string
	applier      Applier
	now          func() time.Time
	lockTimeout  time.Duration
	host         string
	port         int
	cooldown     time.Duration
	safetyWindow time.Duration
	rearmWindow  time.Duration
	maxRearms    int
	opTimeout    time.Duration
}

// Default in linea con quelli che l'app usava in memoria: attesa di 30s dopo
// uno spegnimento di sicurezza, regola attiva per 5 minuti, non piu' di 3
// rientri nella stessa ora. La differenza e' che ora sopravvivono al riavvio.
const (
	DefaultCooldown     = 30 * time.Second
	DefaultSafetyWindow = 300 * time.Second
	DefaultRearmWindow  = time.Hour
	DefaultMaxRearms    = 3
	DefaultLockTimeout  = 8 * time.Second
	// DefaultMutationTimeout: molto sopra il caso normale (decine di comandi
	// networksetup da centinaia di ms), molto sotto i "molti minuti" che una
	// lista di servizi con comandi impiantati produceva prima.
	DefaultMutationTimeout = 30 * time.Second
)

// DefaultDir e' la directory di stato per utente, la stessa gia' usata dal
// progetto per heartbeat e marcatori.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("proxyctl: home utente: %w", err)
	}
	return filepath.Join(home, ".config", "smartlb"), nil
}

// New crea il coordinatore. Non tocca la rete e non scrive niente: la prima
// scrittura avviene alla prima transizione.
func New(opts Options) (*Controller, error) {
	c := &Controller{
		dir:          opts.Dir,
		applier:      opts.Applier,
		now:          opts.Now,
		lockTimeout:  opts.LockTimeout,
		host:         opts.Host,
		port:         opts.Port,
		cooldown:     opts.Cooldown,
		safetyWindow: opts.SafetyWindow,
		rearmWindow:  opts.RearmWindow,
		maxRearms:    opts.MaxRearms,
		opTimeout:    opts.MutationTimeout,
	}
	if c.dir == "" {
		d, err := DefaultDir()
		if err != nil {
			return nil, err
		}
		c.dir = d
	}
	if c.applier == nil {
		c.applier = SysApplier{}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.lockTimeout <= 0 {
		c.lockTimeout = DefaultLockTimeout
	}
	if c.host == "" {
		c.host = "127.0.0.1"
	}
	if c.port == 0 {
		c.port = 1080
	}
	if c.cooldown <= 0 {
		c.cooldown = DefaultCooldown
	}
	if c.safetyWindow <= 0 {
		c.safetyWindow = DefaultSafetyWindow
	}
	if c.rearmWindow <= 0 {
		c.rearmWindow = DefaultRearmWindow
	}
	if c.maxRearms <= 0 {
		c.maxRearms = DefaultMaxRearms
	}
	if c.opTimeout <= 0 {
		c.opTimeout = DefaultMutationTimeout
	}
	return c, nil
}

// Snapshot e' la lettura economica: apre un file e basta. Nessun networksetup,
// nessun lock, cosi' l'app puo' chiamarla a ogni giro senza pagare nulla.
func (c *Controller) Snapshot() (Snapshot, error) {
	st, consistent := c.loadState()
	return c.snapshotOf(st, consistent), nil
}

// Enable accende il proxy di sistema secondo l'intento ricevuto.
func (c *Controller) Enable(req Request) (Result, error) {
	lock, err := acquireLock(c.lockPath(), c.lockTimeout)
	if err != nil {
		return Result{}, err
	}
	defer lock.release()

	// Il mondo puo' essere cambiato mentre si aspettava il lock: lo stato si
	// rilegge QUI, non prima, e tutte le regole si valutano su questo.
	st, consistent := c.loadState()
	if !consistent {
		return Result{Proxy: st.Proxy, Generation: st.Generation}, ErrInconsistentState
	}
	if req.ExpectGeneration != 0 && req.ExpectGeneration != st.Generation {
		return Result{Proxy: st.Proxy, Generation: st.Generation},
			fmt.Errorf("%w (attesa %d, attuale %d)", ErrStaleGeneration, req.ExpectGeneration, st.Generation)
	}
	if req.Kind == KindAutomatic && st.Preference == PreferenceOff {
		return Result{Proxy: st.Proxy, Generation: st.Generation}, ErrManualOff
	}
	override := false
	if err := c.checkRearmGate(st); err != nil {
		if req.Kind != KindManual || !req.Force {
			return Result{Proxy: st.Proxy, Generation: st.Generation}, err
		}
		// Passa solo perche' un umano lo ha chiesto per iscritto, e resta
		// scritto anche nello stato: nessuna deroga silenziosa.
		override = true
	}

	// Marcatore di mutazione in volo: se il processo muore qui, il prossimo
	// lettore sa che lo stato non e' affidabile e vietera' le accensioni.
	inFlight := st
	inFlight.Pending = "enable"
	inFlight.LastReason = req.Reason
	if err := c.saveState(inFlight); err != nil {
		return Result{Proxy: st.Proxy, Generation: st.Generation}, err
	}

	// L'accensione ha un tetto di tempo complessivo e viene interrotta appena
	// qualcuno deposita un intento di sicurezza applicabile: la sezione
	// critica resta corta e il fail-open non aspetta la fine della lista dei
	// servizi. Il lock non si scavalca mai.
	ctx, cancel := context.WithTimeout(context.Background(), c.opTimeout)
	stopWatch := c.cancelOnApplicableIntent(ctx, cancel, st.Generation)
	services, applyErr := c.applyEnable(ctx, c.host, c.port)
	stopWatch()
	cancel()

	if applyErr != nil {
		// Accensione fallita o interrotta a meta': si riporta tutto a rete
		// diretta con un budget di rollback separato e si registra lo stato
		// VERO, mai un successo inventato.
		rbCtx, rbCancel := context.WithTimeout(context.Background(), c.opTimeout)
		_, rollbackErr := c.applyDisable(rbCtx)
		rbCancel()
		rollback := st
		rollback.Pending = ""
		rollback.Proxy = ProxyOff
		rollback.Generation = st.Generation + 1
		rollback.LastTransitionUnix = c.now().Unix()
		rollback.LastReason = req.Reason + ":enable_failed"
		rollback.LastOverride = override
		if rollbackErr != nil {
			// Non si e' riusciti nemmeno a tornare indietro: lo stato resta
			// dichiarato inaffidabile finche' uno spegnimento non riesce.
			rollback.Pending = "enable"
			_ = c.saveState(rollback)
			return Result{Proxy: ProxyOff, Generation: rollback.Generation},
				fmt.Errorf("proxyctl: accensione fallita (%w) e rollback fallito: %v", applyErr, rollbackErr)
		}
		if reason, ok := c.consumeApplicableIntents(st.Generation); ok {
			// L'interruzione era uno spegnimento di sicurezza: si registra
			// come tale, cosi' cooldown e finestra partono da un verdetto
			// valido applicato, non da un fallimento qualsiasi.
			rollback.LastSafetyShutdown = c.now().Unix()
			rollback.LastReason = reason + ":preempt"
			if err := c.saveState(rollback); err != nil {
				return Result{Proxy: ProxyOff}, errors.Join(err, applyErr)
			}
			return Result{Proxy: ProxyOff, Generation: rollback.Generation, Note: "safety_preempt"},
				fmt.Errorf("%w (accensione interrotta: %v)", ErrPreemptedBySafety, applyErr)
		}
		if err := c.saveState(rollback); err != nil {
			return Result{Proxy: ProxyOff}, errors.Join(err, applyErr)
		}
		return Result{Proxy: ProxyOff, Generation: rollback.Generation, Services: services},
			fmt.Errorf("proxyctl: accensione fallita, rete diretta ripristinata: %w", applyErr)
	}

	// Qualcuno ha depositato un intento di sicurezza mentre si accendeva: lo
	// applica chi ha il lock, cosi' la promessa di fail-open si mantiene senza
	// mai far girare due networksetup insieme. Contano SOLO gli intenti la cui
	// generation attesa e' quella su cui questa accensione e' partita (o
	// nessuna, per L1/L2): un verdetto nato prima di una transizione piu'
	// recente viene scartato, non applicato alla cieca.
	if reason, ok := c.consumeApplicableIntents(st.Generation); ok {
		final := st
		final.Pending = ""
		final.Proxy = ProxyOff
		final.Generation = st.Generation + 1
		final.LastTransitionUnix = c.now().Unix()
		final.LastSafetyShutdown = c.now().Unix()
		final.LastReason = reason + ":preempt"
		final.LastOverride = override
		dCtx, dCancel := context.WithTimeout(context.Background(), c.opTimeout)
		_, derr := c.applyDisable(dCtx)
		dCancel()
		if derr != nil {
			final.Pending = "disable"
			_ = c.saveState(final)
			return Result{Proxy: ProxyOff, Generation: final.Generation},
				fmt.Errorf("proxyctl: spegnimento di sicurezza fallito dopo l'accensione: %w", derr)
		}
		if err := c.saveState(final); err != nil {
			return Result{Proxy: ProxyOff}, err
		}
		return Result{Applied: true, Proxy: ProxyOff, Generation: final.Generation, Note: "safety_preempt"},
			ErrPreemptedBySafety
	}

	done := st
	done.Pending = ""
	done.Proxy = ProxyOn
	done.Generation = st.Generation + 1
	done.LastTransitionUnix = c.now().Unix()
	done.LastReason = req.Reason
	done.LastOverride = override
	if req.Kind == KindManual {
		done.Preference = PreferenceOn
	}
	// Un'accensione dentro la finestra di sicurezza e' un rientro: si conta,
	// e il conteggio sopravvive al riavvio dell'app.
	if st.LastSafetyShutdown > 0 && c.now().Sub(time.Unix(st.LastSafetyShutdown, 0)) < c.rearmWindow {
		done.Rearms = append(rearmsWithin(st.Rearms, c.now(), c.rearmWindow), c.now().Unix())
	} else {
		done.Rearms = rearmsWithin(st.Rearms, c.now(), c.rearmWindow)
	}
	if err := c.saveState(done); err != nil {
		// Accensione riuscita ma non registrabile: un successo che nessun
		// lettore puo' vedere non e' un successo. Rollback fisico best-effort
		// sotto lo stesso lock; il marcatore in volo gia' su disco tiene lo
		// stato dichiarato inaffidabile.
		rbCtx, rbCancel := context.WithTimeout(context.Background(), c.opTimeout)
		_, rbErr := c.applyDisable(rbCtx)
		rbCancel()
		if rbErr != nil {
			return Result{Proxy: ProxyOn}, errors.Join(err, rbErr)
		}
		return Result{Proxy: ProxyOff}, err
	}
	return Result{Applied: true, Proxy: ProxyOn, Generation: done.Generation,
		Services: services, Overridden: override}, nil
}

// Disable spegne il proxy. E' l'operazione sicura: si puo' fare anche con lo
// stato incoerente, e anzi lo ripara.
func (c *Controller) Disable(req Request) (Result, error) {
	ownIntent := ""
	if req.Kind == KindSafety {
		// L'intento si deposita PRIMA di mettersi in coda: se il lock e' in
		// mano a un'accensione, sara' lei ad applicarlo appena finito. Il file
		// e' univoco per questa richiesta e porta la generation attesa: piu'
		// scrittori non si sovrascrivono e un verdetto stantio non spegne
		// un'accensione piu' recente nemmeno per questa via.
		ownIntent = c.writeSafetyIntent(req.Reason, req.ExpectGeneration)
	}
	lock, err := acquireLock(c.lockPath(), c.lockTimeout)
	if err != nil {
		// L'intento resta depositato apposta: chi tiene il lock lo applichera'
		// (o lo scartera' come stantio) per conto di questo chiamante.
		return Result{}, err
	}
	defer lock.release()

	st, consistent := c.loadState()
	if req.ExpectGeneration != 0 && consistent && req.ExpectGeneration != st.Generation {
		// Si ritira solo il PROPRIO intento: un altro scrittore puo' avere
		// depositato nel frattempo un intento ancora valido che non va toccato.
		if ownIntent != "" {
			_ = os.Remove(ownIntent)
		}
		return Result{Proxy: st.Proxy, Generation: st.Generation},
			fmt.Errorf("%w (attesa %d, attuale %d)", ErrStaleGeneration, req.ExpectGeneration, st.Generation)
	}

	inFlight := st
	if !consistent {
		// Stato illeggibile: si riparte da una base sicura, ma senza regalare
		// niente. Preferenza manuale, ultimo spegnimento di sicurezza e prove
		// di rientro si conservano se sono leggibili, altrimenti un file rotto
		// diventerebbe un modo comodo per azzerare le protezioni.
		base := c.freshState()
		if st.Generation > base.Generation {
			base.Generation = st.Generation
		}
		switch st.Preference {
		case PreferenceAutomatic, PreferenceOn, PreferenceOff:
			base.Preference = st.Preference
		}
		if st.LastSafetyShutdown > base.LastSafetyShutdown {
			base.LastSafetyShutdown = st.LastSafetyShutdown
		}
		if len(st.Rearms) > 0 {
			base.Rearms = st.Rearms
		}
		inFlight = base
	}
	inFlight.Pending = "disable"
	inFlight.LastReason = req.Reason
	if req.Kind == KindManual {
		// La preferenza registra l'intento dell'utente, non l'esito: si scrive
		// PRIMA del comando fisico, cosi' un apply fallito seguito da una
		// riconciliazione di sicurezza non puo' cancellare la scelta di
		// restare spenti.
		inFlight.Preference = PreferenceOff
	}
	saveErr := c.saveState(inFlight)

	// Fail-open fisico anche quando lo stato non si puo' scrivere: lo
	// spegnimento e' la direzione sicura e non deve dipendere dal disco.
	// Sempre sotto lock, con il tetto di tempo complessivo.
	ctx, cancel := context.WithTimeout(context.Background(), c.opTimeout)
	services, applyErr := c.applyDisable(ctx)
	cancel()

	if saveErr != nil {
		if applyErr != nil {
			return Result{Proxy: st.Proxy, Generation: st.Generation, Services: services},
				errors.Join(saveErr, applyErr)
		}
		if ownIntent != "" {
			_ = os.Remove(ownIntent)
		}
		// Niente successo di comodo: il proxy e' giu' ma nessun file lo
		// racconta, e chi chiama deve saperlo.
		return Result{Proxy: ProxyOff, Generation: st.Generation, Services: services},
			fmt.Errorf("proxyctl: proxy spento ma stato non registrabile: %w", saveErr)
	}
	if applyErr != nil {
		// Un errore su QUALSIASI servizio lascia il dubbio: scutil vede solo
		// il servizio attivo, quindi non puo' promuovere a successo uno
		// spegnimento fallito su un servizio secondario. Lo stato resta
		// marcato in volo (niente accensioni finche' uno spegnimento non
		// riesce pulito) e chi chiama riceve il motivo vero.
		return Result{Proxy: inFlight.Proxy, Generation: inFlight.Generation, Services: services},
			fmt.Errorf("proxyctl: spegnimento incompleto, qualche servizio puo' essere rimasto dietro il proxy: %w", applyErr)
	}

	done := inFlight
	done.Pending = ""
	done.Proxy = ProxyOff
	done.Generation = inFlight.Generation + 1
	done.LastTransitionUnix = c.now().Unix()
	done.LastOverride = false
	if req.Kind == KindSafety {
		done.LastSafetyShutdown = c.now().Unix()
	}
	if err := c.saveState(done); err != nil {
		if ownIntent != "" {
			_ = os.Remove(ownIntent)
		}
		return Result{Proxy: ProxyOff, Services: services},
			fmt.Errorf("proxyctl: proxy spento ma stato non registrato: %w", err)
	}
	// Spegnimento committato: ogni intento pendente e' soddisfatto e i file si
	// consumano tutti, cosi' il disco non accumula spazzatura e nessun intento
	// gia' esaudito puo' spegnere un'accensione futura.
	c.clearAllSafetyIntents()
	return Result{Applied: true, Proxy: ProxyOff, Generation: done.Generation, Services: services}, nil
}

// SetPreference registra la volonta' dell'utente senza toccare la rete: serve
// alla migrazione una-tantum della preferenza che stava in UserDefaults.
func (c *Controller) SetPreference(pref, reason string) error {
	switch pref {
	case PreferenceAutomatic, PreferenceOn, PreferenceOff:
	default:
		return fmt.Errorf("proxyctl: preferenza sconosciuta %q", pref)
	}
	lock, err := acquireLock(c.lockPath(), c.lockTimeout)
	if err != nil {
		return err
	}
	defer lock.release()
	st, consistent := c.loadState()
	if !consistent {
		st = c.freshState()
	}
	st.Preference = pref
	st.LastReason = reason
	return c.saveState(st)
}

func (c *Controller) withinSafetyWindow(st persistedState) bool {
	if st.LastSafetyShutdown == 0 {
		return false
	}
	return c.now().Sub(time.Unix(st.LastSafetyShutdown, 0)) < c.safetyWindow
}

// Il backoff usa lo storico persistente: 30s, 2m, poi 5m.
// Le prove vecchie escono dalla finestra dopo una connessione stabile.
func (c *Controller) retryDelay(st persistedState) time.Duration {
	n := len(rearmsWithin(st.Rearms, c.now(), c.rearmWindow))
	if n == 0 {
		return c.cooldown
	}
	if n == 1 {
		return 2 * time.Minute
	}
	return 5 * time.Minute
}

func (c *Controller) retryAfter(st persistedState) time.Duration {
	if st.LastSafetyShutdown == 0 || st.Proxy == ProxyOn {
		return 0
	}
	remaining := c.retryDelay(st) - c.now().Sub(time.Unix(st.LastSafetyShutdown, 0))
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (c *Controller) checkRearmGate(st persistedState) error {
	if remaining := c.retryAfter(st); remaining > 0 {
		return fmt.Errorf("%w (prossima verifica tra %.0fs)", ErrSafetyCooldown, remaining.Seconds())
	}
	return nil
}

const (
	// intentTTL: oltre questa eta' un intento orfano (scrittore morto senza
	// ritirarlo) non ha piu' valore operativo e si butta. Non e' un confronto
	// di identita' su orologio: serve solo a non applicare spegnimenti
	// archeologici, e la granularita' e' larga apposta.
	intentTTL = 2 * time.Minute
	// intentPollInterval: frequenza con cui il detentore del lock guarda se
	// e' comparso un intento applicabile mentre la sua accensione e' in corso.
	intentPollInterval = 100 * time.Millisecond
)

type safetyIntent struct {
	path      string
	expectGen uint64
	at        time.Time
	reason    string
}

// writeSafetyIntent deposita un file di intento NUOVO e univoco per questa
// richiesta: scrittori concorrenti non si sovrascrivono ne' si cancellano a
// vicenda, e non serve nessun confronta-e-rimuovi su un percorso condiviso.
// Ritorna il percorso del file, o "" se il deposito non e' riuscito (best
// effort: il chiamante prosegue comunque verso il lock).
func (c *Controller) writeSafetyIntent(reason string, expectGen uint64) string {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return ""
	}
	line := strconv.FormatUint(expectGen, 10) + " " +
		strconv.FormatInt(c.now().UnixNano(), 10) + " " + reason + "\n"
	tmp, err := os.CreateTemp(c.dir, ".safety-intent-*.tmp")
	if err != nil {
		return ""
	}
	name := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.WriteString(line); err != nil {
		tmp.Close()
		os.Remove(name)
		return ""
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return ""
	}
	final := filepath.Join(c.dir,
		strings.TrimSuffix(strings.TrimPrefix(filepath.Base(name), "."), ".tmp"))
	if err := os.Rename(name, final); err != nil {
		os.Remove(name)
		return ""
	}
	return final
}

// readSafetyIntents legge tutti gli intenti depositati e ripulisce i file
// illeggibili o scaduti (compreso il vecchio formato a percorso condiviso).
// Va chiamata solo dal detentore del lock di mutazione.
func (c *Controller) readSafetyIntents() []safetyIntent {
	matches, err := filepath.Glob(filepath.Join(c.dir, "safety-intent*"))
	if err != nil {
		return nil
	}
	now := c.now()
	var out []safetyIntent
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fields := strings.SplitN(strings.TrimSpace(string(raw)), " ", 3)
		if len(fields) < 2 {
			_ = os.Remove(path)
			continue
		}
		gen, genErr := strconv.ParseUint(fields[0], 10, 64)
		ns, nsErr := strconv.ParseInt(fields[1], 10, 64)
		if genErr != nil || nsErr != nil {
			_ = os.Remove(path)
			continue
		}
		at := time.Unix(0, ns)
		if d := now.Sub(at); d > intentTTL || d < -intentTTL {
			_ = os.Remove(path)
			continue
		}
		reason := "safety"
		if len(fields) == 3 && fields[2] != "" {
			reason = fields[2]
		}
		out = append(out, safetyIntent{path: path, expectGen: gen, at: at, reason: reason})
	}
	return out
}

// applicableIntent: vale ora un intento senza generation (L1/L2, prova
// istantanea) o uno la cui generation attesa e' esattamente quella su cui il
// detentore del lock sta lavorando.
func applicableIntent(in safetyIntent, gen uint64) bool {
	return in.expectGen == 0 || in.expectGen == gen
}

// consumeApplicableIntents ritira gli intenti applicabili e ritorna le loro
// ragioni. Quelli con una generation attesa diversa sono verdetti nati in un
// altro mondo: si scartano senza applicarli (il loro scrittore ricevera' il
// suo ErrStaleGeneration sotto lock), e siccome la generation non torna mai
// indietro non potranno mai piu' diventare validi.
func (c *Controller) consumeApplicableIntents(gen uint64) (string, bool) {
	var reasons []string
	for _, in := range c.readSafetyIntents() {
		if applicableIntent(in, gen) {
			reasons = append(reasons, in.reason)
		}
		_ = os.Remove(in.path)
	}
	if len(reasons) == 0 {
		return "", false
	}
	return strings.Join(reasons, "+"), true
}

func (c *Controller) hasApplicableIntent(gen uint64) bool {
	for _, in := range c.readSafetyIntents() {
		if applicableIntent(in, gen) {
			return true
		}
	}
	return false
}

func (c *Controller) clearAllSafetyIntents() {
	matches, _ := filepath.Glob(filepath.Join(c.dir, "safety-intent*"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

// cancelOnApplicableIntent osserva la directory degli intenti mentre una
// accensione e' in corso e cancella il context appena ne compare uno
// applicabile: cosi' uno spegnimento di sicurezza interrompe in fretta anche
// una mutazione lunga, senza che nessuno esegua networksetup fuori dal lock.
func (c *Controller) cancelOnApplicableIntent(ctx context.Context, cancel context.CancelFunc, gen uint64) (stop func()) {
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(intentPollInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-quit:
				return
			case <-t.C:
				if c.hasApplicableIntent(gen) {
					cancel()
					return
				}
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}
