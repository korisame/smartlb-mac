package proxyctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	stateFileName      = "proxy-state.json"
	lockFileName       = "proxy.lock"
	legacyAutohealFile = "last-autoheal"
	stateVersion       = 1
)

// Valori di ProxyState e Preference. Restano stringhe perche' finiscono nel
// JSON letto dall'app Swift e nei log: un intero cambierebbe significato senza
// che nessuno se ne accorga.
const (
	ProxyOn  = "on"
	ProxyOff = "off"

	PreferenceAutomatic = "automatic"
	PreferenceOn        = "on"
	PreferenceOff       = "off"
)

// persistedState e' l'unica verita' condivisa fra app, guard, daemon e CLI.
// Si scrive sempre sotto il lock di mutazione, con file temporaneo + rename,
// cosi' un lettore vede lo stato di prima o quello di dopo, mai meta'.
type persistedState struct {
	Version int `json:"version"`
	// Generation avanza a ogni transizione fisica riuscita. Chi ha catturato
	// una generation prima di una sonda lenta puo' accorgersi che il mondo e'
	// cambiato sotto i piedi e buttare via il proprio verdetto.
	Generation uint64 `json:"generation"`
	Proxy      string `json:"proxy"`
	Preference string `json:"preference"`
	// Pending e' il marcatore "mutazione in volo": se un processo muore fra il
	// comando networksetup e la scrittura dello stato, resta qui e lo stato
	// vale come incoerente finche' uno spegnimento non riconcilia.
	Pending            string  `json:"pending,omitempty"`
	LastTransitionUnix int64   `json:"last_transition_unix"`
	LastSafetyShutdown int64   `json:"last_safety_shutdown_unix"`
	Rearms             []int64 `json:"rearms_unix"`
	LastReason         string  `json:"last_reason"`
	LastOverride       bool    `json:"last_override"`
	UpdatedUnix        int64   `json:"updated_unix"`
}

// Snapshot e' la fotografia a sola lettura per CLI e app: nessun comando di
// rete, solo il file di stato.
type Snapshot struct {
	Generation         uint64  `json:"generation"`
	Proxy              string  `json:"proxy"`
	Preference         string  `json:"preference"`
	Consistent         bool    `json:"consistent"`
	SecondsSinceSafety float64 `json:"seconds_since_safety"`
	RetryAfterSeconds  float64 `json:"retry_after_s"`
	RetryDelaySeconds  float64 `json:"retry_delay_s"`
	RearmsInWindow     int     `json:"rearms_in_window"`
	MaxRearms          int     `json:"max_rearms"`
	CooldownSeconds    float64 `json:"cooldown_s"`
	SafetyWindowSecond float64 `json:"safety_window_s"`
	LastReason         string  `json:"last_reason"`
	LastOverride       bool    `json:"last_override"`
	UpdatedUnix        int64   `json:"updated_unix"`
}

// ErrInconsistentState segnala uno stato illeggibile o una mutazione rimasta a
// meta'. Vieta le accensioni e permette gli spegnimenti: nel dubbio si sta in
// rete diretta, che e' sempre la posizione sicura.
var ErrInconsistentState = errors.New("proxyctl: stato del proxy non affidabile")

func (c *Controller) statePath() string { return filepath.Join(c.dir, stateFileName) }
func (c *Controller) lockPath() string  { return filepath.Join(c.dir, lockFileName) }

// loadState legge lo stato. Un file assente e' uno stato nuovo e coerente; un
// file illeggibile e' uno stato incoerente, e la differenza conta.
func (c *Controller) loadState() (persistedState, bool) {
	raw, err := os.ReadFile(c.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return c.freshState(), true
	}
	if err != nil {
		return c.freshState(), false
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return c.freshState(), false
	}
	if st.Version != stateVersion || (st.Proxy != ProxyOn && st.Proxy != ProxyOff) {
		return st, false
	}
	switch st.Preference {
	case PreferenceAutomatic, PreferenceOn, PreferenceOff:
	default:
		st.Preference = PreferenceAutomatic
	}
	return st, st.Pending == ""
}

// freshState adotta il marcatore di auto-heal della versione precedente: un
// aggiornamento non deve regalare una riaccensione immediata subito dopo uno
// spegnimento di sicurezza appena avvenuto.
func (c *Controller) freshState() persistedState {
	// La generation parte da 1: cosi' il valore zero di ExpectGeneration puo'
	// significare "non mi interessa" senza ambiguita' con uno stato appena nato.
	st := persistedState{
		Version:    stateVersion,
		Generation: 1,
		Proxy:      ProxyOff,
		Preference: PreferenceAutomatic,
	}
	if raw, err := os.ReadFile(filepath.Join(c.dir, legacyAutohealFile)); err == nil {
		if ts, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil {
			st.LastSafetyShutdown = ts
		}
	}
	return st
}

// saveState scrive in modo atomico: temporaneo nello stesso filesystem, fsync,
// rename. Nessun lettore puo' vedere un JSON troncato.
func (c *Controller) saveState(st persistedState) error {
	st.Version = stateVersion
	st.UpdatedUnix = c.now().Unix()
	out, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("proxyctl: serializzazione stato: %w", err)
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return fmt.Errorf("proxyctl: creazione %s: %w", c.dir, err)
	}
	tmp, err := os.CreateTemp(c.dir, ".proxy-state-*.tmp")
	if err != nil {
		return fmt.Errorf("proxyctl: file temporaneo: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("proxyctl: permessi stato: %w", err)
	}
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return fmt.Errorf("proxyctl: scrittura stato: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("proxyctl: sync stato: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("proxyctl: chiusura stato: %w", err)
	}
	if err := os.Rename(name, c.statePath()); err != nil {
		return fmt.Errorf("proxyctl: pubblicazione stato: %w", err)
	}
	return nil
}

func (c *Controller) snapshotOf(st persistedState, consistent bool) Snapshot {
	now := c.now()
	since := secondsNever
	if st.LastSafetyShutdown > 0 {
		since = now.Sub(time.Unix(st.LastSafetyShutdown, 0)).Seconds()
		if since < 0 {
			since = 0
		}
	}
	return Snapshot{
		Generation:         st.Generation,
		Proxy:              st.Proxy,
		Preference:         st.Preference,
		Consistent:         consistent,
		SecondsSinceSafety: since,
		RetryAfterSeconds:  c.retryAfter(st).Seconds(),
		RetryDelaySeconds:  c.retryDelay(st).Seconds(),
		RearmsInWindow:     len(rearmsWithin(st.Rearms, now, c.rearmWindow)),
		MaxRearms:          0, // compatibilita JSON: zero indica nessun tetto rigido
		CooldownSeconds:    c.cooldown.Seconds(),
		SafetyWindowSecond: c.safetyWindow.Seconds(),
		LastReason:         st.LastReason,
		LastOverride:       st.LastOverride,
		UpdatedUnix:        st.UpdatedUnix,
	}
}

// secondsNever significa "non e' mai successo": un auto-heal mai avvenuto e'
// infinitamente lontano e non deve far scattare nessun cooldown. Il valore e'
// finito perche' questo numero finisce nel JSON letto dall'app, dove +Inf non
// esiste.
const secondsNever = 1e9

func rearmsWithin(all []int64, now time.Time, window time.Duration) []int64 {
	cut := now.Add(-window).Unix()
	out := make([]int64, 0, len(all))
	for _, ts := range all {
		if ts >= cut {
			out = append(out, ts)
		}
	}
	return out
}
