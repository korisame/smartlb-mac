// Package netwatch tells SmartLB the instant the network changes, instead of
// making it ask every second.
//
// Il 2026-08-06 alle 18:11 il telefono e' stato staccato e per circa due
// secondi le connessioni sono morte: la lista delle interfacce si aggiornava
// con un giro da un secondo e nel frattempo i socket venivano legati a una
// scheda che non c'era piu'. macOS pero' lo dice, sul routing socket: qui si
// ascolta `route -n monitor` e si sveglia chi di dovere appena qualcosa si
// muove. Effetto collaterale gradito: la scoperta periodica puo' rallentare da
// un secondo a dieci, e si smette di lanciare un processo networksetup al
// secondo per tutto il giorno.
package netwatch

import (
	"bufio"
	"context"
	"io"
	"os/exec"
	"strings"
	"time"
)

// interesting sono i messaggi che cambiano davvero le carte in tavola. RTM_GET
// e RTM_MISS arrivano di continuo per il traffico normale e non vanno seguiti.
var interesting = map[string]bool{
	"RTM_IFINFO":     true, // scheda su o giu'
	"RTM_IFANNOUNCE": true, // scheda comparsa o sparita
	"RTM_NEWADDR":    true,
	"RTM_DELADDR":    true,
	"RTM_ADD":        true,
	"RTM_DELETE":     true,
	"RTM_CHANGE":     true,
	"RTM_LOSING":     true,
}

// MessageKind estrae il tipo da una riga di `route -n monitor`, oppure "".
func MessageKind(line string) string {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "RTM_") {
		return ""
	}
	kind := line
	if i := strings.IndexAny(kind, ": "); i > 0 {
		kind = kind[:i]
	}
	if !interesting[kind] {
		return ""
	}
	return kind
}

// Scan legge l'output del monitor e chiama onChange per ogni messaggio utile.
func Scan(ctx context.Context, r io.Reader, onChange func(kind string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if kind := MessageKind(sc.Text()); kind != "" {
			onChange(kind)
		}
	}
	return sc.Err()
}

// Watch tiene acceso `route -n monitor` finche' il contesto vive, riavviandolo
// se muore, e chiama onChange al massimo una volta per finestra di debounce:
// un cambio di rete genera una raffica di messaggi, non serve reagire a tutti.
func Watch(ctx context.Context, debounce time.Duration, onChange func(kind string)) {
	fire := newCoalescer(ctx, debounce, onChange)
	backoff := time.Second
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "/sbin/route", "-n", "monitor")
		out, err := cmd.StdoutPipe()
		if err == nil && cmd.Start() == nil {
			backoff = time.Second
			_ = Scan(ctx, out, fire)
			_ = cmd.Wait()
		}
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

// newCoalescer restituisce una funzione che assorbe le raffiche: il primo
// messaggio fa partire il timer, quelli che arrivano dentro la finestra si
// fondono, e alla scadenza si chiama onChange una volta sola.
func newCoalescer(ctx context.Context, window time.Duration, onChange func(kind string)) func(string) {
	events := make(chan string, 64)
	go func() {
		var timer *time.Timer
		var fired <-chan time.Time
		pending := ""
		for {
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case kind := <-events:
				if pending == "" {
					pending = kind
				} else if !strings.Contains(pending, kind) {
					pending += "," + kind
				}
				if timer == nil {
					timer = time.NewTimer(window)
					fired = timer.C
				}
			case <-fired:
				if pending != "" {
					onChange(pending)
					pending = ""
				}
				timer, fired = nil, nil
			}
		}
	}()
	return func(kind string) {
		select {
		case events <- kind:
		default: // raffica enorme: il messaggio in piu' non aggiunge niente
		}
	}
}
