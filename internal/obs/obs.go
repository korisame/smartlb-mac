// Package obs makes the logs answer questions instead of just describing
// moments.
//
// Il 2026-08-06 la diagnosi di un blackout e' costata mezz'ora di grep su 30 MB
// di righe libere: si capiva cosa era successo a ogni singola connessione, ma
// non lo stato del sistema, non il perche' degli errori e non quando l'ambiente
// era cambiato sotto i piedi. Qui ci sono le tre cose che mancavano:
//
//  1. eventi in chiave=valore, con un tag stabile: si aggregano con un grep
//     e non cambiano quando qualcuno riscrive una frase;
//  2. una classificazione degli errori, perche' "dns_nxdomain" e "tcp_timeout"
//     sono guasti diversi che nel testo libero si assomigliano;
//  3. contatori a finestra, per avere il quadro di un minuto in una riga.
//
// Il timestamp e' ISO con offset esplicito: un daemon acceso da settimane puo'
// avere il fuso orario in cache e stampare ore che non tornano con i file.
package obs

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Logger writes structured events to one destination.
type Logger struct {
	mu        sync.Mutex
	out       io.Writer
	component string
}

func New(out io.Writer, component string) *Logger {
	return &Logger{out: out, component: component}
}

// KV is one field of an event. Order is preserved: i campi piu' importanti
// vanno per primi, cosi' una riga troncata resta leggibile.
type KV struct {
	K string
	V any
}

func F(k string, v any) KV { return KV{K: k, V: v} }

// Event writes `<ts> <component> ev=<name> k=v ...`.
func (l *Logger) Event(name string, fields ...KV) {
	if l == nil || l.out == nil {
		return
	}
	var b strings.Builder
	b.WriteString(time.Now().Format("2006-01-02T15:04:05.000Z07:00"))
	b.WriteByte(' ')
	b.WriteString(l.component)
	b.WriteString(" ev=")
	b.WriteString(name)
	for _, f := range fields {
		b.WriteByte(' ')
		b.WriteString(f.K)
		b.WriteByte('=')
		b.WriteString(value(f.V))
	}
	b.WriteByte('\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.out, b.String())
}

// value renders a field, quoting only when needed so the line stays greppable.
func value(v any) string {
	var s string
	switch t := v.(type) {
	case nil:
		return "-"
	case string:
		s = t
	case error:
		s = t.Error()
	case time.Duration:
		return formatDuration(t)
	case float64:
		return strings.TrimSuffix(fmt.Sprintf("%.2f", t), ".00")
	case []string:
		s = strings.Join(t, ",")
	default:
		s = fmt.Sprint(t)
	}
	if s == "" {
		return `""`
	}
	if strings.ContainsAny(s, " \t\"=") {
		return `"` + strings.NewReplacer(`"`, `'`, "\n", " ").Replace(s) + `"`
	}
	return s
}

func formatDuration(d time.Duration) string {
	switch {
	case d >= time.Second:
		return fmt.Sprintf("%.2fs", d.Seconds())
	case d >= time.Millisecond:
		return fmt.Sprintf("%dms", d.Milliseconds())
	default:
		return fmt.Sprintf("%dus", d.Microseconds())
	}
}

// Class turns an error into a stable bucket. Serve per contare i guasti per
// tipo: un DNS che non risolve e un TCP che non passa hanno cause e rimedi
// diversi, ma nel testo libero finiscono nello stesso mucchio.
func Class(err error) string {
	if err == nil {
		return "ok"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "DNS sinkhole"):
		return "dns_sinkhole"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsNotFound:
			return "dns_nxdomain"
		case dnsErr.IsTimeout:
			return "dns_timeout"
		default:
			return "dns_error"
		}
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "tcp_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "tcp_reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.ENETDOWN):
		return "net_unreach"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host_unreach"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "addr_unavail"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "tcp_timeout"
	}
	if strings.Contains(msg, "context deadline exceeded") {
		return "deadline"
	}
	if strings.Contains(msg, "no such host") {
		return "dns_nxdomain"
	}
	if strings.Contains(msg, "i/o timeout") {
		return "tcp_timeout"
	}
	return "other"
}

// Counters aggregate what happened in the current window, so one line a minute
// says more di mille righe per connessione.
type Counters struct {
	mu       sync.Mutex
	since    time.Time
	conns    int
	fails    int
	blocked  int
	failover int
	dnsFall  int
	byClass  map[string]int
	byBlock  map[string]int
	byIface  map[string]int
}

func NewCounters() *Counters {
	return &Counters{since: time.Now(), byClass: map[string]int{}, byBlock: map[string]int{}, byIface: map[string]int{}}
}

func (c *Counters) Conn(ifname string) {
	c.mu.Lock()
	c.conns++
	c.byIface[ifname]++
	c.mu.Unlock()
}

func (c *Counters) Fail(class string) {
	c.mu.Lock()
	c.fails++
	c.byClass[class]++
	c.mu.Unlock()
}

// Blocked conta i blocchi voluti (sinkhole DNS dell'ad blocking). Tenerli
// insieme ai guasti rendeva "fails" un numero senza significato: il 2026-08-06
// erano 127 su 131.
func (c *Counters) Blocked(class string) {
	c.mu.Lock()
	c.blocked++
	c.byBlock[class]++
	c.mu.Unlock()
}

func (c *Counters) Failover()    { c.mu.Lock(); c.failover++; c.mu.Unlock() }
func (c *Counters) DNSFallback() { c.mu.Lock(); c.dnsFall++; c.mu.Unlock() }

// Drain returns the window's fields and starts a new one. Il secondo valore
// dice se in quella finestra e' successo qualcosa: la finestra riparte comunque,
// altrimenti dopo una notte di inattivita' il primo riepilogo dichiara "ultime
// quattro ore" per trenta secondi di traffico.
func (c *Counters) Drain() ([]KV, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	active := c.conns > 0 || c.fails > 0 || c.blocked > 0 || c.failover > 0 || c.dnsFall > 0
	fields := []KV{
		F("window", time.Since(c.since).Round(time.Second)),
		F("conns", c.conns),
		F("fails", c.fails),
		F("blocked", c.blocked),
		F("failover", c.failover),
		F("dns_fallback", c.dnsFall),
	}
	if len(c.byIface) > 0 {
		fields = append(fields, F("by_iface", pairs(c.byIface)))
	}
	if len(c.byClass) > 0 {
		fields = append(fields, F("by_class", pairs(c.byClass)))
	}
	if len(c.byBlock) > 0 {
		fields = append(fields, F("by_block", pairs(c.byBlock)))
	}
	c.since = time.Now()
	c.conns, c.fails, c.blocked, c.failover, c.dnsFall = 0, 0, 0, 0, 0
	c.byClass = map[string]int{}
	c.byBlock = map[string]int{}
	c.byIface = map[string]int{}
	return fields, active
}

func pairs(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}
