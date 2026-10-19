// Package budget tracks per-interface data usage per calendar month and
// enforces an optional cap on metered (cellular) interfaces. Persisted to
// ~/.config/smartlb/usage.json so it survives restarts.
package budget

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Budget struct {
	mu     sync.Mutex
	month  string
	used   map[string]int64 // iface -> bytes this month
	caps   map[string]int64 // iface -> monthly cap bytes (0 = unlimited)
	path   string
	nowKey func() string
}

type persisted struct {
	Month string           `json:"month"`
	Used  map[string]int64 `json:"used"`
	Caps  map[string]int64 `json:"caps"`
}

func New(monthKey func() string) *Budget {
	home, _ := os.UserHomeDir()
	if home == "" {
		home = "/tmp"
	}
	return NewAtPath(monthKey, filepath.Join(home, ".config", "smartlb", "usage.json"))
}

// NewAtPath isolates state for controlled fixtures without changing HOME.
func NewAtPath(monthKey func() string, path string) *Budget {
	b := &Budget{
		used:   map[string]int64{},
		caps:   map[string]int64{},
		path:   path,
		nowKey: monthKey,
	}
	b.load()
	b.month = b.nowKey()
	return b
}

func (b *Budget) load() {
	data, err := os.ReadFile(b.path)
	if err != nil {
		return
	}
	var p persisted
	if json.Unmarshal(data, &p) != nil {
		return
	}
	b.month = p.Month
	if p.Used != nil {
		b.used = p.Used
	}
	if p.Caps != nil {
		b.caps = p.Caps
	}
}

func (b *Budget) save() {
	_ = os.MkdirAll(filepath.Dir(b.path), 0o700)
	data, _ := json.MarshalIndent(persisted{Month: b.month, Used: b.used, Caps: b.caps}, "", "  ")
	_ = os.WriteFile(b.path, data, 0o600)
}

func (b *Budget) rollIfNewMonth() {
	cur := b.nowKey()
	if cur != b.month {
		b.month = cur
		b.used = map[string]int64{}
		b.save()
	}
}

// Add records bytes used on an interface.
func (b *Budget) Add(iface string, n int) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.rollIfNewMonth()
	b.used[iface] += int64(n)
	b.mu.Unlock()
}

// OverCap reports whether the interface has exceeded its monthly cap.
func (b *Budget) OverCap(iface string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollIfNewMonth()
	cap := b.caps[iface]
	return cap > 0 && b.used[iface] >= cap
}

func (b *Budget) SetCap(iface string, bytes int64) {
	b.mu.Lock()
	b.caps[iface] = bytes
	b.save()
	b.mu.Unlock()
}

func (b *Budget) Used(iface string) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used[iface]
}

func (b *Budget) Snapshot() (month string, used, caps map[string]int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	u := map[string]int64{}
	c := map[string]int64{}
	for k, v := range b.used {
		u[k] = v
	}
	for k, v := range b.caps {
		c[k] = v
	}
	return b.month, u, c
}

// Persist flushes to disk (call periodically).
func (b *Budget) Persist() {
	b.mu.Lock()
	b.save()
	b.mu.Unlock()
}

// MonthKey returns a YYYY-MM key. Passed in to avoid time-in-package for tests.
func MonthKey(t time.Time) string { return t.Format("2006-01") }
