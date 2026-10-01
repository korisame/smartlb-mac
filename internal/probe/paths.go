package probe

import (
	"sync"

	"github.com/shaun/smartlb-mac/internal/iface"
)

// Paths serializes incarnation changes against completion of asynchronous
// measurements. Callbacks must not re-enter Paths. An old socket can never
// update either the scoreboard or the breaker after a reset has completed.
type Paths struct {
	mu      sync.RWMutex
	next    uint64
	current map[string]iface.Interface
}

func (p *Paths) Reconcile(in []iface.Interface, reset func(string)) []iface.Interface {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := append([]iface.Interface(nil), in...)
	next := make(map[string]iface.Interface, len(in))
	for n, i := range out {
		old, exists := p.current[i.Name]
		if i.Network == "" {
			i.Network = old.Network
		}
		if exists && old.Index == i.Index && old.IPv4.Equal(i.IPv4) && old.Network == i.Network {
			i.Epoch = old.Epoch
		} else {
			p.next++
			i.Epoch = p.next
			reset(i.Name)
		}
		out[n], next[i.Name] = i, i
	}
	for name := range p.current {
		if _, exists := next[name]; !exists {
			reset(name)
		}
	}
	p.current = next
	return out
}

func (p *Paths) With(i iface.Interface, apply func()) bool {
	if p == nil {
		apply()
		return true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	current, ok := p.current[i.Name]
	if !ok || current.Epoch != i.Epoch {
		return false
	}
	apply()
	return true
}
