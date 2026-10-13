// Package routeassert holds temporary interface ranks, with an expiring lease.
// It never changes service order, DHCP, proxies or persistent network preferences.
package routeassert

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	First     uint32 = 1
	Scoped    uint32 = 4
	LeaseTime        = 7 * time.Second
)

type Plan struct {
	Fallback string   `json:"fallback,omitempty"`
	Failed   []string `json:"failed,omitempty"`
}
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}
type Assertion interface {
	Set(uint32) error
	Close() error
}
type Open func(string, uint32) (Assertion, error)
type held struct {
	ref  Assertion
	rank uint32
}
type Lease struct {
	mu       sync.Mutex
	open     Open
	held     map[string]held
	deadline time.Time
}

func New(open Open) *Lease { return &Lease{open: open, held: map[string]held{}} }
func (l *Lease) Renew(p Plan, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(p.Failed) > 32 || (len(p.Failed) == 0) != (p.Fallback == "") || slices.Contains(p.Failed, p.Fallback) {
		return fmt.Errorf("invalid interface rank plan")
	}
	target := map[string]uint32{}
	order := []string{}
	if p.Fallback != "" {
		target[p.Fallback] = First
		order = append(order, p.Fallback)
	}
	for _, dev := range p.Failed {
		if dev == "" || target[dev] != 0 {
			return fmt.Errorf("duplicate or empty interface")
		}
		target[dev] = Scoped
		order = append(order, dev)
	}
	// Establish the good route before excluding any other interface. Failed
	// acquisition rolls back this transaction, leaving the prior lease intact.
	return l.apply(target, order, now)
}
func (l *Lease) apply(target map[string]uint32, order []string, now time.Time) error {
	next := map[string]held{}
	var changed []string
	rollback := func(cause error) error {
		for n := len(changed) - 1; n >= 0; n-- {
			dev := changed[n]
			if old, exists := l.held[dev]; exists {
				cause = errors.Join(cause, old.ref.Set(old.rank))
			} else {
				cause = errors.Join(cause, next[dev].ref.Close())
			}
		}
		return cause
	}
	for _, dev := range order {
		rank := target[dev]
		if old, ok := l.held[dev]; ok {
			if old.rank != rank {
				if err := old.ref.Set(rank); err != nil {
					return rollback(err)
				}
				changed = append(changed, dev)
			}
			next[dev] = held{old.ref, rank}
		} else {
			ref, err := l.open(dev, rank)
			if err != nil {
				return rollback(err)
			}
			next[dev] = held{ref, rank}
			changed = append(changed, dev)
		}
	}
	var err error
	for dev, old := range l.held {
		if _, keep := next[dev]; !keep {
			err = errors.Join(err, old.ref.Close())
		}
	}
	l.held = next
	if len(next) == 0 {
		l.deadline = time.Time{}
	} else {
		l.deadline = now.Add(LeaseTime)
	}
	return err
}
func (l *Lease) Expire(now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.deadline.IsZero() || now.Before(l.deadline) {
		return nil
	}
	return l.apply(map[string]uint32{}, nil, now)
}
func (l *Lease) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.apply(map[string]uint32{}, nil, time.Time{})
}
