package routeassert

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

type fakeAssertion struct {
	rank   uint32
	closed bool
	fail   uint32
}

func (f *fakeAssertion) Set(rank uint32) error {
	if f.fail == rank {
		return errors.New("denied")
	}
	f.rank = rank
	return nil
}
func (f *fakeAssertion) Close() error { f.rank = 0; f.closed = true; return nil }
func TestLeaseRolesRecoveryThirdPathAndExpiry(t *testing.T) {
	refs := map[string]*fakeAssertion{}
	var opens []string
	l := New(func(dev string, rank uint32) (Assertion, error) {
		opens = append(opens, dev)
		f := &fakeAssertion{rank: rank}
		refs[dev] = f
		return f, nil
	})
	now := time.Now()
	if e := l.Renew(Plan{Fallback: "wifi", Failed: []string{"phone", "lan"}}, now); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(opens, []string{"wifi", "phone", "lan"}) {
		t.Fatal("healthy route must be established first")
	}
	if refs["wifi"].rank != First || refs["phone"].rank != Scoped {
		t.Fatal("wrong routing roles")
	}
	if e := l.Renew(Plan{Fallback: "lan", Failed: []string{"phone", "wifi"}}, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if refs["lan"].rank != First || refs["wifi"].rank != Scoped {
		t.Fatal("third path did not replace failed fallback")
	}
	if e := l.Renew(Plan{}, now.Add(2*time.Second)); e != nil {
		t.Fatal(e)
	}
	for _, f := range refs {
		if !f.closed {
			t.Fatal("recovery left rank asserted")
		}
	}
	if e := l.Renew(Plan{Fallback: "wifi", Failed: []string{"phone"}}, now); e != nil {
		t.Fatal(e)
	}
	if e := l.Expire(now.Add(LeaseTime - time.Nanosecond)); e != nil {
		t.Fatal(e)
	}
	if refs["wifi"].closed {
		t.Fatal("premature expiry")
	}
	if e := l.Expire(now.Add(LeaseTime)); e != nil {
		t.Fatal(e)
	}
	if !refs["wifi"].closed || !refs["phone"].closed {
		t.Fatal("daemon death could leave stale routing")
	}
}
func TestLeaseFailureRollsBackWithoutDestroyingPriorProtection(t *testing.T) {
	refs := map[string]*fakeAssertion{}
	l := New(func(dev string, rank uint32) (Assertion, error) {
		if dev == "denied" {
			return nil, errors.New("denied")
		}
		f := &fakeAssertion{rank: rank}
		refs[dev] = f
		return f, nil
	})
	now := time.Now()
	original := Plan{Fallback: "wifi", Failed: []string{"phone"}}
	if e := l.Renew(original, now); e != nil {
		t.Fatal(e)
	}
	if e := l.Renew(Plan{Fallback: "phone", Failed: []string{"wifi", "new", "denied"}}, now.Add(time.Second)); e == nil {
		t.Fatal("failure hidden")
	}
	if refs["wifi"].rank != First || refs["phone"].rank != Scoped || !refs["new"].closed {
		t.Fatal("failed transaction damaged prior protection")
	}
	if !l.deadline.Equal(now.Add(LeaseTime)) {
		t.Fatal("failed renewal extended lease")
	}
}
func TestInvalidPlanNeverMutatesRanks(t *testing.T) {
	called := false
	l := New(func(string, uint32) (Assertion, error) { called = true; return nil, errors.New("unexpected") })
	for _, p := range []Plan{{Fallback: "wifi"}, {Failed: []string{"phone"}}, {Fallback: "wifi", Failed: []string{"wifi"}}, {Fallback: "wifi", Failed: []string{"phone", "phone"}}, {Fallback: "wifi", Failed: []string{""}}} {
		if l.Renew(p, time.Now()) == nil {
			t.Fatal("invalid request accepted")
		}
	}
	if called {
		t.Fatal("invalid request mutated system")
	}
}
