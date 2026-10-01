package netwatch

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// Output vero di `route -n monitor` su questo Mac.
const sample = `
got message of size 164 on Fri Aug  7 12:24:27 2026
RTM_GET: Report Metrics: len 164, pid: 60079, seq 1, errno 0, flags:<UP,GATEWAY,DONE>
locks:  inits:
sockaddrs: <DST,GATEWAY,NETMASK,IFP,IFA>
 default 10.0.15.254 default index: 14 en0:c2.bf.20.7f.39.8c 10.0.15.32

got message of size 116 on Fri Aug  7 12:25:02 2026
RTM_IFINFO: iface status change: len 116, if_index 17, flags:<UP,BROADCAST,SMART>

got message of size 96 on Fri Aug  7 12:25:02 2026
RTM_DELADDR: address deleted: len 96, metric 0, flags:<UP>

got message of size 92 on Fri Aug  7 12:25:03 2026
RTM_MISS: Lookup failed on this address: len 92
`

func TestMessageKindKeepsOnlyTheChangesThatMatter(t *testing.T) {
	cases := map[string]string{
		"RTM_IFINFO: iface status change: len 116":     "RTM_IFINFO",
		"RTM_DELADDR: address deleted: len 96":         "RTM_DELADDR",
		"RTM_ADD: Add Route: len 220":                  "RTM_ADD",
		"RTM_GET: Report Metrics: len 164":             "",
		"RTM_MISS: Lookup failed on this address":      "",
		"got message of size 116 on Fri Aug 7 12:25:0": "",
		" default 10.0.15.254 default index: 14":       "",
	}
	for line, want := range cases {
		if got := MessageKind(line); got != want {
			t.Fatalf("MessageKind(%q) = %q, atteso %q", line, got, want)
		}
	}
}

func TestScanReportsOnlyInterestingMessages(t *testing.T) {
	var got []string
	if err := Scan(context.Background(), strings.NewReader(sample), func(k string) { got = append(got, k) }); err != nil {
		t.Fatalf("scan fallito: %v", err)
	}
	if len(got) != 2 || got[0] != "RTM_IFINFO" || got[1] != "RTM_DELADDR" {
		t.Fatalf("messaggi riportati: %#v", got)
	}
}

// Un cambio di rete genera una raffica: si reagisce una volta sola.
func TestCoalescerCollapsesABurst(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var calls []string
	fire := newCoalescer(ctx, 40*time.Millisecond, func(kind string) {
		mu.Lock()
		calls = append(calls, kind)
		mu.Unlock()
	})
	for i := 0; i < 20; i++ {
		fire("RTM_IFINFO")
	}
	fire("RTM_DELADDR")
	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("la raffica non e' stata assorbita: %#v", calls)
	}
	if !strings.Contains(calls[0], "RTM_IFINFO") || !strings.Contains(calls[0], "RTM_DELADDR") {
		t.Fatalf("il motivo perde informazione: %q", calls[0])
	}
}
