package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func TestBandwidthRejectsQuotaAndShortTransfers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		wantOK bool
	}{
		{"complete download", 200, strings.Repeat("0", 32), true},
		{"quota error", 403, strings.Repeat("0", 32), false},
		{"short quota page", 200, "quota exceeded", false},
		{"oversized page", 200, strings.Repeat("X", 100), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status); fmt.Fprint(w, tc.body) }))
			defer server.Close()
			b := NewBandwidthProber(NewScoreboard(time.Minute))
			b.Bytes = 32
			b.Streams = 1
			b.URL = server.URL + "/?bytes=%d"
			mbps, err := b.probeOne(context.Background(), iface.Interface{})
			if (err == nil && mbps > 0) != tc.wantOK {
				t.Fatalf("invalid bandwidth success: mbps=%f err=%v", mbps, err)
			}
		})
	}
}

func TestExcludedCellularReceivesNoLargeSpeedTest(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); fmt.Fprint(w, strings.Repeat("0", 32)) }))
	defer server.Close()
	b := NewBandwidthProber(NewScoreboard(time.Minute))
	b.Bytes = 32
	b.Streams = 1
	b.URL = server.URL + "/?bytes=%d"
	b.Skip = func(i iface.Interface) bool { return i.Name == "phone" || i.Name == "suspect" }
	b.tick(context.Background(), []iface.Interface{{Name: "phone"}, {Name: "suspect"}, {Name: "wifi"}})
	if requests.Load() != 1 || b.Board.Stats("phone").BwMbps != 0 || b.Board.Stats("suspect").BwMbps != 0 || b.Board.Stats("wifi").BwMbps <= 0 {
		t.Fatalf("unexpected speed test routing: requests=%d", requests.Load())
	}
}
