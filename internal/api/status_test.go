package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/netcfg"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/traffic"
)

func baseProvider() *Provider {
	return &Provider{
		Ifaces: func() []iface.Interface {
			return []iface.Interface{{Name: "en0", HardwarePort: "Wi-Fi", Index: 1}}
		},
		Board: probe.NewScoreboard(10 * time.Second),
	}
}

func TestStatusDistinguishesFreshnessAndRecovery(t *testing.T) {
	p := baseProvider()
	p.Health = func(string) string { return "active" }
	if got := p.status().Ifaces[0]; got.Health != "probing" || got.SampleAgeMs != -1 {
		t.Fatalf("unmeasured NIC presented as active: %+v", got)
	}
	for range 3 {
		p.Board.Add("en0", probe.Sample{When: time.Now().Add(-5 * time.Second), RTT: time.Millisecond, OK: true})
	}
	if got := p.status().Ifaces[0]; got.Health != "probing" {
		t.Fatal("stale NIC presented as active")
	}
	p.Health = func(string) string { return "recovering" }
	if got := p.status().Ifaces[0]; got.Health != "recovering" {
		t.Fatal("recovery state missing")
	}
}

// TestStatusBackwardCompatibleWithoutTraffic proves an older daemon build
// (Provider.Traffic left nil) still serves a valid /status response, with the
// new telemetry/byte fields simply absent rather than the server panicking or
// fabricating zero values for data it never measured.
func TestStatusBackwardCompatibleWithoutTraffic(t *testing.T) {
	p := baseProvider()
	out := p.status()
	if out.Telemetry != nil {
		t.Fatalf("no Traffic hook wired, Telemetry must be nil, got %#v", out.Telemetry)
	}
	if len(out.Ifaces) != 1 {
		t.Fatalf("want 1 iface, got %d", len(out.Ifaces))
	}
	got := out.Ifaces[0]
	if got.BytesSharePct != nil || got.ConnSharePct != nil {
		t.Fatalf("no telemetry available, shares must be nil (unavailable), got %#v", got)
	}
	if got.UpBytes != 0 || got.DownBytes != 0 {
		t.Fatalf("no telemetry available, byte totals must be the zero value, got %#v", got)
	}

	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), `"telemetry"`) {
		t.Fatalf("telemetry field must be omitted entirely when unavailable, got %s", raw)
	}
	if strings.Contains(string(raw), `"bytes_share_pct"`) || strings.Contains(string(raw), `"conn_share_pct"`) {
		t.Fatalf("share fields must be omitted when unavailable, got %s", raw)
	}
}

// TestStatusIncludesTelemetryWhenWired proves that once Traffic is wired, the
// JSON carries the new fields and legacy share_pct keeps its old meaning
// (policy selection) side by side with the new, distinct connection share.
func TestStatusIncludesTelemetryWhenWired(t *testing.T) {
	tr := traffic.New()
	tr.Attempt()
	tr.Success()
	tr.AddUp("en0", 1000)
	tr.AddDown("en0", 2000)
	tr.RecordConnSuccess("en0")

	p := baseProvider()
	p.Traffic = tr.Snapshot
	p.Shares = func() map[string]float64 { return map[string]float64{"en0": 42} }

	out := p.status()
	if out.Telemetry == nil {
		t.Fatal("Traffic wired, Telemetry must be present")
	}
	if out.Telemetry.Attempts != 1 || out.Telemetry.Successes != 1 {
		t.Fatalf("unexpected telemetry counters: %#v", out.Telemetry)
	}
	if out.Telemetry.StartedAt.IsZero() {
		t.Fatal("StartedAt must be exposed")
	}
	if len(out.Ifaces) != 1 {
		t.Fatalf("want 1 iface, got %d", len(out.Ifaces))
	}
	got := out.Ifaces[0]
	if got.UpBytes != 1000 || got.DownBytes != 2000 {
		t.Fatalf("byte totals not wired through: %#v", got)
	}
	if got.SharePct != 42 {
		t.Fatalf("legacy policy-selection share must be preserved untouched, got %v", got.SharePct)
	}
	if got.ConnSharePct == nil || *got.ConnSharePct != 100 {
		t.Fatalf("real connection share must reflect the established socket, got %v", got.ConnSharePct)
	}
}

// TestStatusLabelsUnboundFallbackSeparately proves the unbound IPv6
// default-route fallback (which is not a physical interface Ifaces() knows
// about) gets its own row with an explicit label instead of being dropped or
// folded into another interface's traffic.
func TestStatusLabelsUnboundFallbackSeparately(t *testing.T) {
	tr := traffic.New()
	tr.AddUp("system-ipv6", 500)
	tr.AddDown("system-ipv6", 500)
	tr.RecordConnSuccess("system-ipv6")

	p := baseProvider()
	p.Traffic = tr.Snapshot

	out := p.status()
	var fallback *IfaceStatus
	for i := range out.Ifaces {
		if out.Ifaces[i].Name == "system-ipv6" {
			fallback = &out.Ifaces[i]
		}
	}
	if fallback == nil {
		t.Fatalf("unbound fallback traffic must appear as its own row, got %#v", out.Ifaces)
	}
	if fallback.HardwarePort == "Wi-Fi" || fallback.HardwarePort == "" {
		t.Fatalf("fallback must carry its own label, not Wi-Fi's or an empty one, got %q", fallback.HardwarePort)
	}
	if fallback.UpBytes != 500 || fallback.DownBytes != 500 {
		t.Fatalf("fallback bytes not attributed correctly: %#v", fallback)
	}
	// And it must never be misattributed onto the real Wi-Fi row.
	for _, i := range out.Ifaces {
		if i.Name == "en0" && (i.UpBytes != 0 || i.DownBytes != 0) {
			t.Fatalf("fallback bytes leaked into Wi-Fi's row: %#v", i)
		}
	}
}

// TestServeHTTPStatusDoesNotPanicWithoutTraffic is a smoke test for the full
// HTTP encode path with every optional hook left nil.
func TestServeHTTPStatusDoesNotPanicWithoutTraffic(t *testing.T) {
	p := baseProvider()
	rr := &testResponseWriter{header: http.Header{}}
	p.ServeHTTP(rr, mustRequest("/status"))
	if rr.status != 0 && rr.status != 200 {
		t.Fatalf("unexpected status: %d", rr.status)
	}
	var decoded Status
	if err := json.Unmarshal(rr.body, &decoded); err != nil {
		t.Fatalf("invalid JSON from /status: %v\nbody=%s", err, rr.body)
	}
}

// --- minimal HTTP test helpers (no net/http/httptest import needed for this
// narrow smoke test, kept dependency-free) ---

type testResponseWriter struct {
	header http.Header
	body   []byte
	status int
}

func (w *testResponseWriter) Header() http.Header { return w.header }
func (w *testResponseWriter) Write(b []byte) (int, error) {
	w.body = append(w.body, b...)
	return len(b), nil
}
func (w *testResponseWriter) WriteHeader(statusCode int) { w.status = statusCode }

func mustRequest(path string) *http.Request {
	r, err := http.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
	if err != nil {
		panic(err)
	}
	return r
}

func TestStatusReportsNativeRouteProtectionSeparateFromSOCKS(t *testing.T) {
	p := baseProvider()
	p.RouteProtection = func() netcfg.RouteGuardStatus {
		return netcfg.RouteGuardStatus{Enabled: true, Active: true, NativeIface: "en0", FallbackIface: "en0", Reason: "protected"}
	}
	out := p.status()
	if out.RouteProtection == nil || !out.RouteProtection.Active || out.RouteProtection.NativeIface != "en0" {
		t.Fatal("native route evidence absent from status")
	}
	p.RouteProtection = nil
	if p.status().RouteProtection != nil {
		t.Fatal("invented native route proof")
	}
}

// A data-transfer time must remain distinguishable from the historical TCP
// RTT while old providers still omit metadata and decode without inventions.
func TestLatencyMetricIsExplicitAndBackwardCompatible(t *testing.T) {
	p := baseProvider()
	raw, e := json.Marshal(p.status())
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), "rtt_metric") {
		t.Fatal("invented a metric for a legacy provider")
	}
	p.RTTMetric = func() string { return "https_data_transfer" }
	if s := p.status(); s.RTTMetric != "https_data_transfer" {
		t.Fatal("missing actual data-transfer measurement label")
	}
}
