package probe

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func TestInternetProofRequiresAuthenticatedHTTP(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "expected data") }))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	target := Target{Addr: server.Listener.Addr().String(), ServerName: "example.com", Body: "expected data"}
	if err := checkHTTPS(ctx, iface.Interface{}, target, roots); err != nil {
		t.Fatal(err)
	}
	target.ServerName = "wrong.invalid"
	if err := checkHTTPS(ctx, iface.Interface{}, target, roots); err == nil {
		t.Fatal("untrusted peer accepted")
	}
}

func TestTCPAcceptWithoutInternetNeverProvesRecovery(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := ln.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	if err := checkHTTPS(ctx, iface.Interface{}, Target{Addr: ln.Addr().String(), ServerName: "example.com", Body: "expected data"}, nil); err == nil {
		t.Fatal("TCP-only tether reported Internet access")
	}
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(time.Second):
		t.Fatal("fixture never accepted TCP")
	}
}

func TestInternetProofDoesNotCrossNICIncarnations(t *testing.T) {
	p := New(NewScoreboard(time.Minute))
	p.Timeout = 30 * time.Millisecond
	p.Targets = []Target{{Addr: "127.0.0.1:0", ServerName: "example.com", Body: "expected data"}}
	p.InternetTargets = p.Targets
	p.proofs = map[string]internetProof{"phone": {epoch: 1, checked: time.Now(), ok: true}}
	if p.internetReachable(context.Background(), iface.Interface{Name: "phone", Epoch: 2}) {
		t.Fatal("new tether inherited old Internet proof")
	}
}

func TestProbeRoundRejectsTCPOnlyTether(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := New(NewScoreboard(time.Minute))
	p.Timeout = 50 * time.Millisecond
	p.Targets = []Target{{Addr: ln.Addr().String(), ServerName: "example.com", Body: "expected data"}}
	p.InternetTargets = p.Targets
	called := false
	p.OnRound = func(_ iface.Interface, ok, total int) {
		called = true
		if ok != 0 || total != 1 {
			t.Errorf("TCP-only tether proved healthy: %d/%d", ok, total)
		}
	}
	p.tick(context.Background(), []iface.Interface{{Name: "phone"}})
	if !called || p.Board.Stats("phone").Loss != 1 {
		t.Fatal("missing failed Internet observation")
	}
}

func TestInternetProofRejectsQuotaResponsesAndIncompleteBodies(t *testing.T) {
	const expected = "ordinary Internet payload"
	cases := []struct {
		name     string
		status   int
		body     string
		declared int
		wantOK   bool
	}{
		{name: "valid", status: 200, body: expected, wantOK: true},
		{name: "quota error", status: 403, body: expected},
		{name: "server error", status: 503, body: expected},
		{name: "quota redirect", status: 302, body: expected},
		{name: "quota page HTTP 200", status: 200, body: "<html>Hotspot data allowance exhausted</html>"},
		{name: "empty HTTP 204", status: 204},
		{name: "headers only", status: 200, declared: len(expected)},
		{name: "truncated transfer", status: 200, body: expected[:5], declared: len(expected)},
		{name: "unexpected extra bytes", status: 200, body: expected + "extra"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/data" || r.URL.Query().Get("smartlb") == "" || r.Header.Get("Accept-Encoding") != "identity" || !strings.Contains(r.Header.Get("Cache-Control"), "no-cache") {
					t.Errorf("invalid uncached data request: %s %s", r.Method, r.URL.Path)
				}
				if tc.declared > 0 {
					w.Header().Set("Content-Length", fmt.Sprint(tc.declared))
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/top-up")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := checkHTTPS(ctx, iface.Interface{}, Target{Addr: server.Listener.Addr().String(), ServerName: "example.com", Path: "/data", Body: expected}, roots)
			if (err == nil) != tc.wantOK {
				t.Fatalf("accepted=%v, expected=%v, err=%v", err == nil, tc.wantOK, err)
			}
		})
	}
}

func TestHeadersThenBodyBlackholeHasBoundedTimeout(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "8")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := checkHTTPS(ctx, iface.Interface{}, Target{Addr: server.Listener.Addr().String(), ServerName: "example.com", Body: "expected"}, roots); err == nil {
		t.Fatal("headers-only blackhole proved Internet")
	}
	if time.Since(start) > time.Second {
		t.Fatal("body blackhole delayed interface monitoring")
	}
}

func TestCachedInternetSuccessCannotPromoteTether(t *testing.T) {
	p := New(NewScoreboard(time.Minute))
	p.Targets = []Target{{ServerName: "controlled"}}
	var checks atomic.Int32
	p.ProbeOne = func(context.Context, iface.Interface, Target) Sample { return Sample{OK: true, RTT: time.Millisecond} }
	p.CheckInternet = func(context.Context, iface.Interface, Target) error { checks.Add(1); return nil }
	var rounds int
	p.OnRound = func(_ iface.Interface, ok, total int) {
		if ok != 1 || total != 1 {
			t.Errorf("unexpected round: %d/%d", ok, total)
		}
		rounds++
	}
	phone := iface.Interface{Name: "phone", Epoch: 1}
	for range 4 {
		p.tick(context.Background(), []iface.Interface{phone})
	}
	if rounds != 1 {
		t.Fatalf("cached success manufactured %d fresh rounds", rounds)
	}
	// Fixture clock: expire the cache, without slowing the test by five seconds.
	p.proofMu.Lock()
	proof := p.proofs[phone.Name]
	proof.checked = time.Now().Add(-6 * time.Second)
	p.proofs[phone.Name] = proof
	p.proofMu.Unlock()
	p.tick(context.Background(), []iface.Interface{phone})
	if rounds != 2 || checks.Load() < 2 {
		t.Fatalf("fresh recovery proof missing: rounds=%d checks=%d", rounds, checks.Load())
	}
}

func TestTCPAndDNSAccessWithQuotaPageFailsProbeRound(t *testing.T) {
	var quota atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if quota.Load() {
			fmt.Fprint(w, "<html>Buy more tethering data</html>")
			return
		}
		fmt.Fprint(w, "ordinary Internet payload")
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	target := Target{Addr: server.Listener.Addr().String(), ServerName: "example.com", Body: "ordinary Internet payload"}
	p := New(NewScoreboard(time.Minute))
	p.Targets = []Target{target}
	p.InternetTargets = []Target{target}
	p.CheckInternet = func(ctx context.Context, i iface.Interface, t Target) error { return checkHTTPS(ctx, i, t, roots) }
	var successes []int
	p.OnRound = func(_ iface.Interface, ok, total int) { successes = append(successes, ok) }
	phone := iface.Interface{Name: "phone", Epoch: 1}
	p.tick(context.Background(), []iface.Interface{phone})
	quota.Store(true)
	p.proofMu.Lock()
	delete(p.proofs, phone.Name)
	p.proofMu.Unlock()
	p.tick(context.Background(), []iface.Interface{phone})
	if len(successes) != 2 || successes[0] != 1 || successes[1] != 0 {
		t.Fatalf("TCP/TLS accepted but data blocked: %v", successes)
	}
	if p.Board.Stats(phone.Name).Loss != 0.5 {
		t.Fatal("quota failure absent from status measurements")
	}
}

func TestOneUnavailableProviderDoesNotExcludeWorkingInternet(t *testing.T) {
	p := New(NewScoreboard(time.Minute))
	p.Targets = []Target{{ServerName: "controlled"}}
	p.InternetTargets = []Target{{Name: "down"}, {Name: "working"}}
	p.CheckInternet = func(ctx context.Context, _ iface.Interface, t Target) error {
		if t.Name == "working" {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !p.internetReachable(ctx, iface.Interface{Name: "wifi"}) {
		t.Fatal("one endpoint outage excluded working Internet")
	}
}

// The application data transfer, not a permissive TCP handshake, determines
// latency and admission on every hardware type. Public control-IP failures
// must not exclude a path carrying actual authenticated Internet data.
func TestDataLatencyAndAdmissionAreUniformAcrossInterfaceTypes(t *testing.T) {
	const payload = "complete application payload"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		time.Sleep(25 * time.Millisecond)
		fmt.Fprint(w, payload)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, kind := range []string{"Wi-Fi", "LAN", "iPhone USB", "Bluetooth PAN", "Future WAN"} {
		t.Run(kind, func(t *testing.T) {
			p := New(NewScoreboard(time.Minute))
			p.Targets = []Target{{Name: "control-one", ServerName: "controlled"}, {Name: "control-two", ServerName: "controlled"}, {Name: "control-three", ServerName: "controlled"}}
			var tcpCalls atomic.Int32
			p.ProbeOne = func(context.Context, iface.Interface, Target) Sample {
				tcpCalls.Add(1)
				return Sample{OK: true, RTT: time.Nanosecond}
			}
			p.InternetTargets = []Target{{Addr: server.Listener.Addr().String(), ServerName: "example.com", Body: payload}}
			p.CheckInternet = func(ctx context.Context, i iface.Interface, t Target) error { return checkHTTPS(ctx, i, t, roots) }
			rounds := 0
			p.OnRound = func(_ iface.Interface, ok, total int) {
				rounds++
				if ok != 1 || total != 1 {
					t.Errorf("data proof was outvoted by control endpoints: %d/%d", ok, total)
				}
			}
			nic := iface.Interface{Name: kind, Epoch: 1}
			p.tick(context.Background(), []iface.Interface{nic})
			stat := p.Board.Stats(kind)
			if stat.Loss != 0 || stat.RTT < 25*time.Millisecond {
				t.Fatalf("TCP fiction used as performance: %+v", stat)
			}
			if tcpCalls.Load() != 0 {
				t.Fatal("TCP accept gate still controls real Internet admission")
			}
			p.tick(context.Background(), []iface.Interface{nic})
			if rounds != 1 {
				t.Fatal("cached data manufactured independent admission rounds")
			}
			if cached := p.Board.Stats(kind); cached.RTT != stat.RTT {
				t.Fatal("cached proof lost data latency")
			}
		})
	}
}
