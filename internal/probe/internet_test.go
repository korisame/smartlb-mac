package probe

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func TestInternetProofRequiresAuthenticatedHTTP(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	target := Target{Addr: server.Listener.Addr().String(), ServerName: "example.com"}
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
	if err := checkHTTPS(ctx, iface.Interface{}, Target{Addr: ln.Addr().String(), ServerName: "example.com"}, nil); err == nil {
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
	p.Targets = []Target{{Addr: "127.0.0.1:0", ServerName: "example.com"}}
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
	p.Targets = []Target{{Addr: ln.Addr().String(), ServerName: "example.com"}}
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
