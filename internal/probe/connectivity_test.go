package probe

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func connectivityFixture(t *testing.T, handler http.HandlerFunc) (Target, *x509.CertPool) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return Target{Name: "fixture", ServerName: address.Host, Path: "/payload", Body: "verified ordinary payload"}, roots
}

func TestConnectivityRejectsCaptiveErrorAndIncompletePayloads(t *testing.T) {
	for _, name := range []string{"expected", "captive", "redirect", "error", "no-content", "truncated", "oversized"} {
		t.Run(name, func(t *testing.T) {
			target, roots := connectivityFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("smartlb") == "" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Error("proof must bypass response caches")
				}
				switch name {
				case "expected":
					fmt.Fprint(w, "verified ordinary payload")
				case "captive":
					fmt.Fprint(w, "<HTML>Success</HTML>")
				case "redirect":
					http.Redirect(w, r, "/login", http.StatusFound)
				case "error":
					w.WriteHeader(http.StatusServiceUnavailable)
					fmt.Fprint(w, "verified ordinary payload")
				case "no-content":
					w.WriteHeader(http.StatusNoContent)
				case "truncated":
					w.Header().Set("Content-Length", "100")
					fmt.Fprint(w, "verified ordinary payload")
				case "oversized":
					fmt.Fprint(w, "verified ordinary payload plus an error")
				}
			})
			result := checkConnectivity(context.Background(), "", []Target{target}, roots)
			if result.Reachable != (name == "expected") {
				t.Fatalf("reachable=%v, failures=%v", result.Reachable, result.Failures)
			}
		})
	}
}

func TestConnectivityRequiresAuthenticatedTLSAndIgnoresAmbientProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	target, roots := connectivityFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "verified ordinary payload")
	})
	if result := checkConnectivity(context.Background(), "", []Target{target}, nil); result.Reachable {
		t.Fatal("untrusted certificate was accepted")
	}
	if result := checkConnectivity(context.Background(), "", []Target{target}, roots); !result.Reachable {
		t.Fatalf("explicit direct path inherited a proxy: %v", result.Failures)
	}
}

func TestConnectivityFirstVerifiedTargetCancelsTheSlowPeer(t *testing.T) {
	started, cancelled := make(chan struct{}), make(chan struct{})
	slow, roots := connectivityFixture(t, func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(cancelled)
	})
	slow.Name = "slow"
	fast, _ := connectivityFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Error("slow fixture never started")
		}
		fmt.Fprint(w, "verified ordinary payload")
	})
	// httptest uses the same fixture certificate for both local servers.
	result := checkConnectivity(context.Background(), "", []Target{slow, fast}, roots)
	if !result.Reachable || result.Target != fast.Name {
		t.Fatalf("first success lost: %+v", result)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("losing request was left running")
	}
}

// A real SOCKS handshake deliberately takes longer than the old one-second
// connect deadline. Everything remains on loopback; host routing is untouched.
func delayedSocksFixture(t *testing.T, delay time.Duration) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); listener.Close(); workers.Wait() })
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				var greeting [2]byte
				if _, err := io.ReadFull(conn, greeting[:]); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, conn, int64(greeting[1])); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				var header [4]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				var host string
				switch header[3] {
				case 1:
					address := make([]byte, 4)
					if _, err := io.ReadFull(conn, address); err != nil {
						return
					}
					host = net.IP(address).String()
				case 3:
					var length [1]byte
					if _, err := io.ReadFull(conn, length[:]); err != nil {
						return
					}
					address := make([]byte, int(length[0]))
					if _, err := io.ReadFull(conn, address); err != nil {
						return
					}
					host = string(address)
				default:
					return
				}
				var port [2]byte
				if _, err := io.ReadFull(conn, port[:]); err != nil {
					return
				}
				if host != "127.0.0.1" {
					return
				}
				select {
				case <-time.After(delay):
				case <-stop:
					return
				}
				upstream, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				copied := make(chan struct{}, 1)
				go func() { io.Copy(upstream, conn); upstream.Close(); copied <- struct{}{} }()
				io.Copy(conn, upstream)
				upstream.Close()
				conn.Close()
				<-copied
			}()
		}
	}()
	return listener.Addr().String()
}

func TestConnectivityAllowsSOCKSRecoveryBeyondOneSecond(t *testing.T) {
	target, roots := connectivityFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "verified ordinary payload")
	})
	socks := delayedSocksFixture(t, 1250*time.Millisecond)
	oldBudget, cancel := context.WithTimeout(context.Background(), time.Second)
	result := checkConnectivity(oldBudget, socks, []Target{target}, roots)
	cancel()
	if result.Reachable {
		t.Fatal("fixture did not reproduce the previous timeout")
	}
	result = checkConnectivity(context.Background(), socks, []Target{target}, roots)
	if !result.Reachable || result.ElapsedMS < 1000 {
		t.Fatalf("usable recovering SOCKS path was rejected: %+v", result)
	}
}

func TestConnectivityHonorsCancellationAndBoundsPayload(t *testing.T) {
	target, roots := connectivityFixture(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	result := checkConnectivity(ctx, "", []Target{target}, roots)
	if result.Reachable || time.Since(started) > time.Second {
		t.Fatalf("cancellation ignored: %+v", result)
	}
	target.Body = strings.Repeat("x", 4097)
	if result := checkConnectivity(context.Background(), "", []Target{target}, roots); result.Reachable || len(result.Failures) == 0 {
		t.Fatal("oversized contract was accepted")
	}
}
