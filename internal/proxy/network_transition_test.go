package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
)

// newTransitionServer builds a Server with just enough machinery (a real
// policy.Engine backed by its own scoreboard) to exercise dialWithFailover and
// raceInterfaces in isolation, without any fixture shared with the other test
// files in this package.
func newTransitionServer() *Server {
	return &Server{Engine: policy.NewEngine(probe.NewScoreboard(10 * time.Second))}
}

// listenLoopback opens a real TCP listener on 127.0.0.1 so the tests below
// exercise actual socket behaviour (SYN/ACK, RST, EOF) through DialInterface
// instead of net.Pipe stand-ins.
func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// acceptInto accepts connections on ln in the background and delivers each
// one on the returned channel, so a test can grab the server side of a
// specific flow and kill it independently of the listener.
func acceptInto(t *testing.T, ln net.Listener) <-chan net.Conn {
	t.Helper()
	out := make(chan net.Conn, 8)
	stop, done := make(chan struct{}), make(chan struct{})
	var accepted []net.Conn
	go func() {
		defer close(done)
		defer close(out)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted = append(accepted, c)
			select {
			case out <- c:
			case <-stop:
				return
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		_ = ln.Close()
		<-done
		for _, c := range accepted {
			_ = c.Close()
		}
	})
	return out
}

// closedPortAddr grabs an ephemeral loopback port and releases it immediately,
// so a later dial there gets a genuine OS-level ECONNREFUSED rather than a
// synthesised error.
func closedPortAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}

func dialAddr(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
}

// Primary listener closes (real ECONNREFUSED), alternate succeeds.
func TestFailoverClosedPrimaryAlternateSucceeds(t *testing.T) {
	closedAddr := closedPortAddr(t)
	altLn := listenLoopback(t)
	acceptInto(t, altLn)

	primary := iface.Interface{Name: "primary", Index: 1}
	alt := iface.Interface{Name: "alt", Index: 2}
	s := newTransitionServer()
	s.DialInterface = func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		switch ifc.Name {
		case "primary":
			return dialAddr(ctx, closedAddr)
		case "alt":
			return dialAddr(ctx, altLn.Addr().String())
		}
		return nil, errors.New("unexpected interface " + ifc.Name)
	}

	started := time.Now()
	conn, used, errs := s.raceInterfaces(context.Background(), "dst.example:443", []iface.Interface{primary, alt})
	elapsed := time.Since(started)
	t.Logf("closed-primary failover took %s", elapsed)
	if conn == nil || used.Name != "alt" {
		t.Fatalf("alternate did not win over the closed primary: conn=%v used=%#v errs=%v", conn, used, errs)
	}
	_ = conn.Close()
	if s.Quarantined("primary") {
		t.Fatal("ECONNREFUSED is a remote refusal, not a path outage: primary must not be quarantined")
	}
}

// A fresh interface that appears mid-flight (via RefreshIfaces) rescues a
// dial whose original candidates all failed, and it does so inside the same
// shared 5s budget dialWithFailover already enforces.
func TestDialWithFailoverFreshInterfaceWithinSharedBudget(t *testing.T) {
	deadAddr := closedPortAddr(t)
	freshLn := listenLoopback(t)
	acceptInto(t, freshLn)

	primary := iface.Interface{Name: "primary", Index: 1}
	fresh := iface.Interface{Name: "fresh", Index: 2}
	s := newTransitionServer()
	s.DialInterface = func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		switch ifc.Name {
		case "primary":
			return dialAddr(ctx, deadAddr)
		case "fresh":
			return dialAddr(ctx, freshLn.Addr().String())
		}
		return nil, errors.New("unexpected interface " + ifc.Name)
	}
	s.RefreshIfaces = func() []iface.Interface { return []iface.Interface{fresh} }

	started := time.Now()
	conn, used, err := s.dialWithFailover(context.Background(), "dst.example:443", primary, []iface.Interface{primary})
	elapsed := time.Since(started)
	t.Logf("fresh-interface recovery took %s", elapsed)
	if err != nil || conn == nil || used.Name != "fresh" {
		t.Fatalf("fresh interface did not rescue the flow: conn=%v used=%#v err=%v", conn, used, err)
	}
	_ = conn.Close()
	if elapsed > 2*time.Second {
		t.Fatalf("recovery did not stay comfortably inside the shared 5s budget: %s", elapsed)
	}
}

// A hung primary loses the hedge, and the interface it was bound to must not
// be quarantined: it never failed real traffic, it was simply canceled once
// the alternate won.
func TestRaceInterfacesHedgeDoesNotQuarantineCanceledPrimary(t *testing.T) {
	altLn := listenLoopback(t)
	acceptInto(t, altLn)

	primary := iface.Interface{Name: "primary", Index: 1}
	alt := iface.Interface{Name: "alt", Index: 2}
	s := newTransitionServer()
	s.DialInterface = func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		if ifc.Name == "primary" {
			<-ctx.Done() // simulates a stalled dial that never returns before the hedge wins
			return nil, ctx.Err()
		}
		return dialAddr(ctx, altLn.Addr().String())
	}

	started := time.Now()
	conn, used, errs := s.raceInterfaces(context.Background(), "dst.example:443", []iface.Interface{primary, alt})
	elapsed := time.Since(started)
	t.Logf("hedge win took %s", elapsed)
	// The canceled primary attempt is dropped before it ever reaches the
	// results channel: it contributes no error and its dial is never
	// recorded, so asserting len(errs) against the candidate count would be
	// wrong here.
	if conn == nil || used.Name != "alt" || len(errs) != 0 {
		t.Fatalf("hedge failed: conn=%v used=%#v errs=%v", conn, used, errs)
	}
	_ = conn.Close()
	if elapsed < 50*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("unexpected hedge latency: %s", elapsed)
	}
	if s.Quarantined("primary") {
		t.Fatal("a canceled hedge loser must not be quarantined: it never failed real traffic")
	}
	if got := s.availableIfaces([]iface.Interface{primary, alt}); len(got) != 2 {
		t.Fatalf("canceled primary should still be available: %#v", got)
	}
}

// An already-established live stream does not magically migrate when its own
// socket dies underneath it, but a brand new connection attempt right after
// still recovers onto a working alternate.
func TestLiveStreamDoesNotMigrateButNewConnectionsRecover(t *testing.T) {
	primaryLn := listenLoopback(t)
	primaryAddr := primaryLn.Addr().String()
	primaryConns := acceptInto(t, primaryLn)

	altLn := listenLoopback(t)
	acceptInto(t, altLn)

	primary := iface.Interface{Name: "primary", Index: 1}
	alt := iface.Interface{Name: "alt", Index: 2}
	s := newTransitionServer()
	s.DialInterface = func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		switch ifc.Name {
		case "primary":
			return dialAddr(ctx, primaryAddr)
		case "alt":
			return dialAddr(ctx, altLn.Addr().String())
		}
		return nil, errors.New("unexpected interface " + ifc.Name)
	}

	// Step 1: establish a live stream over the primary interface.
	stream, used, err := s.dialWithFailover(context.Background(), "live.example:443", primary, []iface.Interface{primary})
	if err != nil || used.Name != "primary" {
		t.Fatalf("could not establish the live stream: used=%#v err=%v", used, err)
	}
	defer stream.Close()
	var server net.Conn
	select {
	case server = <-primaryConns:
	case <-time.After(2 * time.Second):
		t.Fatal("server side of the live stream never arrived")
	}
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatalf("live stream write failed before any transition: %v", err)
	}
	buf := make([]byte, 4)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("live stream did not carry data before the transition: %v %q", err, buf)
	}

	// Step 2: the socket under this specific flow dies (its interface
	// disappears mid-stream). Nothing re-plumbs bytes already in flight onto
	// a different link, and the proxy must not pretend otherwise.
	_ = server.Close()
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("a live stream survived its own socket dying: it should have errored, not silently migrated")
	}

	// Step 3: the primary path is now entirely gone (listener closed too),
	// but a brand NEW connection attempt must still recover via the alternate.
	_ = primaryLn.Close()
	fresh, used2, err := s.dialWithFailover(context.Background(), "live.example:443", primary, []iface.Interface{primary, alt})
	if err != nil || used2.Name != "alt" {
		t.Fatalf("a new connection failed to recover via the alternate: used=%#v err=%v", used2, err)
	}
	_ = fresh.Close()
}

// The circuit breaker's own state (markPathFailure/markPathSuccess/
// availableIfaces/Quarantined) must tolerate concurrent transitions from many
// flows without racing and without ever producing a total outage. Run with
// -race to make the assertion meaningful.
func TestCircuitBreakerConcurrentTransitionsNoRaces(t *testing.T) {
	s := newTransitionServer()
	ifs := []iface.Interface{
		{Name: "en0", Index: 1},
		{Name: "en7", Index: 7},
		{Name: "en9", Index: 9},
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	worker := func(name string) {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			s.markPathFailure(name)
			_ = s.Quarantined(name)
			_ = s.availableIfaces(ifs)
			s.markPathSuccess(name)
		}
	}
	for _, ifc := range ifs {
		wg.Add(1)
		go worker(ifc.Name)
	}
	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()

	if got := s.availableIfaces(ifs); len(got) == 0 {
		t.Fatalf("circuit breaker produced a total outage after concurrent transitions: %#v", got)
	}
}

// A real ECONNREFUSED (remote refusal) must never quarantine an interface;
// only an explicit path outage (ENETDOWN, ENODEV, ...) does. Exercised
// end-to-end through raceInterfaces so the distinction is proven where the
// circuit breaker is actually armed, not just at the isPathFailure helper.
func TestQuarantineDistinguishesRemoteRefusalFromExplicitPathOutage(t *testing.T) {
	t.Run("remote_refusal_real_socket", func(t *testing.T) {
		deadAddr := closedPortAddr(t)
		s := newTransitionServer()
		s.DialInterface = func(ctx context.Context, _ string, _ iface.Interface) (net.Conn, error) {
			return dialAddr(ctx, deadAddr)
		}
		_, _, errs := s.raceInterfaces(context.Background(), "dst.example:443", []iface.Interface{{Name: "refused", Index: 1}})
		if len(errs) != 1 {
			t.Fatalf("expected the real ECONNREFUSED to surface as an attempt error: %v", errs)
		}
		if s.Quarantined("refused") {
			t.Fatal("ECONNREFUSED is a remote refusal and must not quarantine the interface")
		}
	})

	t.Run("explicit_path_outage_synthetic", func(t *testing.T) {
		// ENETDOWN cannot be produced on demand over real loopback sockets, so
		// this arm synthesises it through the same DialInterface seam the
		// other tests use for real dials.
		s := newTransitionServer()
		s.DialInterface = func(context.Context, string, iface.Interface) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Err: syscall.ENETDOWN}
		}
		_, _, errs := s.raceInterfaces(context.Background(), "dst.example:443", []iface.Interface{{Name: "down", Index: 1}})
		if len(errs) != 1 {
			t.Fatalf("expected the outage to surface as an attempt error: %v", errs)
		}
		if !s.Quarantined("down") {
			t.Fatal("ENETDOWN is an explicit path outage and must quarantine the interface")
		}
	})
}
