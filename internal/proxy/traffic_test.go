package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/obs"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/traffic"
)

func newTestServer(dial InterfaceDialer) *Server {
	return &Server{
		Engine:        policy.NewEngine(probe.NewScoreboard(10 * time.Second)),
		DialInterface: dial,
		Traffic:       traffic.New(),
	}
}

// TestDialWithFailoverRecordsDirectSuccess: the chosen path just works. No
// failover happened, so this must be a plain success, not a recovery or hedge.
func TestDialWithFailoverRecordsDirectSuccess(t *testing.T) {
	s := newTestServer(func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		client, peer := net.Pipe()
		_ = peer.Close()
		return client, nil
	})
	conn, used, err := s.dialWithFailover(context.Background(), "example.com:443",
		iface.Interface{Name: "en0", Index: 1}, []iface.Interface{{Name: "en0", Index: 1}})
	if err != nil || conn == nil || used.Name != "en0" {
		t.Fatalf("direct dial failed: conn=%v used=%#v err=%v", conn, used, err)
	}
	_ = conn.Close()
	snap := s.Traffic.Snapshot()
	if snap.Successes != 1 || snap.Recovered != 0 || snap.HedgeWins != 0 {
		t.Fatalf("want plain success, got %#v", snap)
	}
}

// TestDialWithFailoverRecordsErrorRecovery: the chosen (primary) interface
// fails fast with a real error, the alternate succeeds. This is a recovery
// from an observed primary failure, identified structurally (by which named
// candidate produced the error), never by matching error text.
func TestDialWithFailoverRecordsErrorRecovery(t *testing.T) {
	s := newTestServer(func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		if ifc.Name == "en0" {
			return nil, errors.New("connection refused")
		}
		client, peer := net.Pipe()
		_ = peer.Close()
		return client, nil
	})
	conn, used, err := s.dialWithFailover(context.Background(), "example.com:443",
		iface.Interface{Name: "en0", Index: 1},
		[]iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}})
	if err != nil || conn == nil || used.Name != "en7" {
		t.Fatalf("recovery dial failed: conn=%v used=%#v err=%v", conn, used, err)
	}
	_ = conn.Close()
	snap := s.Traffic.Snapshot()
	if snap.Recovered != 1 {
		t.Fatalf("want 1 recovered, got %#v", snap)
	}
	if snap.HedgeWins != 0 {
		t.Fatalf("a real primary error must not be counted as a hedge win: %#v", snap)
	}
	if snap.LastRecoveryMs == nil {
		t.Fatal("recovery duration must be recorded (observed dial start to successful alternate socket)")
	}
}

// TestDialWithFailoverRecordsHedgeWin: the chosen (primary) interface just
// never answers within this attempt (still pending when the request ends),
// the alternate answers first. The primary never reported an error, so this
// must land in HedgeWins, not Recovered.
func TestDialWithFailoverRecordsHedgeWin(t *testing.T) {
	s := newTestServer(func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		if ifc.Name == "en0" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		client, peer := net.Pipe()
		_ = peer.Close()
		return client, nil
	})
	conn, used, err := s.dialWithFailover(context.Background(), "example.com:443",
		iface.Interface{Name: "en0", Index: 1},
		[]iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}})
	if err != nil || conn == nil || used.Name != "en7" {
		t.Fatalf("hedge dial failed: conn=%v used=%#v err=%v", conn, used, err)
	}
	_ = conn.Close()
	snap := s.Traffic.Snapshot()
	if snap.HedgeWins != 1 {
		t.Fatalf("want 1 hedge win, got %#v", snap)
	}
	if snap.Recovered != 0 {
		t.Fatalf("a still-pending primary must not be counted as a recovery: %#v", snap)
	}
}

// TestDialWithFailoverRecordsTotalFailure: every candidate fails. That is a
// total connection failure, and it must never also increment Recovered.
func TestDialWithFailoverRecordsTotalFailure(t *testing.T) {
	s := newTestServer(func(context.Context, string, iface.Interface) (net.Conn, error) {
		return nil, errors.New("down")
	})
	conn, _, err := s.dialWithFailover(context.Background(), "example.com:443",
		iface.Interface{Name: "en0", Index: 1},
		[]iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}})
	if err == nil || conn != nil {
		t.Fatalf("expected total failure, got conn=%v err=%v", conn, err)
	}
	snap := s.Traffic.Snapshot()
	if snap.Failures != 1 {
		t.Fatalf("want 1 failure, got %#v", snap)
	}
	if snap.Recovered != 0 || snap.HedgeWins != 0 || snap.Successes != 0 {
		t.Fatalf("total failure must not touch success/recovery counters: %#v", snap)
	}
}

// TestDialWithFailoverRecordsCancellation: the caller's own context is
// already cancelled before the dial can resolve. That is a cancellation, not
// a network failure, and must be counted separately from Failures.
func TestDialWithFailoverRecordsCancellation(t *testing.T) {
	s := newTestServer(func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, _, err := s.dialWithFailover(ctx, "example.com:443",
		iface.Interface{Name: "en0", Index: 1}, []iface.Interface{{Name: "en0", Index: 1}})
	if err == nil || conn != nil {
		t.Fatalf("expected an error from a cancelled request, got conn=%v err=%v", conn, err)
	}
	snap := s.Traffic.Snapshot()
	if snap.Cancelled != 1 {
		t.Fatalf("want 1 cancellation, got %#v", snap)
	}
	if snap.Failures != 0 {
		t.Fatalf("a pure cancellation must not be counted as a network failure: %#v", snap)
	}
}

// writeInChunks issues several small Write calls instead of one, so the
// receiving side sees the payload arrive as multiple short reads -- the way a
// real socket delivers data across the wire -- instead of a single Read()
// that happens to already contain everything.
func writeInChunks(w io.Writer, data []byte, chunk int) error {
	for len(data) > 0 {
		n := chunk
		if n > len(data) {
			n = len(data)
		}
		if _, err := w.Write(data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// TestPipeWithMeterCountsDirectionAccurately proves upload and download bytes
// are attributed to the right direction and summed correctly across several
// short reads/writes, not just when a whole payload arrives in one shot.
func TestPipeWithMeterCountsDirectionAccurately(t *testing.T) {
	client, clientRemote := net.Pipe()
	upstream, upstreamRemote := net.Pipe()

	uploadPayload := []byte("hello upstream, this is the client speaking")
	downloadPayload := []byte("hi client, upstream here with a longer reply payload")

	tr := traffic.New()
	done := make(chan struct{})
	go func() {
		pipeWithMeter(client, upstream, "en0", nil, nil, tr)
		close(done)
	}()

	// Both directions run concurrently and independently on their own pair of
	// pipe ends, so neither can block waiting on the other.
	readUp := make([]byte, len(uploadPayload))
	readDown := make([]byte, len(downloadPayload))
	errCh := make(chan error, 4)
	go func() { errCh <- writeInChunks(clientRemote, uploadPayload, 3) }()
	go func() { _, err := io.ReadFull(upstreamRemote, readUp); errCh <- err }()
	go func() { errCh <- writeInChunks(upstreamRemote, downloadPayload, 5) }()
	go func() { _, err := io.ReadFull(clientRemote, readDown); errCh <- err }()
	for i := 0; i < 4; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("transfer %d failed: %v", i, err)
		}
	}
	// Neither pipe end is a *net.TCPConn, so pipeWithMeter's CloseWrite
	// half-close never fires in this test harness; close both remote ends
	// explicitly so the still-blocked copyCount reads unwind.
	_ = clientRemote.Close()
	_ = upstreamRemote.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeWithMeter did not finish after both endpoints closed")
	}

	if string(readUp) != string(uploadPayload) {
		t.Fatalf("upstream did not receive full upload: got %q", readUp)
	}
	if string(readDown) != string(downloadPayload) {
		t.Fatalf("client did not receive full download: got %q", readDown)
	}
	snap := tr.Snapshot()
	en0 := snap.Ifaces["en0"]
	if en0.UpBytes != int64(len(uploadPayload)) {
		t.Fatalf("up_bytes = %d, want %d", en0.UpBytes, len(uploadPayload))
	}
	if en0.DownBytes != int64(len(downloadPayload)) {
		t.Fatalf("down_bytes = %d, want %d", en0.DownBytes, len(downloadPayload))
	}
}

// TestSharesDivergeFromConnectionSelection: policy.Engine.Shares() counts
// where the *policy* pointed (its selection), while traffic.Telemetry's
// ConnShares() counts where the *actual established socket* landed. When a
// policy pick fails over, the two must diverge -- exactly the audit
// correction this slice implements.
func TestSharesDivergeFromConnectionSelection(t *testing.T) {
	engine := policy.NewEngine(probe.NewScoreboard(10 * time.Second))
	s := &Server{
		Engine:  engine,
		Traffic: traffic.New(),
		DialInterface: func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
			if ifc.Name == "en0" {
				return nil, errors.New("connection refused")
			}
			client, peer := net.Pipe()
			_ = peer.Close()
			return client, nil
		},
	}
	ifaces := []iface.Interface{{Name: "en0", Index: 1}, {Name: "en7", Index: 7}}
	chosen := engine.Decide("flow", "example.com:443", policy.Latency, ifaces)
	conn, used, err := s.dialWithFailover(context.Background(), "example.com:443", chosen, ifaces)
	if err != nil || conn == nil {
		t.Fatalf("dial failed: conn=%v err=%v", conn, err)
	}
	_ = conn.Close()

	policyShares := engine.Shares()
	connShares := s.Traffic.ConnShares()
	if policyShares[chosen.Name] != 100 {
		t.Fatalf("policy selection share should show 100%% for its own pick %q, got %#v", chosen.Name, policyShares)
	}
	if connShares[used.Name] != 100 {
		t.Fatalf("actual connection share should show 100%% for the socket that really established, got %#v", connShares)
	}
	if chosen.Name == used.Name {
		t.Skip("policy happened to pick the working interface directly; divergence needs the failover branch")
	}
	if policyShares[used.Name] != 0 {
		t.Fatalf("the two share views must diverge after a failover: policy=%#v conn=%#v", policyShares, connShares)
	}
}

// TestTrafficSnapshotSurvivesObsCountersDrain proves the new telemetry is
// untouched by the existing obs.Counters window, which periodic logging
// drains (and resets) every snapshot interval. The two must stay independent:
// draining the log window must never zero out or otherwise mutate what a
// concurrent /status read sees.
func TestTrafficSnapshotSurvivesObsCountersDrain(t *testing.T) {
	s := newTestServer(func(ctx context.Context, _ string, ifc iface.Interface) (net.Conn, error) {
		client, peer := net.Pipe()
		_ = peer.Close()
		return client, nil
	})
	s.Stats = obs.NewCounters()

	conn, _, err := s.dialWithFailover(context.Background(), "example.com:443",
		iface.Interface{Name: "en0", Index: 1}, []iface.Interface{{Name: "en0", Index: 1}})
	if err != nil || conn == nil {
		t.Fatalf("dial failed: conn=%v err=%v", conn, err)
	}
	_ = conn.Close()
	s.Stats.Conn("en0")

	before := s.Traffic.Snapshot()
	if before.Attempts != 1 || before.Successes != 1 {
		t.Fatalf("unexpected telemetry before drain: %#v", before)
	}

	// Draining the obs.Counters window (what the periodic log snapshot does)
	// must have zero effect on the traffic package's own counters.
	_, _ = s.Stats.Drain()

	after := s.Traffic.Snapshot()
	if after.Attempts != before.Attempts || after.Successes != before.Successes {
		t.Fatalf("obs.Counters.Drain must not affect traffic telemetry: before=%#v after=%#v", before, after)
	}
}
