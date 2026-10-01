package proxy

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/api"
	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/traffic"
)

// Crosses the real SOCKS handshake, failed primary, alternate TCP socket,
// bidirectional relay and public status JSON. No host proxy settings are used.
func TestSOCKSTelemetryEndToEnd(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "SmartLB loopback integration\n")
	}))
	defer upstream.Close()
	paths := []iface.Interface{
		{Name: "primary-test", Index: 1, IPv4: net.IPv4(127, 0, 0, 1)},
		{Name: "alternate-test", Index: 2, IPv4: net.IPv4(127, 0, 0, 1)},
	}
	board := probe.NewScoreboard(10 * time.Second)
	for i, path := range paths {
		for j := 0; j < 4; j++ {
			board.Add(path.Name, probe.Sample{When: time.Now(), RTT: time.Duration(i+1) * 10 * time.Millisecond, OK: true})
		}
	}
	telemetry := traffic.New()
	s := &Server{Engine: policy.NewEngine(board), Ifaces: func() []iface.Interface { return paths },
		Strategy: policy.Latency, Traffic: telemetry}
	s.DialInterface = func(ctx context.Context, dst string, path iface.Interface) (net.Conn, error) {
		if path.Name == "primary-test" {
			return nil, syscall.ENETDOWN
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", dst)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			s.handle(ctx, conn)
		}
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err = io.ReadFull(client, method); err != nil || method[0] != 5 || method[1] != 0 {
		t.Fatalf("SOCKS negotiation: %x %v", method, err)
	}
	host, portString, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	port, _ := strconv.Atoi(portString)
	connect := []byte{5, 1, 0, 1}
	connect = append(connect, net.ParseIP(host).To4()...)
	connect = binary.BigEndian.AppendUint16(connect, uint16(port))
	if _, err = client.Write(connect); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err = io.ReadFull(client, reply); err != nil || reply[1] != 0 {
		t.Fatalf("SOCKS connect: %x %v", reply, err)
	}
	request := "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"
	if _, err = io.WriteString(client, request); err != nil {
		t.Fatal(err)
	}
	_ = client.(*net.TCPConn).CloseWrite()
	response, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("SOCKS relay failed to terminate after TCP half-close")
	}
	provider := &api.Provider{Ifaces: s.Ifaces, Board: board, Traffic: telemetry.Snapshot}
	result := httptest.NewRecorder()
	provider.ServeHTTP(result, httptest.NewRequest("GET", "/status", nil))
	var status api.Status
	if err = json.Unmarshal(result.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.Telemetry == nil || status.Telemetry.Attempts != 1 || status.Telemetry.Recovered != 1 || status.Telemetry.Failures != 0 || status.Telemetry.HedgeWins != 0 {
		t.Fatalf("unexpected public recovery counters: %+v", status.Telemetry)
	}
	for _, path := range status.Ifaces {
		if path.Name == "alternate-test" {
			if path.UpBytes != int64(len(request)) || path.DownBytes != int64(len(response)) {
				t.Fatalf("payload byte accounting: got %d/%d want %d/%d", path.UpBytes, path.DownBytes, len(request), len(response))
			}
			t.Logf("SOCKS handshake + alternate path + status: upload=%d download=%d recovery=%.1fms", path.UpBytes, path.DownBytes, *status.Telemetry.LastRecoveryMs)
			return
		}
	}
	t.Fatal("successful interface absent from public status")
}
