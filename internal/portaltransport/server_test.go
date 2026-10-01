package portaltransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name     string
		method   byte
		password string
		want     bool
	}{{"valid", 2, "secret", true}, {"wrong password", 2, "wrong", false}, {"no auth", 0, "", false}} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{Endpoint: Endpoint{Username: "user", Password: "secret"}}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			a.SetDeadline(time.Now().Add(time.Second))
			b.SetDeadline(time.Now().Add(time.Second))
			done := make(chan error, 1)
			go func() { done <- s.authenticate(a) }()
			b.Write([]byte{5, 1, tc.method})
			var r [2]byte
			if _, err := io.ReadFull(b, r[:]); err != nil {
				t.Fatal(err)
			}
			if tc.method == 2 {
				b.Write(append(append([]byte{1, 4}, []byte("user")...), append([]byte{byte(len(tc.password))}, []byte(tc.password)...)...))
				io.ReadFull(b, r[:])
			}
			if err := <-done; (err == nil) != tc.want {
				t.Fatalf("success=%v want %v", err == nil, tc.want)
			}
		})
	}
}

func TestMalformedRequestsAndPorts(t *testing.T) {
	for _, p := range []uint16{0, 22, 53, 80, 443, 8080} {
		b := []byte{5, 1, 0, 3, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0}
		binary.BigEndian.PutUint16(b[len(b)-2:], p)
		_, _, err := readRequest(bytes.NewReader(b))
		if (err == nil) != (p == 80 || p == 443) {
			t.Fatalf("port %d", p)
		}
	}
	for _, b := range [][]byte{{}, {5}, {5, 2, 0, 1}, {5, 1, 1, 1}, {5, 1, 0, 9}, {5, 1, 0, 3, 0}, {5, 1, 0, 1, 127}} {
		if _, _, err := readRequest(bytes.NewReader(b)); err == nil {
			t.Fatal("accepted malformed request")
		}
	}
}

func TestAddressPolicy(t *testing.T) {
	_, wifi, _ := net.ParseCIDR("192.168.50.0/24")
	_, other, _ := net.ParseCIDR("172.20.10.0/28")
	_, otherPublic, _ := net.ParseCIDR("198.51.100.0/24")
	w := WiFi{IP: net.ParseIP("192.168.50.20"), Subnet: wifi, OtherSubnets: []*net.IPNet{other, otherPublic}}
	for _, tc := range []struct {
		ip string
		ok bool
	}{{"192.168.50.1", true}, {"192.168.50.20", false}, {"192.168.50.0", false}, {"192.168.50.255", false}, {"127.0.0.1", false}, {"::1", false}, {"169.254.169.254", false}, {"100.100.100.200", false}, {"10.0.0.1", false}, {"172.20.10.1", false}, {"198.51.100.10", false}, {"203.0.113.10", true}, {"0.0.0.0", false}, {"224.0.0.1", false}, {"fe80::1", false}, {"fd00::1", false}, {"2001:db8::1", true}} {
		if got := w.Allowed(net.ParseIP(tc.ip)); got != tc.ok {
			t.Fatalf("%s got %v", tc.ip, got)
		}
	}
}

func TestServeCancellationClosesPendingHandshake(t *testing.T) {
	s, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 2})
	var response [2]byte
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(c, response[:]); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not stop")
	}
	if _, err := c.Read(response[:]); err == nil {
		t.Fatal("connection remained open")
	}
}

func TestAuthenticatedTunnelAndCancellation(t *testing.T) {
	upstream, remote := net.Pipe()
	defer remote.Close()
	s, err := New(func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		if host != "example" || port != 80 {
			t.Errorf("unexpected destination")
		}
		return upstream, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	remote.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte{5, 1, 2})
	var pair [2]byte
	if _, err := io.ReadFull(c, pair[:]); err != nil {
		t.Fatal(err)
	}
	frame := append([]byte{1, byte(len(s.Endpoint.Username))}, []byte(s.Endpoint.Username)...)
	frame = append(frame, byte(len(s.Endpoint.Password)))
	frame = append(frame, []byte(s.Endpoint.Password)...)
	c.Write(frame)
	if _, err := io.ReadFull(c, pair[:]); err != nil || pair[1] != 0 {
		t.Fatal("authentication rejected", err)
	}
	c.Write([]byte{5, 1, 0, 3, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 80})
	var response [10]byte
	if _, err := io.ReadFull(c, response[:]); err != nil || response[1] != 0 {
		t.Fatal("CONNECT rejected", err)
	}
	c.Write([]byte("GET"))
	var payload [3]byte
	if _, err := io.ReadFull(remote, payload[:]); err != nil || string(payload[:]) != "GET" {
		t.Fatal("client forwarding failed", err)
	}
	remote.Write([]byte("OK!"))
	if _, err := io.ReadFull(c, payload[:]); err != nil || string(payload[:]) != "OK!" {
		t.Fatal("upstream forwarding failed", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("active tunnel did not stop")
	}
	if _, err := remote.Read(payload[:]); err == nil {
		t.Fatal("upstream left open")
	}
}

func TestDHCPNetworkIdentity(t *testing.T) {
	packet := "yiaddr = 192.168.50.20\nrouter (ip_mult): {192.168.50.1}\nserver_identifier (ip): 192.168.50.2\ndomain_name_server (ip_mult): {192.168.50.1, 203.0.113.53}\nhost_name (string): ignored"
	initial, err := parseLeaseIdentity(packet)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct{ from, to string }{{"yiaddr = 192.168.50.20", "yiaddr = 192.168.50.21"}, {"router (ip_mult): {192.168.50.1}", "router (ip_mult): {192.168.50.254}"}, {"server_identifier (ip): 192.168.50.2", "server_identifier (ip): 192.168.50.3"}, {"203.0.113.53", "203.0.113.54"}} {
		next, e := parseLeaseIdentity(strings.Replace(packet, change.from, change.to, 1))
		if e != nil || next == initial {
			t.Fatal("network change not detected", change.from)
		}
	}
	next, err := parseLeaseIdentity(strings.Replace(packet, "192.168.50.1, 203.0.113.53", "203.0.113.53, 192.168.50.1", 1))
	if err != nil || next != initial {
		t.Fatal("DNS ordering changed identity")
	}
	next, err = parseLeaseIdentity(strings.Replace(packet, "ignored", "also ignored", 1))
	if err != nil || next != initial {
		t.Fatal("host name included in identity")
	}
	if _, err := parseLeaseIdentity("yiaddr = 192.168.50.20"); err == nil {
		t.Fatal("incomplete snapshot accepted")
	}
	_, subnet, _ := net.ParseCIDR("192.168.50.0/24")
	w := WiFi{IP: net.ParseIP("192.168.50.20"), Subnet: subnet, Gateway: net.ParseIP("10.10.0.1")}
	if !w.Allowed(net.ParseIP("10.10.0.1")) {
		t.Fatal("DHCP gateway outside subnet rejected")
	}
	if w.Allowed(net.ParseIP("10.10.0.2")) {
		t.Fatal("unrelated private address accepted")
	}
}
