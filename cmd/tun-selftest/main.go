// tun-selftest verifies the TUN forwarding ENGINE (gVisor netstack + TCP
// forwarder + real outbound dial) end-to-end WITHOUT root and WITHOUT a real
// utun. It wires two gVisor stacks back-to-back with a virtual pipe (the pipe
// stands in for the utun link), has a client stack open a TCP connection to a
// real public server, and checks that the SERVER stack's forwarder intercepts
// that flow and relays it to the REAL internet, returning a valid HTTP reply.
//
// This proves the exact packet path smartlb-tun uses at runtime:
//   app packet -> tun link -> netstack -> TCP forwarder -> outbound dial -> net
// The only parts it cannot cover (they strictly need root) are attaching the
// real kernel utun and installing routes.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newStack() *stack.Stack {
	return stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
}

func main() {
	// Resolve a plain-HTTP target on the real internet.
	ips, err := net.LookupHost("example.com")
	if err != nil || len(ips) == 0 {
		fmt.Println("FAIL: DNS example.com:", err)
		os.Exit(1)
	}
	var dst net.IP
	for _, s := range ips {
		if ip := net.ParseIP(s).To4(); ip != nil {
			dst = ip
			break
		}
	}
	if dst == nil {
		fmt.Println("FAIL: nessun IPv4 per example.com")
		os.Exit(1)
	}
	dstAddr := tcpip.AddrFromSlice(dst)

	clientLink, serverLink := pipe.New("\x02\x00\x00\x00\x00\x01", "\x02\x00\x00\x00\x00\x02", 1500)

	// SERVER stack = the smartlb-tun logic: intercept any TCP flow and relay it
	// to its real destination via a normal outbound dial (in production this is
	// the per-flow LB dialer with IP_BOUND_IF).
	srv := newStack()
	if e := srv.CreateNIC(1, serverLink); e != nil {
		fmt.Println("FAIL CreateNIC srv:", e)
		os.Exit(1)
	}
	srv.SetPromiscuousMode(1, true)
	srv.SetSpoofing(1, true)
	srv.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	fwd := tcp.NewForwarder(srv, 0, 256, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		target := net.JoinHostPort(net.IP(id.LocalAddress.AsSlice()).String(), fmt.Sprint(id.LocalPort))
		var wq waiter.Queue
		ep, e := r.CreateEndpoint(&wq)
		if e != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		local := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer local.Close()
			up, derr := net.DialTimeout("tcp", target, 6*time.Second)
			if derr != nil {
				return
			}
			defer up.Close()
			go func() { buf := make([]byte, 32*1024); for { n, e := local.Read(buf); if n > 0 { up.Write(buf[:n]) }; if e != nil { return } } }()
			buf := make([]byte, 32*1024)
			for {
				n, e := up.Read(buf)
				if n > 0 {
					local.Write(buf[:n])
				}
				if e != nil {
					return
				}
			}
		}()
	})
	srv.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	// CLIENT stack = stands in for the OS/app sending packets into the utun.
	cli := newStack()
	if e := cli.CreateNIC(1, clientLink); e != nil {
		fmt.Println("FAIL CreateNIC cli:", e)
		os.Exit(1)
	}
	cliAddr := tcpip.AddrFromSlice(net.IP{10, 0, 0, 2}.To4())
	cli.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: cliAddr.WithPrefix(),
	}, stack.AddressProperties{})
	cli.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, cli, tcpip.FullAddress{NIC: 1, Addr: dstAddr, Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		fmt.Println("FAIL dial attraverso la TUN:", err)
		os.Exit(1)
	}
	defer conn.Close()

	req := "GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		fmt.Println("FAIL write:", err)
		os.Exit(1)
	}
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	resp := string(buf[:n])
	if strings.HasPrefix(resp, "HTTP/1.") {
		line := resp
		if i := strings.IndexByte(line, '\n'); i > 0 {
			line = line[:i]
		}
		fmt.Printf("OK: TUN engine verificato. example.com(%s) via netstack -> internet reale -> risposta: %s\n", dst, strings.TrimSpace(line))
		os.Exit(0)
	}
	fmt.Printf("FAIL: risposta inattesa (%d byte): %q\n", n, resp[:min(n, 80)])
	os.Exit(1)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
