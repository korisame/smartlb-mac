// smartlb-tun: TUN-based core. Captures ALL outbound traffic (TCP + UDP/QUIC,
// every app, not just SOCKS-aware ones) via a utun interface + gVisor userspace
// netstack, and load-balances each flow across the physical interfaces using
// the same policy engine as the SOCKS daemon.
//
// REQUIRES ROOT: creating a utun and changing routes needs privileges. Run as:
//   sudo ./bin/smartlb-tun
// Activation of the default route is done by scripts/tun-up.sh (also sudo).
//
// KILL SWITCH (OS-level): the utun is owned by THIS process. If the process
// dies for any reason, the kernel destroys the utun and its routes are purged,
// so the system falls back to the physical default route automatically. That
// makes "process gone => default internet" a kernel guarantee, not just code.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const nicID = 1

var (
	inPkts   atomic.Uint64
	outPkts  atomic.Uint64
	tcpFlows atomic.Uint64
	udpFlows atomic.Uint64
)

func main() {
	mtu := flag.Int("mtu", 1500, "tun MTU")
	strategy := flag.String("strategy", "balanced", "default policy")
	testIP := flag.String("testip", "", "MODO TEST: instrada SOLO questo IP nella TUN (internet generale intatto)")
	flag.Parse()

	if os.Geteuid() != 0 {
		log.Fatal("smartlb-tun deve girare come root (sudo): serve per creare la utun")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sigs; cancel() }()

	// --- policy engine (own probes, like smartlbd) ---
	board := probe.NewScoreboard(10 * time.Second)
	pr := probe.New(board)
	engine := policy.NewEngine(board)
	engine.Default = policy.Strategy(*strategy)

	var mu sync.RWMutex
	var current []iface.Interface
	getIfaces := func() []iface.Interface {
		mu.RLock()
		defer mu.RUnlock()
		out := make([]iface.Interface, len(current))
		copy(out, current)
		return out
	}
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		ref := func() {
			ifs, err := iface.Discover()
			if err == nil {
				mu.Lock()
				current = ifs
				mu.Unlock()
			}
		}
		ref()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ref()
			}
		}
	}()
	go pr.Run(ctx, getIfaces)

	// --- utun device ---
	dev, err := wgtun.CreateTUN("utun", *mtu)
	if err != nil {
		log.Fatalf("create utun: %v", err)
	}
	name, _ := dev.Name()
	log.Printf("utun creato: %s (mtu %d)", name, *mtu)
	defer dev.Close()

	// Configura l'interfaccia e le rotte. Usa il pattern 0.0.0.0/1 + 128.0.0.0/1
	// che scavalca la default SENZA rimuovere la rotta fisica: quando la utun
	// muore, questi due rami spariscono e la default fisica ritorna da sola.
	if *testIP != "" {
		configureTest(name, *mtu, *testIP)
		defer teardownTest(name, *testIP)
		log.Printf("MODO TEST: solo %s passa dalla TUN, resto invariato", *testIP)
	} else {
		configureTUN(name, *mtu)
		defer teardownTUN(name)
	}

	// --- gVisor stack ---
	ep := channel.New(4096, uint32(*mtu), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if e := s.CreateNIC(nicID, ep); e != nil {
		log.Fatalf("CreateNIC: %v", e)
	}
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})

	// Tuning TCP per reggere il carico pieno: SACK + buffer piu' grandi.
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 256 << 10, Max: 4 << 20}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 256 << 10, Max: 4 << 20}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)

	dialer := newLBDialer(engine, getIfaces, policy.Strategy(*strategy))

	// TCP: forward each new flow to its original destination via the best iface.
	tcpFwd := tcp.NewForwarder(s, 0, 2048, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		tcpFlows.Add(1)
		dst := net.JoinHostPort(addrString(id.LocalAddress), itoa(int(id.LocalPort)))
		var wq waiter.Queue
		gep, e := r.CreateEndpoint(&wq)
		if e != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		local := gonet.NewTCPConn(&wq, gep)
		go handleTCP(ctx, local, dst, dialer)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP (covers QUIC/HTTP3): forward per-flow.
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		udpFlows.Add(1)
		dst := net.JoinHostPort(addrString(id.LocalAddress), itoa(int(id.LocalPort)))
		var wq waiter.Queue
		gep, e := r.CreateEndpoint(&wq)
		if e != nil {
			return true
		}
		local := gonet.NewUDPConn(&wq, gep)
		go handleUDP(ctx, local, dst, dialer)
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	// --- pump packets between the utun device and the stack ---
	// Sotto carico pieno (tutte le app) i pacchetti in uscita erano il collo di
	// bottiglia: uso piu' writer per drenare lo stack verso la utun in parallelo
	// (le scritture sul device sono serializzate da un mutex).
	var writeMu sync.Mutex
	go tunToStack(ctx, dev, ep, *mtu)
	for i := 0; i < 6; i++ {
		go stackToTun(ctx, dev, ep, &writeMu)
	}

	// diagnostica: conta i pacchetti nei due sensi + i flussi, ogni 3s.
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				log.Printf("diag: in=%d out=%d tcp=%d udp=%d dialOK=%d dialErr=%d",
					inPkts.Load(), outPkts.Load(), tcpFlows.Load(), udpFlows.Load(),
					dialOK.Load(), dialErrs.Load())
			}
		}
	}()

	log.Printf("smartlb-tun attivo su %s (rotte 0/1+128/1 installate)", name)
	<-ctx.Done()
	log.Printf("uscita: la utun %s viene distrutta dal kernel, internet torna default", name)
}

// tunToStack reads IP packets from the utun and injects them into the stack.
// macOS utun frames carry a 4-byte address-family header that wireguard/tun
// strips/adds via the offset argument.
func tunToStack(ctx context.Context, dev wgtun.Device, ep *channel.Endpoint, mtu int) {
	const off = 4
	bufs := make([][]byte, 1)
	bufs[0] = make([]byte, mtu+off+16)
	sizes := make([]int, 1)
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := dev.Read(bufs, sizes, off)
		if err != nil || n == 0 {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		pkt := bufs[0][off : off+sizes[0]]
		var proto tcpip.NetworkProtocolNumber
		switch header.IPVersion(pkt) {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(append([]byte(nil), pkt...)),
		})
		ep.InjectInbound(proto, pb)
		pb.DecRef()
		inPkts.Add(1)
	}
}

// stackToTun writes packets the stack emits back out to the utun device.
// Multiple copies run concurrently; writes to the device are serialized.
func stackToTun(ctx context.Context, dev wgtun.Device, ep *channel.Endpoint, mu *sync.Mutex) {
	const off = 4
	for {
		pb := ep.ReadContext(ctx)
		if pb == nil {
			return
		}
		out := make([]byte, off, off+1600)
		for _, v := range pb.AsSlices() {
			out = append(out, v...)
		}
		pb.DecRef()
		mu.Lock()
		_, _ = dev.Write([][]byte{out}, off)
		mu.Unlock()
		outPkts.Add(1)
	}
}

func handleTCP(ctx context.Context, local net.Conn, dst string, d *lbDialer) {
	defer local.Close()
	up, err := d.dial(ctx, "tcp", dst)
	if err != nil {
		return
	}
	defer up.Close()
	splice(local, up)
}

func handleUDP(ctx context.Context, local net.Conn, dst string, d *lbDialer) {
	defer local.Close()
	up, err := d.dial(ctx, "udp", dst)
	if err != nil {
		return
	}
	defer up.Close()
	splice(local, up)
}

func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) { defer wg.Done(); buf := make([]byte, 64*1024); copyLoop(dst, src, buf) }
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

func copyLoop(dst, src net.Conn, buf []byte) {
	for {
		_ = src.SetReadDeadline(timeNow().Add(90 * time.Second))
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func addrString(a tcpip.Address) string { return net.IP(a.AsSlice()).String() }
