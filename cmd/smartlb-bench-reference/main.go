// Controlled reference for comparing the original Go SOCKS data path with
// Rust on loopback. It never touches sysproxy, routes, DNS settings or usage.json.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/budget"
	"github.com/shaun/smartlb-mac/internal/classify"
	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/policy"
	"github.com/shaun/smartlb-mac/internal/probe"
	"github.com/shaun/smartlb-mac/internal/proxy"
	"github.com/shaun/smartlb-mac/internal/rules"
	"github.com/shaun/smartlb-mac/internal/traffic"
)

func main() {
	bind := flag.String("socks", "127.0.0.1:11880", "loopback listener")
	configDir := flag.String("config-dir", "", "required isolated fixture state directory")
	flag.Parse()
	if *configDir == "" || !filepath.IsAbs(*configDir) {
		log.Fatal("an absolute isolated --config-dir is required")
	}
	host, _, err := net.SplitHostPort(*bind)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("loopback only")
	}
	nic, err := net.InterfaceByName("lo0")
	if err != nil {
		log.Fatal(err)
	}
	interfaces := []iface.Interface{{Name: "lo0", HardwarePort: "controlled loopback", IPv4: net.IPv4(127, 0, 0, 1), Index: nic.Index}}
	board := probe.NewScoreboard(30 * time.Second)
	seed := func() {
		for range 3 {
			board.Add("lo0", probe.Sample{When: time.Now(), OK: true, RTT: time.Millisecond})
		}
		board.SetBandwidth("lo0", 1000)
	}
	seed()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				seed()
			}
		}
	}()
	bud := budget.NewAtPath(func() string { return budget.MonthKey(time.Now()) }, filepath.Join(*configDir, "usage.json"))
	defer bud.Persist()
	cls := classify.New("smartlb-bench-reference")
	cls.Start(2 * time.Second)
	meter := probe.NewPassiveMeter(board)
	meter.Start()
	defer meter.Stop()
	srv := &proxy.Server{Budget: bud, Classify: cls, Rules: rules.Defaults, Traffic: traffic.New(), Meter: meter, Engine: policy.NewEngine(board), Ifaces: func() []iface.Interface { return append([]iface.Interface(nil), interfaces...) }, Strategy: policy.Balanced, Logger: log.New(io.Discard, "", 0)}
	fmt.Fprintln(os.Stderr, "controlled Go reference ready")
	if err := srv.ListenAndServe(ctx, *bind); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
