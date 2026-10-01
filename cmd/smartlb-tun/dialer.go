package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/policy"
)

var (
	dialOK     atomic.Uint64
	dialErrs   atomic.Uint64
	logCounter atomic.Uint64
)

// logFirst logs only the first ~12 messages to avoid flooding.
func logFirst(format string, a ...any) {
	if logCounter.Add(1) <= 12 {
		log.Printf("[dial] "+format, a...)
	}
}

// lbDialer picks a physical interface per flow (via the policy engine) and
// dials the real destination bound to that interface (IP_BOUND_IF).
type lbDialer struct {
	engine   *policy.Engine
	ifaces   func() []iface.Interface
	strategy policy.Strategy
}

func newLBDialer(e *policy.Engine, ifs func() []iface.Interface, st policy.Strategy) *lbDialer {
	return &lbDialer{engine: e, ifaces: ifs, strategy: st}
}

func (d *lbDialer) dial(ctx context.Context, network, dst string) (net.Conn, error) {
	ifs := d.ifaces()
	if len(ifs) == 0 {
		dialErrs.Add(1)
		logFirst("dial %s: NO INTERFACES", dst)
		return nil, fmt.Errorf("no interfaces")
	}
	chosen := d.engine.Decide(dst, dst, d.strategy, ifs)
	dialer := &net.Dialer{Timeout: 8 * time.Second, Control: iface.BindControl(chosen.Index)}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	start := time.Now()
	c, err := dialer.DialContext(cctx, network, dst)
	d.engine.RecordDial(chosen.Name, dst, time.Since(start), err == nil)
	if err != nil {
		dialErrs.Add(1)
		logFirst("dial %s via %s(idx=%d): %v", dst, chosen.Name, chosen.Index, err)
	} else {
		dialOK.Add(1)
	}
	return c, err
}

func itoa(n int) string  { return strconv.Itoa(n) }
func timeNow() time.Time { return time.Now() }

// configureTUN brings the interface up and installs the split-default routes.
func configureTUN(name string, mtu int) {
	run("ifconfig", name, "inet", "10.9.0.2", "10.9.0.1", "up")
	run("ifconfig", name, "mtu", itoa(mtu))
	run("route", "-q", "-n", "add", "-inet", "0.0.0.0/1", "-interface", name)
	run("route", "-q", "-n", "add", "-inet", "128.0.0.0/1", "-interface", name)
}

func teardownTUN(name string) {
	run("route", "-q", "-n", "delete", "-inet", "0.0.0.0/1", "-interface", name)
	run("route", "-q", "-n", "delete", "-inet", "128.0.0.0/1", "-interface", name)
	run("ifconfig", name, "down")
}

// configureTest routes ONLY one host through the TUN (for safe debugging):
// general internet stays on the physical default, so nothing can break.
func configureTest(name string, mtu int, ip string) {
	run("ifconfig", name, "inet", "10.9.0.2", "10.9.0.1", "up")
	run("ifconfig", name, "mtu", itoa(mtu))
	run("route", "-q", "-n", "add", "-host", ip, "-interface", name)
}

func teardownTest(name, ip string) {
	run("route", "-q", "-n", "delete", "-host", ip, "-interface", name)
	run("ifconfig", name, "down")
}

func run(cmd string, args ...string) {
	_ = exec.Command("/sbin/"+cmd, args...).Run()
}
