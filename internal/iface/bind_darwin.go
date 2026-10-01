package iface

import (
	"fmt"
	"syscall"
)

// macOS socket options.
//   IP_BOUND_IF   = 25  (netinet/in.h)
//   IPV6_BOUND_IF = 125 (netinet6/in6.h)
const (
	ipBoundIf   = 25
	ipv6BoundIf = 125
)

// BindControl returns a net.Dialer Control func that forces the outbound
// socket out of a specific interface index, bypassing the routing table.
func BindControl(ifindex int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			opt := ipBoundIf
			level := syscall.IPPROTO_IP
			if network == "tcp6" || network == "udp6" {
				opt = ipv6BoundIf
				level = syscall.IPPROTO_IPV6
			}
			sockErr = syscall.SetsockoptInt(int(fd), level, opt, ifindex)
		})
		if err != nil {
			return fmt.Errorf("rawconn control: %w", err)
		}
		if sockErr != nil {
			return fmt.Errorf("setsockopt BOUND_IF: %w", sockErr)
		}
		return nil
	}
}
