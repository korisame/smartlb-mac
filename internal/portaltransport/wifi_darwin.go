package portaltransport

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

type WiFi struct {
	Name         string
	Index        int
	IP           net.IP
	Subnet       *net.IPNet
	OtherSubnets []*net.IPNet
	DNS          []net.IP
	Gateway      net.IP
	lease        leaseIdentity
}

func Inspect(ctx context.Context, name string) (*WiFi, error) {
	// Hardware-port verification prevents accidental binding to a healthy tether.
	out, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
	if err != nil {
		return nil, errors.New("cannot inspect Wi-Fi")
	}
	wifi := false
	for _, block := range strings.Split(string(out), "\n\n") {
		if strings.Contains(block, "Hardware Port: Wi-Fi\n") && strings.Contains(block, "Device: "+name+"\n") {
			wifi = true
		}
	}
	if !wifi {
		return nil, errors.New("interface is not Wi-Fi")
	}
	si, err := net.InterfaceByName(name)
	if err != nil || si.Flags&net.FlagUp == 0 {
		return nil, errors.New("Wi-Fi unavailable")
	}
	w := &WiFi{Name: name, Index: si.Index}
	addrs, err := si.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
			w.IP = n.IP.To4()
			w.Subnet = n
			break
		}
	}
	if w.IP == nil {
		return nil, errors.New("Wi-Fi has no IPv4 address")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		if i.Index == si.Index || i.Flags&net.FlagUp == 0 {
			continue
		}
		as, e := i.Addrs()
		if e != nil {
			return nil, e
		}
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				w.OtherSubnets = append(w.OtherSubnets, n)
			}
		}
	}
	out, err = exec.CommandContext(ctx, "/usr/sbin/ipconfig", "getpacket", name).Output()
	if err != nil {
		return nil, errors.New("Wi-Fi DHCP identity unavailable")
	}
	w.lease, err = parseLeaseIdentity(string(out))
	if err != nil || !net.ParseIP(w.lease.Address).Equal(w.IP) {
		return nil, errors.New("Wi-Fi DHCP identity unavailable")
	}
	w.Gateway = net.ParseIP(w.lease.Router)
	for _, field := range strings.Split(w.lease.DNS, ",") {
		if ip := net.ParseIP(field); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() {
			w.DNS = append(w.DNS, ip)
		}
	}
	if len(w.DNS) == 0 {
		return nil, errors.New("Wi-Fi DHCP DNS unavailable")
	}
	return w, nil
}

// Only DHCP network identity fields are retained; no host names or raw packet logs.
type leaseIdentity struct{ Address, Router, Server, DNS string }

func parseLeaseIdentity(packet string) (leaseIdentity, error) {
	var id leaseIdentity
	for _, line := range strings.Split(packet, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "yiaddr = ") {
			id.Address = strings.TrimSpace(strings.TrimPrefix(line, "yiaddr = "))
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		fields := strings.FieldsFunc(value, func(r rune) bool { return r == '{' || r == '}' || r == ',' || r == ' ' || r == '\t' })
		ips := []string{}
		for _, f := range fields {
			if ip := net.ParseIP(f); ip != nil {
				ips = append(ips, ip.String())
			}
		}
		switch strings.TrimSpace(key) {
		case "router (ip_mult)":
			if len(ips) > 0 {
				id.Router = ips[0]
			}
		case "server_identifier (ip)":
			if len(ips) > 0 {
				id.Server = ips[0]
			}
		case "domain_name_server (ip_mult)":
			sort.Strings(ips)
			id.DNS = strings.Join(ips, ",")
		}
	}
	if net.ParseIP(id.Address) == nil || id.Router == "" || id.DNS == "" {
		return leaseIdentity{}, errors.New("incomplete DHCP identity")
	}
	return id, nil
}

// IdentityValid is for the once-per-second session monitor. Dialing uses the
// inexpensive interface check; a failed identity read also terminates the session.
func (w *WiFi) IdentityValid(ctx context.Context) bool {
	if !w.StillValid() {
		return false
	}
	out, err := exec.CommandContext(ctx, "/usr/sbin/ipconfig", "getpacket", w.Name).Output()
	if err != nil {
		return false
	}
	id, err := parseLeaseIdentity(string(out))
	return err == nil && id == w.lease
}

func (w *WiFi) StillValid() bool {
	i, err := net.InterfaceByName(w.Name)
	if err != nil || i.Index != w.Index || i.Flags&net.FlagUp == 0 {
		return false
	}
	as, err := i.Addrs()
	if err != nil {
		return false
	}
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(w.IP) && n.String() == w.Subnet.String() {
			return true
		}
	}
	return false
}

func (w *WiFi) Allowed(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Equal(w.IP) {
		return false
	}
	if ip.Equal(net.ParseIP("168.63.129.16")) {
		return false
	}
	// Shared-address metadata endpoints (for example 100.100.100.200) are not portals.
	if v := ip.To4(); v != nil && v[0] == 100 && v[1] >= 64 && v[1] <= 127 {
		return false
	}
	if w.Gateway != nil && ip.Equal(w.Gateway) {
		return true
	}
	if w.Subnet != nil && w.Subnet.Contains(ip) {
		v := ip.To4()
		if v == nil {
			return false
		}
		network := w.Subnet.IP.Mask(w.Subnet.Mask).To4()
		broadcast := make(net.IP, 4)
		for i := 0; i < 4; i++ {
			broadcast[i] = network[i] | ^w.Subnet.Mask[i]
		}
		return !ip.Equal(network) && !ip.Equal(broadcast)
	}
	for _, n := range w.OtherSubnets {
		if n.Contains(ip) {
			return false
		}
	}
	return !ip.IsPrivate()
}

func (w *WiFi) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if port != 80 && port != 443 {
		return nil, errors.New("port prohibited")
	}
	if !w.StillValid() {
		return nil, errors.New("Wi-Fi changed")
	}
	ips := []net.IP{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else {
		for _, dns := range w.DNS {
			resolver := net.Resolver{PreferGo: true, Dial: func(c context.Context, network, _ string) (net.Conn, error) {
				if !w.StillValid() {
					return nil, errors.New("Wi-Fi changed")
				}
				d := net.Dialer{Timeout: time.Second, Control: iface.BindControl(w.Index)}
				if strings.HasPrefix(network, "tcp") {
					network = "tcp4"
				} else {
					network = "udp4"
				}
				return d.DialContext(c, network, net.JoinHostPort(dns.String(), "53"))
			}}
			rctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			found, err := resolver.LookupIP(rctx, "ip4", host)
			cancel()
			if err == nil && len(found) > 0 {
				ips = found
				break
			}
		}
	}
	for _, ip := range ips {
		if !w.Allowed(ip) {
			continue
		}
		if !w.StillValid() {
			break
		}
		d := net.Dialer{Timeout: 3 * time.Second, Control: iface.BindControl(w.Index)}
		network := "tcp4"
		if ip.To4() == nil {
			network = "tcp6"
		}
		c, err := d.DialContext(ctx, network, address(ip.String(), port))
		if err == nil {
			return c, nil
		}
	}
	return nil, errors.New("Wi-Fi destination unavailable")
}
