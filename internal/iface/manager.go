package iface

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

type Interface struct {
	Epoch        uint64 // incarnation assigned by the daemon, never reused
	Network      string // last known Wi-Fi SSID, for same-address roaming
	Name         string
	Index        int
	IPv4         net.IP
	HardwarePort string
}

func (i Interface) String() string {
	return fmt.Sprintf("%s (%s) ip=%s idx=%d", i.Name, i.HardwarePort, i.IPv4, i.Index)
}

var virtualPrefixes = []string{"utun", "awdl", "llw", "anpi", "ap", "bridge", "gif", "stf", "vmnet", "vboxnet", "ipsec", "ppp"}

func isVirtual(name string) bool {
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Discover returns the physical, up, IPv4-capable WAN interfaces.
func Discover() ([]Interface, error) {
	ports, err := hardwarePorts()
	if err != nil {
		return nil, err
	}
	sysIfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, si := range sysIfaces {
		if si.Flags&net.FlagUp == 0 || si.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtual(si.Name) {
			continue
		}
		// Must be a real hardware port (excludes tunnels/bridges).
		if _, ok := ports[si.Name]; !ok {
			continue
		}
		addrs, err := si.Addrs()
		if err != nil {
			continue
		}
		var v4 net.IP
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
				v4 = ip4
				break
			}
		}
		if v4 == nil {
			continue
		}
		out = append(out, Interface{
			Name:         si.Name,
			Index:        si.Index,
			IPv4:         v4,
			HardwarePort: ports[si.Name],
		})
	}
	return out, nil
}

func hardwarePorts() (map[string]string, error) {
	cmd := exec.Command("networksetup", "-listallhardwareports")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	res := map[string]string{}
	var curPort string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Hardware Port:"):
			curPort = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
		case strings.HasPrefix(line, "Device:"):
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev != "" && curPort != "" {
				res[dev] = curPort
			}
		}
	}
	return res, nil
}
