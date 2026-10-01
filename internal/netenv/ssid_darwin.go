// Package netenv detects the current Wi-Fi SSID and loads per-SSID profiles,
// so SmartLB can behave differently on each network (e.g. aggressive at home,
// conservative on a metered/office network).
package netenv

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// SSID returns the current Wi-Fi network name, or "" if unknown/none.
// The legacy `airport -I` binary is gone on recent macOS, so we try a chain.
func SSID() string {
	// 1) networksetup (works on many versions)
	if out, err := exec.Command("networksetup", "-getairportnetwork", "en0").Output(); err == nil {
		s := strings.TrimSpace(string(out))
		if i := strings.Index(s, ": "); i >= 0 {
			name := strings.TrimSpace(s[i+2:])
			if name != "" && !strings.Contains(strings.ToLower(name), "not associated") {
				return name
			}
		}
	}
	// 2) ipconfig getsummary en0 -> " SSID : <name>"
	if out, err := exec.Command("ipconfig", "getsummary", "en0").Output(); err == nil {
		re := regexp.MustCompile(`(?m)^\s*SSID\s*:\s*(.+)$`)
		if m := re.FindStringSubmatch(string(out)); len(m) == 2 {
			return strings.TrimSpace(m[1])
		}
	}
	// 3) system_profiler (slow, last resort)
	if out, err := exec.Command("system_profiler", "SPAirPortDataType").Output(); err == nil {
		re := regexp.MustCompile(`Current Network Information:\s*\n\s*(.+):`)
		if m := re.FindStringSubmatch(string(out)); len(m) == 2 {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

// Profile is per-SSID configuration. Only Strategy is honored for now.
type Profile struct {
	Strategy string `json:"strategy"`
}

// ProfileFor loads ~/.config/smartlb/profiles.json and returns the profile
// for the SSID, or nil if none. File shape: { "HomeWiFi": {"strategy":"bandwidth"} }
func ProfileFor(ssid string) *Profile {
	if ssid == "" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(home, ".config", "smartlb", "profiles.json"))
	if err != nil {
		return nil
	}
	var all map[string]Profile
	if json.Unmarshal(b, &all) != nil {
		return nil
	}
	if p, ok := all[ssid]; ok {
		return &p
	}
	return nil
}
