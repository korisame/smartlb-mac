// Package rules decides which policy strategy a flow should use, based on the
// owning app, destination host, and port. Ships smart built-in defaults so it
// works with zero config; a user JSON at ~/.config/smartlb/rules.json can add
// or override rules.
package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// Rule matches a flow. Empty fields are wildcards. First match wins.
type Rule struct {
	App      string `json:"app,omitempty"`  // substring of process name
	HostGlob string `json:"host,omitempty"` // substring of destination host
	Port     int    `json:"port,omitempty"` // destination port
	Strategy string `json:"strategy"`       // latency|bandwidth|stability|balanced
}

type Set struct {
	Default string `json:"default"`
	Rules   []Rule `json:"rules"`
}

// Built-in defaults tuned for the three priorities: low ping for realtime,
// bandwidth for transfers, stability for interactive/critical.
func Defaults() *Set {
	return &Set{
		Default: "balanced",
		Rules: []Rule{
			// speed test multi-stream -> massimizza la banda aggregata
			{HostGlob: "speedtest", Strategy: "bandwidth"},
			{HostGlob: "ookla", Strategy: "bandwidth"},
			{HostGlob: "fast.com", Strategy: "bandwidth"},
			{HostGlob: "speed.cloudflare.com", Strategy: "bandwidth"},
			{HostGlob: "speedcheck", Strategy: "bandwidth"},
			{HostGlob: "measurementlab", Strategy: "bandwidth"},
			{HostGlob: "nperf", Strategy: "bandwidth"},
			// realtime -> latency
			{App: "zoom", Strategy: "latency"},
			{App: "facetime", Strategy: "latency"},
			{App: "webex", Strategy: "latency"},
			{App: "teams", Strategy: "latency"},
			{App: "discord", Strategy: "latency"},
			{App: "skype", Strategy: "latency"},
			{App: "meet", Strategy: "latency"},
			{App: "callservice", Strategy: "latency"},
			{HostGlob: "zoom.us", Strategy: "latency"},
			{HostGlob: "whatsapp", Strategy: "latency"},
			{Port: 3478, Strategy: "latency"}, // STUN
			// transfers -> bandwidth
			{App: "transmission", Strategy: "bandwidth"},
			{App: "steam", Strategy: "bandwidth"},
			{App: "curl", Strategy: "bandwidth"},
			{App: "wget", Strategy: "bandwidth"},
			{App: "aria2c", Strategy: "bandwidth"},
			{App: "com.apple.appstored", Strategy: "bandwidth"},
			{App: "softwareupdated", Strategy: "bandwidth"},
			{HostGlob: "cdn", Strategy: "bandwidth"},
			{HostGlob: "download", Strategy: "bandwidth"},
			{HostGlob: "dl.", Strategy: "bandwidth"},
			// interactive/critical -> stability
			{App: "ssh", Strategy: "stability"},
			{Port: 22, Strategy: "stability"},
			{Port: 993, Strategy: "stability"}, // IMAPS
			{HostGlob: "icloud", Strategy: "stability"},
			{HostGlob: "push.apple", Strategy: "stability"},
			{HostGlob: "bank", Strategy: "stability"},
		},
	}
}

// Load merges user rules on top of defaults (user rules take priority).
func Load() *Set {
	s := Defaults()
	home, err := os.UserHomeDir()
	if err != nil {
		return s
	}
	p := filepath.Join(home, ".config", "smartlb", "rules.json")
	b, err := os.ReadFile(p)
	if err != nil {
		return s
	}
	var user Set
	if json.Unmarshal(b, &user) != nil {
		return s
	}
	if user.Default != "" {
		s.Default = user.Default
	}
	// user rules first (higher priority)
	s.Rules = append(user.Rules, s.Rules...)
	return s
}

// Match returns the strategy for a flow. app may be "".
func (s *Set) Match(app, host string, port int) string {
	app = strings.ToLower(app)
	host = strings.ToLower(host)
	for _, r := range s.Rules {
		if r.App != "" && !strings.Contains(app, strings.ToLower(r.App)) {
			continue
		}
		if r.HostGlob != "" && !strings.Contains(host, strings.ToLower(r.HostGlob)) {
			continue
		}
		if r.Port != 0 && r.Port != port {
			continue
		}
		return r.Strategy
	}
	return s.Default
}
