package rules

import "testing"

func TestSpeedTestHostsPreferBandwidth(t *testing.T) {
	tests := []string{
		"speed.cloudflare.com",
		"speedtest-1.example.net",
		"example.prod.hosts.ooklaserver.net",
		"api.fast.com",
		"cdn.speedcheck.org",
		"paris.nperf.net",
	}
	for _, host := range tests {
		if got := Defaults().Match("com.apple.Safari", host, 443); got != "bandwidth" {
			t.Errorf("%s: got %q want bandwidth", host, got)
		}
	}
}
