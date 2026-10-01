package main

import (
	"net"
	"testing"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func TestReaddressedIfacesDetectsDHCPChangeWithoutMistakingNewLink(t *testing.T) {
	before := []iface.Interface{
		{Name: "en0", Index: 4, IPv4: net.IPv4(192, 168, 51, 19)},
		{Name: "en7", Index: 7, IPv4: net.IPv4(172, 20, 10, 2)},
	}
	after := []iface.Interface{
		{Name: "en0", Index: 4, IPv4: net.IPv4(192, 168, 50, 108)},
		{Name: "en7", Index: 7, IPv4: net.IPv4(172, 20, 10, 2)},
		{Name: "en8", Index: 8, IPv4: net.IPv4(10, 0, 0, 2)},
	}
	got := readdressedIfaces(before, after)
	if len(got) != 1 || got[0].Name != "en0" {
		t.Fatalf("cambi DHCP rilevati: %#v", got)
	}
}
