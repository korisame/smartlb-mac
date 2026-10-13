package probe

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

// Explicit opt-in, read-only proof through the named physical NIC. It never
// starts another daemon or changes host routes, proxies, DNS or interfaces.
func TestLiveInternetPayloadOnNamedNIC(t *testing.T) {
	name := os.Getenv("SMARTLB_LIVE_IFACE")
	if name == "" {
		t.Skip("read-only live probe requires explicit interface")
	}
	nic, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range DefaultInternetTargets {
		t.Run(target.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			start := time.Now()
			if err := checkHTTPS(ctx, iface.Interface{Name: name, Index: nic.Index}, target, nil); err != nil {
				t.Fatal(err)
			}
			t.Logf("authenticated exact payload via %s: %d bytes in %s", name, len(target.Body), time.Since(start))
		})
	}
}
