//go:build integration

// Prova sul campo, con traffico DNS vero: si finge che il resolver di macOS sia
// quello di un tethering senza piu' giga (NXDOMAIN su tutto) e si verifica che
// la risoluzione passi comunque dalle interfacce fisiche reali di questo Mac.
//
//	go test -tags=integration -run TestFallbackResolvesForReal -v ./internal/proxy/
package proxy

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

func TestFallbackResolvesForReal(t *testing.T) {
	ifaces, err := iface.Discover()
	if err != nil || len(ifaces) == 0 {
		t.Skipf("nessuna interfaccia fisica disponibile: %v", err)
	}
	t.Logf("interfacce: %v", ifaces)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Il resolver di sistema finge di essere quello di un tethering senza giga.
	s := &Server{SystemLookup: func(_ context.Context, host string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}}
	for _, host := range []string{"captive.apple.com:80", "www.google.com:443"} {
		got, err := s.resolveDestination(ctx, host, ifaces)
		if err != nil {
			t.Fatalf("%s non risolto nonostante una rete funzionante: %v", host, err)
		}
		t.Logf("%s -> %s (resolver di sistema morto, risolto dalle interfacce)", host, got)
	}
	if !s.systemResolverDegraded() {
		t.Fatal("il resolver di sistema non e' stato marcato come inaffidabile")
	}
}
