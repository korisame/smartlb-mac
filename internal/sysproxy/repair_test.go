package sysproxy

// Test con il seam del runner: nessun networksetup vero parte mai da qui.
// Coprono i requisiti della review: transazione limitata nel tempo complessivo,
// SOCKS spento su TUTTI i servizi (attivo per primo) prima delle ripuliture
// accessorie, errori parziali riportati con onesta', percorso assoluto.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	listOut  = "An asterisk (*) denotes that a network service is disabled.\nSpeedify\nWi-Fi\niPhone USB\n"
	routeOut = "   route to: default\n   interface: en7\n"
	orderOut = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(2) iPhone USB\n(Hardware Port: iPhone USB, Device: en7)\n"
)

type recordedCall struct {
	name string
	args []string
}

func swapRunner(t *testing.T, fn func(ctx context.Context, name string, args ...string) ([]byte, error)) {
	t.Helper()
	old := runCommand
	runCommand = fn
	t.Cleanup(func() { runCommand = old })
}

func shortCommandTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := CommandTimeout
	CommandTimeout = d
	t.Cleanup(func() { CommandTimeout = old })
}

// cannedInfra risponde alle letture (elenco servizi, rotta, ordine servizi).
func cannedInfra(name string, args []string) ([]byte, bool) {
	if name == routePath {
		return []byte(routeOut), true
	}
	if len(args) > 0 {
		switch args[0] {
		case "-listallnetworkservices":
			return []byte(listOut), true
		case "-listnetworkserviceorder":
			return []byte(orderOut), true
		}
	}
	return nil, false
}

func TestDisableTurnsOffAllSocksBeforeAncillaryCleanupActiveFirst(t *testing.T) {
	var mu sync.Mutex
	var muts []recordedCall
	swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if out, ok := cannedInfra(name, args); ok {
			return out, nil
		}
		mu.Lock()
		muts = append(muts, recordedCall{name, args})
		mu.Unlock()
		return nil, nil
	})

	modified, err := Disable(context.Background())
	if err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if len(modified) != 3 {
		t.Fatalf("servizi modificati: %v", modified)
	}
	if len(muts) == 0 {
		t.Fatal("nessun comando di mutazione registrato")
	}
	if muts[0].name != networksetupPath {
		t.Fatalf("percorso non assoluto: %q", muts[0].name)
	}
	if muts[0].args[0] != "-setsocksfirewallproxystate" || muts[0].args[1] != "iPhone USB" {
		t.Fatalf("il servizio attivo non e' il primo a essere spento: %+v", muts[0])
	}
	lastSocksOff, firstAncillary := -1, len(muts)
	for i, cl := range muts {
		if cl.args[0] == "-setsocksfirewallproxystate" {
			lastSocksOff = i
		} else if i < firstAncillary {
			firstAncillary = i
		}
	}
	if firstAncillary < lastSocksOff {
		t.Fatalf("ripulitura accessoria (indice %d) eseguita prima dello spegnimento SOCKS di tutti i servizi (ultimo indice %d)",
			firstAncillary, lastSocksOff)
	}
}

func TestDisableContinuesPastFailedServiceAndReportsIt(t *testing.T) {
	swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if out, ok := cannedInfra(name, args); ok {
			return out, nil
		}
		if args[0] == "-setsocksfirewallproxystate" && args[1] == "Wi-Fi" {
			return nil, errors.New("boom")
		}
		return nil, nil
	})

	modified, err := Disable(context.Background())
	if err == nil {
		t.Fatal("il fallimento su Wi-Fi deve essere riportato, non ingoiato")
	}
	if !strings.Contains(err.Error(), `"Wi-Fi"`) {
		t.Fatalf("errore senza il servizio guasto: %v", err)
	}
	got := strings.Join(modified, ",")
	if !strings.Contains(got, "iPhone USB") || !strings.Contains(got, "Speedify") {
		t.Fatalf("gli altri servizi dovevano essere spenti comunque: %v", modified)
	}
}

func TestWholeOperationDeadlineBoundsDisable(t *testing.T) {
	shortCommandTimeout(t, 300*time.Millisecond)
	swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if out, ok := cannedInfra(name, args); ok {
			return out, nil
		}
		// networksetup impiantato: risponde solo quando il context scade.
		<-ctx.Done()
		return nil, ctx.Err()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Disable(ctx)
	if err == nil {
		t.Fatal("con i comandi impiantati serve un errore")
	}
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("la mutazione non e' limitata dal deadline complessivo: %v", elapsed)
	}
}

func TestEnableStopsPromptlyOnCancelledContext(t *testing.T) {
	shortCommandTimeout(t, 300*time.Millisecond)
	var mu sync.Mutex
	var muts []recordedCall
	swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if out, ok := cannedInfra(name, args); ok {
			return out, nil
		}
		mu.Lock()
		muts = append(muts, recordedCall{name, args})
		mu.Unlock()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // preemption arrivata prima delle mutazioni
	start := time.Now()
	_, err := EnableSOCKS(ctx, "127.0.0.1", 1080)
	if err == nil {
		t.Fatal("con il context cancellato l'accensione deve fermarsi con errore")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("accensione non interrotta in tempo: %v", elapsed)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, cl := range muts {
		if cl.args[0] == "-setsocksfirewallproxy" || cl.args[0] == "-setsocksfirewallproxystate" {
			t.Fatalf("mutazione SOCKS eseguita nonostante la cancellazione: %+v", cl)
		}
	}
}
