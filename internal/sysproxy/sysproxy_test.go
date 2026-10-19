package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPrioritizeDefaultService(t *testing.T) {
	in := []string{"Speedify", "Thunderbolt Bridge", "Wi-Fi", "iPhone USB"}
	want := []string{"iPhone USB", "Speedify", "Thunderbolt Bridge", "Wi-Fi"}
	got := prioritizeDefaultService(in, "iPhone USB")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if in[0] != "Speedify" {
		t.Fatal("input slice was mutated")
	}
}

func TestPrioritizeDefaultServiceUnknownIsStable(t *testing.T) {
	in := []string{"Wi-Fi", "iPhone USB"}
	got := prioritizeDefaultService(in, "Ethernet")
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("got %v, want %v", got, in)
	}
}

func proxyRead(enabled bool, host string, port int) string {
	state := "No"
	if enabled {
		state = "Yes"
	}
	return fmt.Sprintf("Enabled: %s\nServer: %s\nPort: %d\nAuthenticated Proxy Enabled: 0\n", state, host, port)
}

type proxyReadResult struct {
	out string
	err error
}

func desiredProxyReads(enabled bool) map[string]proxyReadResult {
	return map[string]proxyReadResult{
		"-getsocksfirewallproxy": {out: proxyRead(enabled, "127.0.0.1", 1080)},
		"-getwebproxy":           {out: proxyRead(false, "", 0)},
		"-getsecurewebproxy":     {out: proxyRead(false, "", 0)},
		"-getproxybypassdomains": {out: "*.local\n169.254/16\n"},
	}
}

// All commands, including every getter, stay behind the fake runner. Tests
// never inspect or mutate this Mac's real proxy settings.
func oneServiceInfra(name string, args []string) ([]byte, bool) {
	if name == routePath {
		return []byte("interface: en0\n"), true
	}
	if len(args) > 0 {
		switch args[0] {
		case "-listallnetworkservices":
			return []byte("An asterisk (*) denotes a disabled service.\nWi-Fi\n"), true
		case "-listnetworkserviceorder":
			return []byte("(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"), true
		}
	}
	return nil, false
}

func fakeEnableReads(t *testing.T, reads map[string]proxyReadResult, calls *[]recordedCall) {
	t.Helper()
	swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if out, ok := oneServiceInfra(name, args); ok {
			return out, nil
		}
		*calls = append(*calls, recordedCall{name: name, args: append([]string(nil), args...)})
		if result, ok := reads[args[0]]; ok {
			return []byte(result.out), result.err
		}
		return nil, nil
	})
}

func mutationArgs(calls []recordedCall) [][]string {
	var out [][]string
	for _, call := range calls {
		if strings.HasPrefix(call.args[0], "-set") {
			out = append(out, call.args)
		}
	}
	return out
}

func TestEnableSkipsOnlyConfirmedSettings(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		change  func(map[string]proxyReadResult)
		want    [][]string
	}{
		{name: "already on", enabled: true},
		{name: "safety off retains endpoint", want: [][]string{{"-setsocksfirewallproxystate", "Wi-Fi", "on"}}},
		{name: "on with another host", enabled: true, change: func(reads map[string]proxyReadResult) {
			reads["-getsocksfirewallproxy"] = proxyReadResult{out: proxyRead(true, "192.0.2.8", 1080)}
		}, want: [][]string{{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"}}},
		{name: "off with another port", change: func(reads map[string]proxyReadResult) {
			reads["-getsocksfirewallproxy"] = proxyReadResult{out: proxyRead(false, "127.0.0.1", 9999)}
		}, want: [][]string{{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"}, {"-setsocksfirewallproxystate", "Wi-Fi", "on"}}},
		{name: "authenticated endpoint retains setter", enabled: true, change: func(reads map[string]proxyReadResult) {
			reads["-getsocksfirewallproxy"] = proxyReadResult{out: strings.ReplaceAll(proxyRead(true, "127.0.0.1", 1080), "Enabled: 0", "Enabled: 1")}
		}, want: [][]string{{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"}}},
		{name: "web cleanup still needed", enabled: true, change: func(reads map[string]proxyReadResult) {
			reads["-getwebproxy"] = proxyReadResult{out: proxyRead(true, "192.0.2.2", 8080)}
			reads["-getsecurewebproxy"] = proxyReadResult{out: proxyRead(true, "192.0.2.2", 8443)}
		}, want: [][]string{{"-setwebproxystate", "Wi-Fi", "off"}, {"-setsecurewebproxystate", "Wi-Fi", "off"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reads := desiredProxyReads(tt.enabled)
			if tt.change != nil {
				tt.change(reads)
			}
			var calls []recordedCall
			fakeEnableReads(t, reads, &calls)
			modified, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080)
			if err != nil || !reflect.DeepEqual(modified, []string{"Wi-Fi"}) {
				t.Fatalf("EnableSOCKS = %v, %v", modified, err)
			}
			if got := mutationArgs(calls); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("mutations = %v, want %v", got, tt.want)
			}
			var getters []string
			for _, call := range calls {
				if call.name != networksetupPath || call.args[1] != "Wi-Fi" {
					t.Fatalf("unexpected command: %+v", call)
				}
				if strings.HasPrefix(call.args[0], "-get") {
					getters = append(getters, call.args[0])
				}
			}
			wantGetters := []string{"-getsocksfirewallproxy", "-getwebproxy", "-getsecurewebproxy", "-getproxybypassdomains"}
			if !reflect.DeepEqual(getters, wantGetters) {
				t.Fatalf("getters = %v, want %v", getters, wantGetters)
			}
		})
	}
}

func TestEnableUnknownReadsRetainAllPreviousWrites(t *testing.T) {
	valid := proxyRead(true, "127.0.0.1", 1080)
	for _, tt := range []struct {
		name string
		read proxyReadResult
	}{
		{name: "nil output"},
		{name: "read error", read: proxyReadResult{err: errors.New("read failed")}},
		{name: "valid output with error", read: proxyReadResult{out: valid, err: errors.New("read failed")}},
		{name: "incomplete", read: proxyReadResult{out: "Enabled: Yes\nServer: 127.0.0.1\nPort: 1080\n"}},
		{name: "invalid boolean", read: proxyReadResult{out: strings.ReplaceAll(valid, "Yes", "Maybe")}},
		{name: "invalid port", read: proxyReadResult{out: strings.ReplaceAll(valid, "1080", "not-a-port")}},
		{name: "duplicate field", read: proxyReadResult{out: valid + "Enabled: Yes\n"}},
		{name: "unexpected format", read: proxyReadResult{out: `{"Enabled":true,"Server":"127.0.0.1","Port":1080}`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reads := map[string]proxyReadResult{}
			for _, getter := range []string{"-getsocksfirewallproxy", "-getwebproxy", "-getsecurewebproxy", "-getproxybypassdomains"} {
				reads[getter] = tt.read
			}
			var calls []recordedCall
			fakeEnableReads(t, reads, &calls)
			if _, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080); err != nil {
				t.Fatal(err)
			}
			want := [][]string{
				{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"},
				{"-setsocksfirewallproxystate", "Wi-Fi", "on"},
				{"-setwebproxystate", "Wi-Fi", "off"},
				{"-setsecurewebproxystate", "Wi-Fi", "off"},
				{"-setproxybypassdomains", "Wi-Fi", "*.local", "169.254/16"},
			}
			if got := mutationArgs(calls); !reflect.DeepEqual(got, want) {
				t.Fatalf("mutations = %v, want %v", got, want)
			}
		})
	}
}

func TestEnableMixedReadsOnlySkipProvenWrites(t *testing.T) {
	reads := desiredProxyReads(true)
	reads["-getsocksfirewallproxy"] = proxyReadResult{}
	reads["-getsecurewebproxy"] = proxyReadResult{out: proxyRead(false, "", 0), err: errors.New("failed read")}
	reads["-getproxybypassdomains"] = proxyReadResult{out: "*.local\n169.254/16\n", err: errors.New("failed read")}
	var calls []recordedCall
	fakeEnableReads(t, reads, &calls)
	if _, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"},
		{"-setsocksfirewallproxystate", "Wi-Fi", "on"},
		{"-setsecurewebproxystate", "Wi-Fi", "off"},
		{"-setproxybypassdomains", "Wi-Fi", "*.local", "169.254/16"},
	}
	if got := mutationArgs(calls); !reflect.DeepEqual(got, want) {
		t.Fatalf("mutations = %v, want %v", got, want)
	}
}

func TestEnableReadsEachServiceActiveFirstWithoutCaching(t *testing.T) {
	var calls []recordedCall
	swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if out, ok := cannedInfra(name, args); ok {
			return out, nil
		}
		calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
		reads := desiredProxyReads(args[1] != "iPhone USB")
		if args[1] == "Wi-Fi" {
			return nil, nil // Unknown values keep all five writes on this service.
		}
		return []byte(reads[args[0]].out), nil
	})
	modified, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080)
	if err != nil || !reflect.DeepEqual(modified, []string{"iPhone USB", "Speedify", "Wi-Fi"}) {
		t.Fatalf("EnableSOCKS = %v, %v", modified, err)
	}
	if calls[0].args[0] != "-getsocksfirewallproxy" || calls[0].args[1] != "iPhone USB" {
		t.Fatalf("default service was not inspected first: %+v", calls[0])
	}
	want := [][]string{
		{"-setsocksfirewallproxystate", "iPhone USB", "on"},
		{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"},
		{"-setsocksfirewallproxystate", "Wi-Fi", "on"},
		{"-setwebproxystate", "Wi-Fi", "off"},
		{"-setsecurewebproxystate", "Wi-Fi", "off"},
		{"-setproxybypassdomains", "Wi-Fi", "*.local", "169.254/16"},
	}
	if got := mutationArgs(calls); !reflect.DeepEqual(got, want) {
		t.Fatalf("mutations = %v, want %v", got, want)
	}
}

func TestEnableCancellationDuringPhasesStopsFurtherCommands(t *testing.T) {
	for _, cancelAt := range []string{"-getsocksfirewallproxy", "-setsocksfirewallproxy", "-setsocksfirewallproxystate", "-getwebproxy", "-setwebproxystate", "-getsecurewebproxy", "-setsecurewebproxystate", "-getproxybypassdomains", "-setproxybypassdomains"} {
		t.Run(cancelAt, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls []recordedCall
			swapRunner(t, func(commandCtx context.Context, name string, args ...string) ([]byte, error) {
				if out, ok := oneServiceInfra(name, args); ok {
					return out, nil
				}
				if ctx.Err() != nil {
					t.Fatalf("command executed after cancellation: %v", args)
				}
				calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
				if args[0] == cancelAt {
					cancel()
				}
				return nil, nil // Unknown reads exercise every mutation phase.
			})
			_, err := EnableSOCKS(ctx, "127.0.0.1", 1080)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context.Canceled", err)
			}
			if len(calls) == 0 || calls[len(calls)-1].args[0] != cancelAt {
				t.Fatalf("did not stop at %s: %v", cancelAt, calls)
			}
		})
	}
}

func TestEnableReadTimeoutFallsBackWithinCommandBound(t *testing.T) {
	shortCommandTimeout(t, 20*time.Millisecond)
	reads := desiredProxyReads(true)
	var calls []recordedCall
	swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if out, ok := oneServiceInfra(name, args); ok {
			return out, nil
		}
		calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
		if args[0] == "-getsocksfirewallproxy" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []byte(reads[args[0]].out), nil
	})
	start := time.Now()
	if _, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("read did not respect CommandTimeout: %v", elapsed)
	}
	want := [][]string{{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"}, {"-setsocksfirewallproxystate", "Wi-Fi", "on"}}
	if got := mutationArgs(calls); !reflect.DeepEqual(got, want) {
		t.Fatalf("mutations = %v, want %v", got, want)
	}
}

func TestEnablePreservesCriticalErrorsAndToleratesCleanupErrors(t *testing.T) {
	for _, failedCommand := range []string{"-setsocksfirewallproxy", "-setsocksfirewallproxystate", "cleanup"} {
		t.Run(failedCommand, func(t *testing.T) {
			failure := errors.New("command failed")
			var calls []recordedCall
			swapRunner(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if out, ok := oneServiceInfra(name, args); ok {
					return out, nil
				}
				calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
				if args[0] == failedCommand || (failedCommand == "cleanup" && (args[0] == "-setwebproxystate" || args[0] == "-setsecurewebproxystate" || args[0] == "-setproxybypassdomains")) {
					return nil, failure
				}
				return nil, nil
			})
			modified, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080)
			if failedCommand == "cleanup" {
				if err != nil || !reflect.DeepEqual(modified, []string{"Wi-Fi"}) || len(mutationArgs(calls)) != 5 {
					t.Fatalf("cleanup failures should remain tolerated: %v, %v, calls %v", modified, err, calls)
				}
			} else if !errors.Is(err, failure) || len(modified) != 0 || calls[len(calls)-1].args[0] != failedCommand {
				t.Fatalf("critical failure was not propagated: %v, %v, calls %v", modified, err, calls)
			}
		})
	}
}

func TestEnableHonorsCurrentBypassOverride(t *testing.T) {
	old := BypassDomains
	BypassDomains = []string{"localhost", "*.example.test"}
	t.Cleanup(func() { BypassDomains = old })
	reads := desiredProxyReads(true)
	var calls []recordedCall
	fakeEnableReads(t, reads, &calls)
	if _, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"-setproxybypassdomains", "Wi-Fi", "localhost", "*.example.test"}}
	if got := mutationArgs(calls); !reflect.DeepEqual(got, want) {
		t.Fatalf("mutations = %v, want %v", got, want)
	}
	// A later call must consult the current service, rather than assume that
	// this process's previous write is still installed (Locations can change).
	reads["-getproxybypassdomains"] = proxyReadResult{out: "localhost\n*.example.test\n"}
	calls = nil
	if _, err := EnableSOCKS(context.Background(), "127.0.0.1", 1080); err != nil {
		t.Fatal(err)
	}
	if got := mutationArgs(calls); len(got) != 0 {
		t.Fatalf("confirmed bypass override was rewritten: %v", got)
	}
}
