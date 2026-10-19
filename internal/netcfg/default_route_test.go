package netcfg

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDefaultRouteIfaceCommandParsesControlledOutput(t *testing.T) {
	for _, tc := range []struct {
		name, output, want string
	}{
		{"normal", "route to: default\n gateway: 192.0.2.1\n interface: en7\n flags: <UP,GATEWAY>\n", "en7"},
		{"whitespace", "\tinterface:   en0  \n", "en0"},
		{"missing", "route to: default\n flags: <UP>\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := defaultRouteIfaceCommand(context.Background(), "/usr/bin/printf", "%s", tc.output)
			if got != tc.want {
				t.Fatalf("interface=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestDefaultRouteIfaceCommandDeadlineKillsAndReapsFixture(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	// exec replaces this shell with sleep, so CommandContext owns the exact
	// sleeping PID. The fixture creates no grandchildren or network activity.
	script := "printf '%s\\n' \"$$\" > \"$1\"; exec /bin/sleep 30"
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	got := defaultRouteIfaceCommand(ctx, "/bin/sh", "-c", script, "route-fixture", pidFile)
	if got != "" {
		t.Fatalf("cancelled route lookup returned %q", got)
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("sleep fixture did not reach its deadline: %v", ctx.Err())
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("route lookup exceeded its cancellation bound: %v", elapsed)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid fixture PID: %q", data)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("fixture was not killed and reaped: %v", err)
	}
}

func TestDefaultRouteIfaceContextHonorsAlreadyCancelledParent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := DefaultRouteIfaceContext(ctx); got != "" {
		t.Fatalf("cancelled lookup returned %q", got)
	}
}
