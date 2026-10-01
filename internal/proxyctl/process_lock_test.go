package proxyctl

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

// Exercise the OS lock across real processes, not just two descriptors in
// the same test process. Every path is inside a temporary directory.
func TestSingletonAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	release, err := AcquireSingleton(dir, "process-test")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	runChild := func(expect string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestSingletonProcessHelper$")
		cmd.Env = append(os.Environ(), "SMARTLB_TEST_LOCK_DIR="+dir, "SMARTLB_TEST_LOCK_EXPECT="+expect)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child %s: %v %s", expect, err, out)
		}
	}
	runChild("held")
	release()
	runChild("free")
}

func TestSingletonProcessHelper(t *testing.T) {
	dir := os.Getenv("SMARTLB_TEST_LOCK_DIR")
	if dir == "" {
		return
	}
	release, err := AcquireSingleton(dir, "process-test")
	if os.Getenv("SMARTLB_TEST_LOCK_EXPECT") == "held" {
		if !errors.Is(err, ErrAlreadyRunning) {
			if release != nil {
				release()
			}
			t.Fatalf("second process acquired occupied lock: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	release()
}
