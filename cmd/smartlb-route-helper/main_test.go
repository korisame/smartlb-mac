package main

import (
	"github.com/shaun/smartlb-mac/internal/routeassert"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type assertion struct{}

func (assertion) Set(uint32) error { return nil }
func (assertion) Close() error     { return nil }
func TestSocketRejectsUnknownTrailingAndOversizedRequests(t *testing.T) {
	for _, request := range []string{"{\"command\":\"shell\"}\n", "{} {}\n", strings.Repeat("a", 4096) + "\n"} {
		dir, e := os.MkdirTemp("/tmp", "slbr-")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		path := filepath.Join(dir, "sock")
		listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		called := false
		lease := routeassert.New(func(string, uint32) (routeassert.Assertion, error) { called = true; return assertion{}, nil })
		finished := make(chan struct{})
		go func() { defer close(finished); c, _ := listener.AcceptUnix(); handle(c, lease) }()
		c, e := net.Dial("unix", path)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte(request))
		b := make([]byte, 512)
		n, _ := c.Read(b)
		c.Close()
		<-finished
		listener.Close()
		if called || !strings.Contains(string(b[:n]), "\"ok\":false") {
			t.Fatal("malformed request reached privileged mutation")
		}
	}
}
