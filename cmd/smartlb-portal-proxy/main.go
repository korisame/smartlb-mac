// smartlb-portal-proxy is a short-lived, authenticated Wi-Fi-only browser proxy.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/portaltransport"
)

func main() {
	if run() != nil {
		os.Stderr.WriteString("portal transport unavailable\n")
		os.Exit(1)
	}
}
func run() error {
	name := flag.String("interface", "", "Wi-Fi device")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { io.Copy(io.Discard, os.Stdin); cancel() }()
	iCtx, iCancel := context.WithTimeout(ctx, 5*time.Second)
	w, err := portaltransport.Inspect(iCtx, *name)
	iCancel()
	if err != nil {
		return err
	}
	s, err := portaltransport.New(w.Dial)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	s.Endpoint.Address = ln.Addr().String()
	if err := json.NewEncoder(os.Stdout).Encode(s.Endpoint); err != nil {
		return err
	}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				checkCtx, checkCancel := context.WithTimeout(ctx, 750*time.Millisecond)
				valid := w.IdentityValid(checkCtx)
				checkCancel()
				if !valid {
					cancel()
					return
				}
			}
		}
	}()
	return s.Serve(ctx, ln)
}
