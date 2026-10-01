// Local-only synthetic fixture for the real WebKit coordinator and SOCKS protocol.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/portaltransport"
)

func main() {
	result := flag.String("interface", "", "synthetic result file; never an interface")
	flag.Parse()
	if *result == "" {
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	defer os.WriteFile(*result+".stopped", []byte("stopped"), 0600)
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()
	httpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer httpListener.Close()
	var mu sync.Mutex
	count := 0
	otp := strings.Contains(*result, "otp")
	form := `<html><body><form method="POST" action="/login"><label>Name <input name="name" required></label><label>Email <input type="email" name="email" required></label><label>Phone <input type="tel" name="phone" required></label><label><input type="checkbox" name="marketing" checked>Newsletter</label><label><input type="checkbox" name="terms" required>Accept terms</label>`
	if otp {
		form += `<label>OTP <input name="otp" required></label>`
	}
	form += `<button type="submit">Connect</button></form></body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/hotspot-detect.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, form)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		count++
		_ = r.ParseForm()
		valid := !otp && r.Method == "POST" && r.PostForm.Get("name") == "Example Guest" && r.PostForm.Get("email") == "guest@example.invalid" && r.PostForm.Get("phone") == "+390000000000" && r.PostForm.Get("marketing") == "" && r.PostForm.Get("terms") == "on"
		data, _ := json.Marshal(map[string]any{"valid": valid, "count": count})
		_ = os.WriteFile(*result+".tmp", data, 0600)
		_ = os.Rename(*result+".tmp", *result)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body>Success</body></html>")
	})
	httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	defer httpServer.Close()
	go httpServer.Serve(httpListener)
	proxy, err := portaltransport.New(func(c context.Context, host string, port uint16) (net.Conn, error) {
		if host != "captive.apple.com" || port != 80 {
			return nil, errors.New("fixture destination denied")
		}
		return (&net.Dialer{}).DialContext(c, "tcp4", httpListener.Addr().String())
	})
	if err != nil {
		return
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	proxy.Endpoint.Address = listener.Addr().String()
	if json.NewEncoder(os.Stdout).Encode(proxy.Endpoint) != nil {
		return
	}
	_ = proxy.Serve(ctx, listener)
}
