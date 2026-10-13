package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

type internetProof struct {
	epoch   uint64
	checked time.Time
	ok      bool
	latency time.Duration
}

// These transfer ordinary web payloads, rather than visiting DNS servers or
// captive-check allowlists that may remain reachable after a tether quota ends.
// Hostnames are resolved on the tested NIC; no system DNS/default route is used.
var DefaultInternetTargets = []Target{
	{Name: "cloudflare-data", Addr: "speed.cloudflare.com:443", ServerName: "speed.cloudflare.com", Path: "/__down?bytes=1024", Body: strings.Repeat("0", 1024)},
	{Name: "google-data", Addr: "www.google.com:443", ServerName: "www.google.com", Path: "/humans.txt", Body: "Google is built by a large team of engineers, designers, researchers, robots, and others in many different sites across the globe. It is updated continuously, and built with more tools and technologies than we can shake a stick at. If you'd like to help us out, see careers.google.com.\n"},
}

// Check actual application traffic on the NIC, without DNS or the system
// default route. Cache successes for 5 seconds to bound mobile data use;
// failures retry after 2 seconds. Complete data-transfer latency drives quality.
func (p *Prober) internetReachable(ctx context.Context, i iface.Interface) bool {
	ok, _ := p.internetProof(ctx, i)
	return ok
}

func (p *Prober) internetProof(ctx context.Context, i iface.Interface) (bool, bool) {
	p.proofMu.Lock()
	proof, exists := p.proofs[i.Name]
	p.proofMu.Unlock()
	ttl := 2 * time.Second
	if proof.ok {
		ttl = 5 * time.Second
	}
	if exists && proof.epoch == i.Epoch && time.Since(proof.checked) < ttl {
		return proof.ok, false
	}
	targets := make([]Target, 0, len(p.Targets))
	for _, t := range p.Targets {
		if t.ServerName != "" {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return true, true
	} // explicit TCP-only/custom probe configuration
	if len(p.InternetTargets) > 0 {
		targets = p.InternetTargets
	}
	checkCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	type result struct {
		ok      bool
		elapsed time.Duration
	}
	results := make(chan result, len(targets))
	check := p.CheckInternet
	if check == nil {
		check = func(ctx context.Context, i iface.Interface, t Target) error { return checkHTTPS(ctx, i, t, nil) }
	}
	for _, t := range targets {
		go func(t Target) {
			start := time.Now()
			err := check(checkCtx, i, t)
			elapsed := time.Since(start)
			if p.OnInternetCheck != nil {
				p.OnInternetCheck(i, t, err, elapsed)
			}
			results <- result{err == nil, elapsed}
		}(t)
	}
	ok := false
	var latency time.Duration
	for range targets {
		select {
		case <-checkCtx.Done():
			goto done
		case completed := <-results:
			if completed.ok {
				ok = true
				latency = completed.elapsed
				goto done
			}
		}
	}
done:
	if ctx.Err() == nil {
		p.Paths.With(i, func() {
			p.proofMu.Lock()
			defer p.proofMu.Unlock()
			if p.proofs == nil {
				p.proofs = make(map[string]internetProof)
			}
			p.proofs[i.Name] = internetProof{epoch: i.Epoch, checked: time.Now(), ok: ok, latency: latency}
		})
	}
	return ok, true
}

// Only a complete, expected application payload over authenticated TLS proves
// this path. Headers, redirects, error pages and partial bodies are insufficient.
// roots is nil in production; tests supply a local fixture CA.
func checkHTTPS(ctx context.Context, i iface.Interface, t Target, roots *x509.CertPool) error {
	if t.ServerName == "" || t.Body == "" || len(t.Body) > 4096 {
		return fmt.Errorf("missing or oversized Internet probe contract")
	}
	addr, err := resolveProbeTarget(ctx, i, t.Addr)
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Control: iface.BindControl(i.Index)}
	conn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	secure := tls.Client(conn, &tls.Config{ServerName: t.ServerName, MinVersion: tls.VersionTLS12, RootCAs: roots})
	if err = secure.HandshakeContext(ctx); err != nil {
		return err
	}
	path := t.Path
	if path == "" {
		path = "/"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+t.ServerName+path, nil)
	if err != nil {
		return err
	}
	query := req.URL.Query()
	query.Set("smartlb", strconv.FormatInt(time.Now().UnixNano(), 16))
	req.URL.RawQuery = query.Encode()
	req.Close = true
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "smartlbd-health/1")
	if err = req.Write(secure); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(secure), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("probe HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(t.Body)+1)))
	if err != nil {
		return err
	}
	if string(body) != t.Body {
		return fmt.Errorf("unexpected Internet probe payload")
	}
	return nil
}

// An exhausted phone may also hijack DNS. Ask public resolvers through the
// same interface in parallel, including TCP for networks blocking UDP/53.
func resolveProbeTarget(ctx context.Context, i iface.Interface, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if net.ParseIP(host) != nil {
		return addr, nil
	}
	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	queries := []struct{ network, server string }{{"udp4", "1.1.1.1:53"}, {"udp4", "8.8.8.8:53"}, {"tcp4", "1.1.1.1:53"}}
	results := make(chan string, len(queries))
	for _, q := range queries {
		go func(network, server string) {
			resolver := &net.Resolver{PreferGo: true, Dial: func(c context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Control: iface.BindControl(i.Index)}
				return d.DialContext(c, network, server)
			}}
			ips, _ := resolver.LookupNetIP(lookupCtx, "ip4", host)
			for _, ip := range ips {
				if ip.Is4() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() {
					results <- net.JoinHostPort(ip.String(), port)
					return
				}
			}
			results <- ""
		}(q.network, q.server)
	}
	for range queries {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case resolved := <-results:
			if resolved != "" {
				return resolved, nil
			}
		}
	}
	return "", fmt.Errorf("no usable IPv4 for Internet probe")
}

// Internet proofs are authoritative for production. TCP-only custom probes
// remain supported for controlled callers, without requesting public endpoints.
func (p *Prober) usesInternetProof() bool {
	for _, t := range p.Targets {
		if t.ServerName != "" {
			return true
		}
	}
	return false
}
func (p *Prober) proofLatency(i iface.Interface) time.Duration {
	p.proofMu.Lock()
	defer p.proofMu.Unlock()
	proof := p.proofs[i.Name]
	if proof.epoch != i.Epoch || !proof.ok {
		return 0
	}
	return proof.latency
}
