package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

type internetProof struct {
	epoch   uint64
	checked time.Time
	ok      bool
}

// Check actual application traffic on the NIC, without DNS or the system
// default route. Cache successes for 5 seconds to bound mobile data use;
// failures retry after 2 seconds. TCP measurements still run independently.
func (p *Prober) internetReachable(ctx context.Context, i iface.Interface) bool {
	p.proofMu.Lock()
	proof, exists := p.proofs[i.Name]
	p.proofMu.Unlock()
	ttl := 2 * time.Second
	if proof.ok {
		ttl = 5 * time.Second
	}
	if exists && proof.epoch == i.Epoch && time.Since(proof.checked) < ttl {
		return proof.ok
	}
	targets := make([]Target, 0, len(p.Targets))
	for _, t := range p.Targets {
		if t.ServerName != "" {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return true
	} // explicit TCP-only/custom probe configuration
	checkCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	results := make(chan bool, len(targets))
	for _, t := range targets {
		go func(t Target) { results <- checkHTTPS(checkCtx, i, t, nil) == nil }(t)
	}
	ok := false
	for range targets {
		select {
		case <-checkCtx.Done():
			goto done
		case success := <-results:
			if success {
				ok = true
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
			p.proofs[i.Name] = internetProof{epoch: i.Epoch, checked: time.Now(), ok: ok}
		})
	}
	return ok
}

// A small HEAD response over authenticated TLS proves bytes can travel in
// both directions. Redirects are not followed and certificate checks are never
// disabled. roots is nil in production; tests supply a local fixture CA.
func checkHTTPS(ctx context.Context, i iface.Interface, t Target, roots *x509.CertPool) error {
	dialer := &net.Dialer{Control: iface.BindControl(i.Index)}
	conn, err := dialer.DialContext(ctx, "tcp4", t.Addr)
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
	req := &http.Request{Method: http.MethodHead, URL: nil, Host: t.ServerName}
	// Write a fixed request: target names are static configuration, never user input.
	if _, err = fmt.Fprintf(secure, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", t.ServerName); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(secure), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Even an HTTP server error proves this path exchanged authenticated data.
	if resp.StatusCode < 200 || resp.StatusCode >= 600 {
		return fmt.Errorf("probe HTTP status %d", resp.StatusCode)
	}
	return nil
}
