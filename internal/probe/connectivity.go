package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Allow SOCKS DNS resolution and the existing alternate-interface dial to
// finish. A one-second connect deadline expires before a normal recovery can.
const ConnectivityTimeout = 5 * time.Second

type ConnectivityResult struct {
	Reachable bool     `json:"reachable"`
	Target    string   `json:"target,omitempty"`
	ElapsedMS float64  `json:"elapsed_ms"`
	Failures  []string `json:"failures,omitempty"`
}

// CheckConnectivity proves an ordinary, fresh HTTPS payload. An empty proxy
// address is explicitly direct, independent of HTTP_PROXY or system settings.
// Captive-check allowlists are only for login detection, never this proof.
func CheckConnectivity(ctx context.Context, proxyAddress string) ConnectivityResult {
	return checkConnectivity(ctx, proxyAddress, DefaultInternetTargets, nil)
}

func checkConnectivity(ctx context.Context, proxyAddress string, targets []Target, roots *x509.CertPool) ConnectivityResult {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, ConnectivityTimeout)
	defer cancel()
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: ConnectivityTimeout}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: ConnectivityTimeout,
		DisableKeepAlives:   true,
	}
	defer transport.CloseIdleConnections()
	if proxyAddress != "" {
		if _, _, err := net.SplitHostPort(proxyAddress); err != nil {
			return ConnectivityResult{Failures: []string{"invalid SOCKS address"}}
		}
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5", Host: proxyAddress})
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	type completed struct {
		name string
		err  error
	}
	results := make(chan completed, len(targets))
	for _, target := range targets {
		go func(target Target) {
			results <- completed{target.Name, checkConnectivityTarget(ctx, client, target)}
		}(target)
	}
	out := ConnectivityResult{}
	for range targets {
		select {
		case <-ctx.Done():
			out.Failures = append(out.Failures, ctx.Err().Error())
			out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
			return out
		case result := <-results:
			if result.err == nil {
				out.Reachable = true
				out.Target = result.name
				out.Failures = nil
				out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
				return out
			}
			out.Failures = append(out.Failures, fmt.Sprintf("%s: %v", result.name, result.err))
		}
	}
	if len(targets) == 0 {
		out.Failures = []string{"no connectivity targets"}
	}
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out
}

func checkConnectivityTarget(ctx context.Context, client *http.Client, target Target) error {
	if target.ServerName == "" || target.Body == "" || len(target.Body) > 4096 {
		return fmt.Errorf("missing or oversized payload contract")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+target.ServerName+target.Path, nil)
	if err != nil {
		return err
	}
	query := req.URL.Query()
	query.Set("smartlb", strconv.FormatInt(time.Now().UnixNano(), 16))
	req.URL.RawQuery = query.Encode()
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "smartlb-connectivity/1")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(target.Body)+1)))
	if err != nil {
		return err
	}
	if string(body) != target.Body {
		return fmt.Errorf("unexpected HTTPS payload")
	}
	return nil
}
