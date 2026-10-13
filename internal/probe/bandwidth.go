package probe

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

// BandwidthProber measures download bandwidth per interface using parallel
// HTTP connections to a fast edge CDN, escaping TCP slow-start.
type BandwidthProber struct {
	Skip     func(iface.Interface) bool
	Paths    *Paths
	Board    *Scoreboard
	Interval time.Duration
	Timeout  time.Duration
	Streams  int
	Bytes    int
	URL      string
}

func NewBandwidthProber(board *Scoreboard) *BandwidthProber {
	return &BandwidthProber{
		Board:    board,
		Interval: 5 * time.Minute,
		Timeout:  12 * time.Second,
		Streams:  4,
		Bytes:    2_000_000,
		URL:      "https://speed.cloudflare.com/__down?bytes=%d",
	}
}

func (b *BandwidthProber) Run(ctx context.Context, ifaces func() []iface.Interface) {
	first := time.NewTimer(5 * time.Second)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	b.tick(ctx, ifaces())
	t := time.NewTicker(b.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.tick(ctx, ifaces())
		}
	}
}

func (b *BandwidthProber) tick(ctx context.Context, ifs []iface.Interface) {
	var wg sync.WaitGroup
	for _, ifc := range ifs {
		if b.Skip != nil && b.Skip(ifc) {
			continue
		}
		wg.Add(1)
		go func(ifc iface.Interface) {
			defer wg.Done()
			mbps, err := b.probeOne(ctx, ifc)
			if err == nil && mbps > 0 {
				b.Paths.With(ifc, func() { b.Board.SetBandwidth(ifc.Name, mbps) })
			}
		}(ifc)
	}
	wg.Wait()
}

func (b *BandwidthProber) probeOne(ctx context.Context, ifc iface.Interface) (float64, error) {
	cctx, cancel := context.WithTimeout(ctx, b.Timeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: 3 * time.Second, Control: iface.BindControl(ifc.Index)}
	streams := b.Streams
	if streams < 1 {
		streams = 1
	}
	type result struct {
		bytes   int64
		elapsed time.Duration
		err     error
	}
	results := make(chan result, streams)
	url := fmt.Sprintf(b.URL, b.Bytes)
	var barrier sync.WaitGroup
	barrier.Add(streams)
	for i := 0; i < streams; i++ {
		go func() {
			tr := &http.Transport{
				DialContext:           dialer.DialContext,
				DisableKeepAlives:     true,
				TLSHandshakeTimeout:   3 * time.Second,
				ResponseHeaderTimeout: 4 * time.Second,
				ForceAttemptHTTP2:     false,
			}
			client := &http.Client{Transport: tr, Timeout: b.Timeout}
			req, err := http.NewRequestWithContext(cctx, "GET", url, nil)
			if err != nil {
				barrier.Done()
				results <- result{err: err}
				return
			}
			req.Header.Set("User-Agent", "smartlbd-bw/0.2")
			barrier.Done()
			barrier.Wait()
			resp, err := client.Do(req)
			if err != nil {
				results <- result{err: err}
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				results <- result{err: fmt.Errorf("bandwidth HTTP status %d", resp.StatusCode)}
				return
			}
			bodyStart := time.Now()
			n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(b.Bytes)+1))
			if err == nil && n != int64(b.Bytes) {
				err = fmt.Errorf("incomplete bandwidth payload: %d of %d", n, b.Bytes)
			}
			results <- result{bytes: n, elapsed: time.Since(bodyStart), err: err}
		}()
	}
	var totalBytes int64
	var maxElapsed time.Duration
	var lastErr error
	for i := 0; i < streams; i++ {
		r := <-results
		if r.err != nil {
			lastErr = r.err
			continue
		}
		totalBytes += r.bytes
		if r.elapsed > maxElapsed {
			maxElapsed = r.elapsed
		}
	}
	if totalBytes == 0 || maxElapsed == 0 {
		if lastErr != nil {
			return 0, lastErr
		}
		return 0, fmt.Errorf("no data")
	}
	return (float64(totalBytes) * 8.0) / maxElapsed.Seconds() / 1_000_000.0, nil
}
