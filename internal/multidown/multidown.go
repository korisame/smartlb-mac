// Package multidown scarica un singolo URL con N range request parallele,
// ognuna su un'interfaccia diversa scelta in proporzione alla banda misurata.
// Bonding vero sui download, senza VPS e senza MITM. Con failover: se un
// chunk fallisce su un link, viene ritentato su un altro link.
package multidown

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
)

type Options struct {
	Streams            int
	Timeout            time.Duration
	UserAgent          string
	Ifaces             []iface.Interface
	IfaceBandwidthMbps map[string]float64
}

type Progress struct {
	Total      int64
	Downloaded int64
	Streams    int
	ElapsedSec float64
	Mbps       float64
}

type chunk struct {
	idx        int
	start, end int64
	ifc        iface.Interface
}

func Download(ctx context.Context, url string, out io.WriterAt, opts Options, onProgress func(Progress)) (Progress, error) {
	if opts.Timeout == 0 {
		opts.Timeout = 5 * time.Minute
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "smartlb-dl/2.0"
	}
	if len(opts.Ifaces) == 0 {
		return Progress{}, fmt.Errorf("no interfaces")
	}
	size, ranges, err := probeSizeAndRanges(ctx, url, opts.UserAgent, opts.Ifaces[0])
	if err != nil {
		return Progress{}, fmt.Errorf("probe: %w", err)
	}
	if size <= 0 {
		return Progress{}, fmt.Errorf("no Content-Length")
	}
	if !ranges {
		return Progress{}, fmt.Errorf("server senza supporto Range, impossibile parallelizzare")
	}
	streams := opts.Streams
	if streams <= 0 {
		streams = maxInt(2, len(opts.Ifaces)*4)
	}
	if streams > 1 && size/int64(streams) < 256*1024 {
		streams = int(size / (256 * 1024))
		if streams < 1 {
			streams = 1
		}
	}
	chunks := buildProportionalChunks(size, streams, opts.Ifaces, opts.IfaceBandwidthMbps)
	if len(chunks) == 0 {
		return Progress{}, fmt.Errorf("no chunks")
	}

	var (
		mu         sync.Mutex
		downloaded int64
		errs       []error
		wg         sync.WaitGroup
		startTime  = time.Now()
	)
	addProgress := func(n int) { mu.Lock(); downloaded += int64(n); mu.Unlock() }

	report := func() {
		if onProgress == nil {
			return
		}
		mu.Lock()
		d := downloaded
		mu.Unlock()
		el := time.Since(startTime).Seconds()
		mbps := 0.0
		if el > 0 {
			mbps = (float64(d) * 8.0) / el / 1_000_000.0
		}
		onProgress(Progress{Total: size, Downloaded: d, Streams: len(chunks), ElapsedSec: el, Mbps: mbps})
	}
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(300 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				report()
			}
		}
	}()

	// Lista di link sani per il failover (ordine: come passati).
	for _, c := range chunks {
		wg.Add(1)
		go func(c chunk) {
			defer wg.Done()
			err := fetchChunkWithFailover(ctx, url, out, c, opts, func(n int) { addProgress(n) })
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("chunk %d: %w", c.idx, err))
				mu.Unlock()
			}
		}(c)
	}
	wg.Wait()
	close(stop)
	report()

	if len(errs) > 0 {
		return Progress{}, fmt.Errorf("%d errori; primo: %v", len(errs), errs[0])
	}
	final := Progress{Total: size, Downloaded: downloaded, Streams: len(chunks), ElapsedSec: time.Since(startTime).Seconds()}
	if final.ElapsedSec > 0 {
		final.Mbps = (float64(downloaded) * 8.0) / final.ElapsedSec / 1_000_000.0
	}
	return final, nil
}

// fetchChunkWithFailover scarica un chunk; se l'iface scelta fallisce,
// ritenta sulle altre interfacce disponibili.
func fetchChunkWithFailover(ctx context.Context, url string, out io.WriterAt, c chunk, opts Options, onBytes func(int)) error {
	order := []iface.Interface{c.ifc}
	for _, alt := range opts.Ifaces {
		if alt.Name != c.ifc.Name {
			order = append(order, alt)
		}
	}
	var lastErr error
	for _, ifc := range order {
		err := downloadChunkStreaming(ctx, url, out, c.start, c.end, ifc, opts, onBytes)
		if err == nil {
			return nil
		}
		lastErr = err
		// ricomincia il chunk da capo sul prossimo link (il range e' idempotente)
	}
	return lastErr
}

func probeSizeAndRanges(ctx context.Context, url, ua string, ifc iface.Interface) (int64, bool, error) {
	mkClient := func() *http.Client {
		d := &net.Dialer{Timeout: 4 * time.Second, Control: iface.BindControl(ifc.Index)}
		tr := &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true,
			TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 4 * time.Second}
		return &http.Client{Transport: tr, Timeout: 8 * time.Second}
	}
	// HEAD
	req, _ := http.NewRequestWithContext(ctx, "HEAD", url, nil)
	req.Header.Set("User-Agent", ua)
	if resp, err := mkClient().Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode < 400 && resp.ContentLength > 0 {
			return resp.ContentLength, resp.Header.Get("Accept-Ranges") == "bytes", nil
		}
	}
	// Fallback: Range bytes=0-0
	req2, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req2.Header.Set("User-Agent", ua)
	req2.Header.Set("Range", "bytes=0-0")
	resp2, err := mkClient().Do(req2)
	if err != nil {
		return 0, false, err
	}
	defer resp2.Body.Close()
	_, _ = io.Copy(io.Discard, resp2.Body)
	if resp2.StatusCode != http.StatusPartialContent {
		return 0, false, fmt.Errorf("status %d", resp2.StatusCode)
	}
	cr := resp2.Header.Get("Content-Range")
	if idx := strings.LastIndex(cr, "/"); idx >= 0 {
		var total int64
		if _, err := fmt.Sscanf(cr[idx+1:], "%d", &total); err == nil && total > 0 {
			return total, true, nil
		}
	}
	return 0, false, fmt.Errorf("Content-Range non parsabile: %q", cr)
}

func downloadChunkStreaming(ctx context.Context, url string, out io.WriterAt, start, end int64, ifc iface.Interface, opts Options, onBytes func(int)) error {
	d := &net.Dialer{Timeout: 6 * time.Second, Control: iface.BindControl(ifc.Index)}
	tr := &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true,
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 8 * time.Second}
	client := &http.Client{Transport: tr, Timeout: opts.Timeout}
	cctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", opts.UserAgent)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	buf := make([]byte, 256*1024)
	offset := start
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := out.WriteAt(buf[:n], offset); werr != nil {
				return werr
			}
			offset += int64(n)
			if onBytes != nil {
				onBytes(n)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return nil
}

func buildProportionalChunks(size int64, totalStreams int, ifaces []iface.Interface, bw map[string]float64) []chunk {
	weights := make([]float64, len(ifaces))
	totalW := 0.0
	for i, ifc := range ifaces {
		w := 0.0
		if bw != nil {
			w = bw[ifc.Name]
		}
		if w == 0 {
			w = 1.0
		}
		weights[i] = w
		totalW += w
	}
	if totalW <= 0 {
		for i := range weights {
			weights[i] = 1.0
		}
		totalW = float64(len(ifaces))
	}
	streamsPer := make([]int, len(ifaces))
	allocated := 0
	for i := range ifaces {
		s := int(float64(totalStreams)*weights[i]/totalW + 0.5)
		if s < 1 {
			s = 1
		}
		streamsPer[i] = s
		allocated += s
	}
	for allocated > totalStreams {
		mi := 0
		for i := 1; i < len(streamsPer); i++ {
			if streamsPer[i] > streamsPer[mi] {
				mi = i
			}
		}
		if streamsPer[mi] > 1 {
			streamsPer[mi]--
			allocated--
		} else {
			break
		}
	}
	for allocated < totalStreams {
		bi := 0
		br := weights[0] / float64(streamsPer[0])
		for i := 1; i < len(streamsPer); i++ {
			r := weights[i] / float64(streamsPer[i])
			if r > br {
				br = r
				bi = i
			}
		}
		streamsPer[bi]++
		allocated++
	}
	out := make([]chunk, 0, totalStreams)
	var cursor int64
	for i, ifc := range ifaces {
		var bytesForIface int64
		if i == len(ifaces)-1 {
			bytesForIface = size - cursor
		} else {
			bytesForIface = int64(float64(size) * weights[i] / totalW)
		}
		if streamsPer[i] <= 0 {
			cursor += bytesForIface
			continue
		}
		cs := bytesForIface / int64(streamsPer[i])
		for j := 0; j < streamsPer[i]; j++ {
			start := cursor + int64(j)*cs
			end := start + cs - 1
			if j == streamsPer[i]-1 {
				end = cursor + bytesForIface - 1
			}
			out = append(out, chunk{idx: len(out), start: start, end: end, ifc: ifc})
		}
		cursor += bytesForIface
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func PrepareOutputFile(path string, size int64) (*os.File, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	if size > 0 {
		if err := f.Truncate(size); err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, nil
}
