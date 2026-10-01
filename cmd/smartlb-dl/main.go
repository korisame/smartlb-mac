// smartlb-dl: downloader parallelo. Spezza un URL in range concorrenti, uno
// per interfaccia (in proporzione alla banda), con failover per-chunk.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/iface"
	"github.com/shaun/smartlb-mac/internal/multidown"
)

type ifaceStatus struct {
	Name         string  `json:"name"`
	HardwarePort string  `json:"hardware_port"`
	Index        int     `json:"index"`
	BwMbps       float64 `json:"bw_mbps"`
}
type statusResp struct {
	Ifaces []ifaceStatus `json:"ifaces"`
}

func main() {
	streams := flag.Int("streams", 0, "stream paralleli (0=auto)")
	out := flag.String("o", "", "file output (default: dal nome URL)")
	statusURL := flag.String("status", "http://127.0.0.1:8473/status", "endpoint smartlbd per enumerare iface+banda")
	timeout := flag.Duration("timeout", 5*time.Minute, "timeout per chunk")
	flag.Parse()
	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "uso: smartlb-dl [opts] <URL>")
		flag.PrintDefaults()
		os.Exit(2)
	}
	url := flag.Arg(0)
	outPath := *out
	if outPath == "" {
		outPath = filepath.Base(strings.SplitN(url, "?", 2)[0])
		if outPath == "" || outPath == "/" {
			outPath = "download.bin"
		}
	}

	ifaces, bwMap := fetchIfaces(*statusURL)
	if len(ifaces) == 0 {
		d, err := iface.Discover()
		if err != nil || len(d) == 0 {
			fmt.Fprintln(os.Stderr, "nessuna interfaccia disponibile")
			os.Exit(1)
		}
		ifaces = d
	}

	fmt.Printf("URL:    %s\nOutput: %s\nIface:  ", url, outPath)
	for i, ifc := range ifaces {
		if i > 0 {
			fmt.Print(", ")
		}
		p := ifc.HardwarePort
		if p == "" {
			p = ifc.Name
		}
		fmt.Print(p)
	}
	fmt.Println()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sigs; cancel() }()

	size, _ := headSize(ctx, url)
	f, err := multidown.PrepareOutputFile(outPath, size)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create:", err)
		os.Exit(1)
	}
	defer f.Close()

	lastLen := 0
	final, err := multidown.Download(ctx, url, f, multidown.Options{
		Streams: *streams, Timeout: *timeout, Ifaces: ifaces, IfaceBandwidthMbps: bwMap,
	}, func(p multidown.Progress) {
		pct := 0.0
		if p.Total > 0 {
			pct = 100.0 * float64(p.Downloaded) / float64(p.Total)
		}
		line := fmt.Sprintf("\r%6.1f%%  %s / %s  %6.1f Mbps  %d stream  ",
			pct, human(p.Downloaded), human(p.Total), p.Mbps, p.Streams)
		if len(line) < lastLen {
			line += strings.Repeat(" ", lastLen-len(line))
		}
		lastLen = len(line)
		fmt.Print(line)
	})
	fmt.Println()
	if err != nil {
		fmt.Fprintln(os.Stderr, "download fallito:", err)
		os.Exit(1)
	}
	fmt.Printf("OK  %s in %.2fs  media %.1f Mbps\n", human(final.Downloaded), final.ElapsedSec, final.Mbps)
}

func headSize(ctx context.Context, url string) (int64, error) {
	req, _ := http.NewRequestWithContext(ctx, "HEAD", url, nil)
	req.Header.Set("User-Agent", "smartlb-dl/probe")
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.ContentLength, nil
}

func fetchIfaces(statusURL string) ([]iface.Interface, map[string]float64) {
	resp, err := (&http.Client{Timeout: time.Second}).Get(statusURL)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	var st statusResp
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, nil
	}
	ifs := make([]iface.Interface, 0, len(st.Ifaces))
	bw := map[string]float64{}
	for _, s := range st.Ifaces {
		ifs = append(ifs, iface.Interface{Name: s.Name, Index: s.Index, HardwarePort: s.HardwarePort})
		if s.BwMbps > 0 {
			bw[s.Name] = s.BwMbps
		}
	}
	return ifs, bw
}

func human(b int64) string {
	const u = 1024.0
	switch {
	case b < int64(u):
		return fmt.Sprintf("%dB", b)
	case b < int64(u*u):
		return fmt.Sprintf("%.1fKB", float64(b)/u)
	case b < int64(u*u*u):
		return fmt.Sprintf("%.1fMB", float64(b)/(u*u))
	default:
		return fmt.Sprintf("%.2fGB", float64(b)/(u*u*u))
	}
}
