// Package classify maps a local TCP source port to the owning process name,
// so the policy engine can apply per-app rules. It keeps a background
// snapshot of all local TCP sockets refreshed every couple seconds, and does
// a targeted lookup on miss so brand-new flows are still classified.
package classify

import (
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Classifier struct {
	mu       sync.RWMutex
	byPort   map[int]string
	selfName string
}

func New(selfName string) *Classifier {
	return &Classifier{byPort: map[int]string{}, selfName: strings.ToLower(selfName)}
}

func (c *Classifier) Start(refresh time.Duration) {
	if refresh <= 0 {
		refresh = 2 * time.Second
	}
	go func() {
		t := time.NewTicker(refresh)
		defer t.Stop()
		c.snapshot()
		for range t.C {
			c.snapshot()
		}
	}()
}

// Process returns the process name owning the given local TCP port.
func (c *Classifier) Process(localPort int) string {
	c.mu.RLock()
	v := c.byPort[localPort]
	c.mu.RUnlock()
	if v != "" {
		return v
	}
	if name := c.lookupPort(localPort); name != "" {
		c.mu.Lock()
		c.byPort[localPort] = name
		c.mu.Unlock()
		return name
	}
	return ""
}

func (c *Classifier) snapshot() {
	out, err := exec.Command("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED").Output()
	if err != nil {
		return
	}
	m := map[int]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if cmd, port := parseLine(line, c.selfName); port > 0 {
			m[port] = cmd
		}
	}
	if len(m) > 0 {
		c.mu.Lock()
		c.byPort = m
		c.mu.Unlock()
	}
}

func (c *Classifier) lookupPort(port int) string {
	out, err := exec.Command("/usr/sbin/lsof", "-nP", "-iTCP:"+strconv.Itoa(port)).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if cmd, p := parseLine(line, c.selfName); p == port {
			return cmd
		}
	}
	return ""
}

// parseLine extracts (process, localPort) from an lsof -iTCP line. It finds
// the address field (the one containing "->", i.e. an ESTABLISHED local->remote
// pair) rather than assuming a fixed column, because lsof appends a trailing
// "(ESTABLISHED)" state field.
func parseLine(line, self string) (string, int) {
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return "", 0
	}
	cmd := strings.ToLower(fields[0])
	if cmd == self || cmd == "smartlbd" || cmd == "command" {
		return "", 0
	}
	addr := ""
	for _, f := range fields {
		if strings.Contains(f, "->") {
			addr = f
			break
		}
	}
	if addr == "" {
		return "", 0
	}
	local := addr[:strings.Index(addr, "->")]
	j := strings.LastIndex(local, ":")
	if j < 0 {
		return "", 0
	}
	p, err := strconv.Atoi(local[j+1:])
	if err != nil || p <= 0 {
		return "", 0
	}
	return cmd, p
}
