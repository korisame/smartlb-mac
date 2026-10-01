package obs

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestEventIsGreppableAndQuotesOnlyWhenNeeded(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "socks")
	l.Event("connect", F("dst", "www.google.com:443"), F("iface", "en0"),
		F("port", "iPhone USB"), F("dur", 142*time.Millisecond))
	line := buf.String()
	for _, want := range []string{"socks ev=connect", "dst=www.google.com:443", "iface=en0", `port="iPhone USB"`, "dur=142ms"} {
		if !strings.Contains(line, want) {
			t.Fatalf("manca %q nella riga: %s", want, line)
		}
	}
	if !strings.HasSuffix(line, "\n") {
		t.Fatal("evento senza fine riga")
	}
}

func TestEventTimestampCarriesTheOffset(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, "socks").Event("ping")
	ts := strings.Fields(buf.String())[0]
	if _, err := time.Parse("2006-01-02T15:04:05.000Z07:00", ts); err != nil {
		t.Fatalf("timestamp non ISO con offset: %q (%v)", ts, err)
	}
}

// La classificazione e' cio' che permette di contare i guasti per causa. Il
// caso del 2026-08-06 era tutto dns_nxdomain con la rete perfettamente viva.
func TestClassSeparatesDNSFromNetworkFailures(t *testing.T) {
	cases := map[string]error{
		"dns_nxdomain": &net.DNSError{Err: "no such host", IsNotFound: true},
		"dns_timeout":  &net.DNSError{Err: "timeout", IsTimeout: true},
		"dns_sinkhole": errors.New("DNS sinkhole for beacons.example"),
		"tcp_refused":  syscall.ECONNREFUSED,
		"net_unreach":  syscall.ENETUNREACH,
		"host_unreach": syscall.EHOSTUNREACH,
		"deadline":     errors.New("context deadline exceeded"),
		"tcp_timeout":  errors.New("dial tcp 1.2.3.4:443: i/o timeout"),
		"ok":           nil,
		"other":        errors.New("qualcosa di nuovo"),
	}
	for want, err := range cases {
		if got := Class(err); got != want {
			t.Fatalf("Class(%v) = %s, atteso %s", err, got, want)
		}
	}
}

func TestCountersSummariseTheWindowAndReset(t *testing.T) {
	c := NewCounters()
	if _, active := c.Drain(); active {
		t.Fatal("finestra appena nata dichiarata attiva")
	}
	c.Conn("en0")
	c.Conn("en0")
	c.Conn("en7")
	c.Fail("dns_nxdomain")
	c.Blocked("dns_sinkhole")
	c.Blocked("dns_sinkhole")
	c.Failover()
	c.DNSFallback()

	fields, active := c.Drain()
	if !active {
		t.Fatal("finestra con traffico dichiarata vuota")
	}
	var buf bytes.Buffer
	New(&buf, "socks").Event("stats", fields...)
	line := buf.String()
	for _, want := range []string{"conns=3", "fails=1", "blocked=2", "failover=1", "dns_fallback=1",
		"by_iface=en0:2,en7:1", "by_class=dns_nxdomain:1", "by_block=dns_sinkhole:2"} {
		if !strings.Contains(line, want) {
			t.Fatalf("manca %q in: %s", want, line)
		}
	}
	if _, stillActive := c.Drain(); stillActive {
		t.Fatal("la finestra non e' ripartita da zero dopo Drain")
	}
}

// I blocchi voluti dell'ad blocking non devono gonfiare i guasti.
func TestBlockedIsNotCountedAsFailure(t *testing.T) {
	c := NewCounters()
	c.Blocked("dns_sinkhole")
	fields, _ := c.Drain()
	var buf bytes.Buffer
	New(&buf, "socks").Event("stats", fields...)
	if line := buf.String(); !strings.Contains(line, "fails=0") || !strings.Contains(line, "blocked=1") {
		t.Fatalf("blocchi e guasti mescolati: %s", line)
	}
}
