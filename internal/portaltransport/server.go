// Package portaltransport provides an isolated, fail-closed captive portal transport.
package portaltransport

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type Endpoint struct {
	Address  string `json:"address"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type Server struct {
	Endpoint    Endpoint
	Dial        func(context.Context, string, uint16) (net.Conn, error)
	IdleTimeout time.Duration
}

func New(dial func(context.Context, string, uint16) (net.Conn, error)) (*Server, error) {
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Server{Endpoint: Endpoint{Username: hex.EncodeToString(b[:16]), Password: hex.EncodeToString(b[16:])}, Dial: dial, IdleTimeout: 60 * time.Second}, nil
}

// Serve owns all accepted connections and closes them before returning.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	go func() { <-ctx.Done(); ln.Close() }()
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			stopped := ctx.Err() != nil
			cancel()
			if stopped {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			done := make(chan struct{})
			defer close(done)
			go func() {
				select {
				case <-ctx.Done():
					c.Close()
				case <-done:
				}
			}()
			s.handle(ctx, c)
		}()
	}
}

func (s *Server) authenticate(c net.Conn) error {
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return err
	}
	if h[0] != 5 || h[1] == 0 {
		return errors.New("invalid greeting")
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	ok := false
	for _, m := range methods {
		if m == 2 {
			ok = true
		}
	}
	if !ok {
		c.Write([]byte{5, 255})
		return errors.New("authentication required")
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return err
	}
	if h[0] != 1 || h[1] == 0 {
		return errors.New("invalid authentication")
	}
	u := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, u); err != nil {
		return err
	}
	var n [1]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return err
	}
	p := make([]byte, int(n[0]))
	if _, err := io.ReadFull(c, p); err != nil {
		return err
	}
	valid := subtle.ConstantTimeCompare(u, []byte(s.Endpoint.Username)) & subtle.ConstantTimeCompare(p, []byte(s.Endpoint.Password))
	if valid != 1 {
		c.Write([]byte{1, 1})
		return errors.New("authentication failed")
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

func readRequest(c io.Reader) (string, uint16, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return "", 0, err
	}
	if h[0] != 5 || h[1] != 1 || h[2] != 0 {
		return "", 0, errors.New("invalid request")
	}
	var host string
	switch h[3] {
	case 1, 4:
		n := 4
		if h[3] == 4 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", 0, err
		}
		if n[0] == 0 {
			return "", 0, errors.New("empty host")
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	default:
		return "", 0, errors.New("invalid address")
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(p[:])
	if port != 80 && port != 443 {
		return "", 0, errors.New("port prohibited")
	}
	return host, port, nil
}

func reply(c net.Conn, status byte) { c.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0}) }

func (s *Server) handle(ctx context.Context, c net.Conn) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if s.authenticate(c) != nil {
		return
	}
	host, port, err := readRequest(c)
	if err != nil {
		reply(c, 2)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	up, err := s.Dial(dctx, host, port)
	cancel()
	if err != nil {
		reply(c, 4)
		return
	}
	defer up.Close()
	reply(c, 0)
	c.SetDeadline(time.Time{})
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			up.Close()
		case <-done:
		}
	}()
	finished := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			src.SetReadDeadline(time.Now().Add(s.IdleTimeout))
			n, e := src.Read(buf)
			if n > 0 {
				dst.SetWriteDeadline(time.Now().Add(s.IdleTimeout))
				if _, w := dst.Write(buf[:n]); w != nil {
					break
				}
			}
			if e != nil {
				break
			}
		}
		finished <- struct{}{}
	}
	go copyOne(up, c)
	go copyOne(c, up)
	<-finished
	c.Close()
	up.Close()
	<-finished
}

func address(host string, port uint16) string { return net.JoinHostPort(host, strconv.Itoa(int(port))) }
