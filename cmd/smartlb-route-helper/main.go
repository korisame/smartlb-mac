// smartlb-route-helper exposes only expiring physical interface rank assertions.
// Its root-owned binary runs as a LaunchDaemon. A socket in /var/run is writable
// only by the configured user's UID; no shell, file paths or preferences are accepted.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shaun/smartlb-mac/internal/routeassert"
)

func main() {
	uid := flag.Int("uid", -1, "only UID allowed to request interface ranks")
	flag.Parse()
	if os.Geteuid() != 0 || *uid < 501 {
		log.Fatal("requires root and a regular user UID")
	}
	if err := serve(*uid); err != nil {
		log.Fatal(err)
	}
}
func serve(uid int) error {
	path := routeassert.SocketPath(uid)
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing non-socket path")
		}
		if conn, err := net.DialTimeout("unix", path, 200*time.Millisecond); err == nil {
			conn.Close()
			return fmt.Errorf("helper already active")
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// Start inaccessible, then assign exactly this user. /var/run stays root-owned.
	old := syscall.Umask(0077)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer os.Remove(path)
	if err = os.Chown(path, uid, -1); err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	lease := routeassert.New(routeassert.NativeOpen)
	defer lease.Close()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(stop)
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		if err = lease.Expire(time.Now()); err != nil {
			log.Printf("lease cleanup: %v", err)
		}
		listener.SetDeadline(time.Now().Add(250 * time.Millisecond))
		conn, e := listener.AcceptUnix()
		if e != nil {
			if n, ok := e.(net.Error); ok && n.Timeout() {
				continue
			}
			return e
		}
		handle(conn, lease)
	}
}
func handle(conn *net.UnixConn, lease *routeassert.Lease) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	// A single newline-delimited, bounded request. Decode unknown fields strictly.
	data, err := readLine(conn)
	var p routeassert.Plan
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		err = decoder.Decode(&p)
		if err == nil {
			var tail any
			if e := decoder.Decode(&tail); e != io.EOF {
				err = fmt.Errorf("unexpected request suffix")
			}
		}
	}
	if err == nil {
		err = lease.Renew(p, time.Now())
	}
	response := routeassert.Response{OK: err == nil}
	if err != nil {
		response.Error = err.Error()
	}
	json.NewEncoder(conn).Encode(response)
}
func readLine(r io.Reader) ([]byte, error) {
	var out []byte
	one := make([]byte, 1)
	for len(out) < 4096 {
		if _, err := io.ReadFull(r, one); err != nil {
			return nil, err
		}
		if one[0] == '\n' {
			return out, nil
		}
		out = append(out, one[0])
	}
	return nil, fmt.Errorf("request too large")
}
