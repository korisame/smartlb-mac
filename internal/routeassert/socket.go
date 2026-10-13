package routeassert

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"
)

func SocketPath(uid int) string { return fmt.Sprintf("/var/run/com.shaun.smartlb-route-%d.sock", uid) }
func Client(p Plan) error {
	conn, err := net.DialTimeout("unix", SocketPath(os.Getuid()), 500*time.Millisecond)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if err = json.NewEncoder(conn).Encode(p); err != nil {
		return err
	}
	var response Response
	if err = json.NewDecoder(conn).Decode(&response); err != nil {
		return err
	}
	if !response.OK {
		return fmt.Errorf("rank helper: %s", response.Error)
	}
	return nil
}
