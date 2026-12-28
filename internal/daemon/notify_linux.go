//go:build linux

package daemon

import (
	"net"
	"os"
	"strings"
)

// NotifySystemd sends a state notification datagram (e.g. "READY=1", "STOPPING=1")
// to the socket referenced by $NOTIFY_SOCKET. It is a no-op when NOTIFY_SOCKET is unset.
func NotifySystemd(state string) error {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return nil
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	addr := &net.UnixAddr{Name: sock, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
