//go:build linux

package daemon

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/bomtree/bomtree-system/internal/gc"
)

// Client talks to bomtreed over a Unix domain socket.
type Client struct {
	SocketPath string
}

// NewClient constructs a Client for socketPath.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	return &Client{SocketPath: socketPath}
}

// Available reports whether a bomtreed socket exists and is reachable.
func Available(socketPath string) bool {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	if _, err := os.Stat(socketPath); err != nil {
		return false
	}
	c := NewClient(socketPath)
	_, err := c.Ping()
	return err == nil
}

func (c *Client) call(req Request) (*Response, error) {
	conn, err := net.DialTimeout("unix", c.SocketPath, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if _, err := conn.Write(data); err != nil {
		return nil, err
	}

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("bomtreed closed connection without responding")
	}
	var resp Response
	if err := json.Unmarshal(sc.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("invalid daemon response: %w", err)
	}
	if !resp.OK {
		return &resp, fmt.Errorf("bomtreed: %s", resp.Error)
	}
	return &resp, nil
}

// Ping checks daemon liveness and kernel EROFS support.
func (c *Client) Ping() (*Response, error) {
	return c.call(Request{Action: "ping"})
}

// PrepareMount requests bomtreed to mount (or prepare fallback for) closureHash
// and register an active-mount GC root tied to the caller's PID.
func (c *Client) PrepareMount(closureHash string) (*Response, error) {
	return c.call(Request{
		Action:      "prepare_mount",
		ClosureHash: closureHash,
	})
}

// ReleaseMount releases a previously prepared mount and removes its GC root.
func (c *Client) ReleaseMount(mountID string) error {
	_, err := c.call(Request{
		Action:  "release_mount",
		MountID: mountID,
	})
	return err
}

// GC triggers mark-and-sweep garbage collection inside bomtreed.
func (c *Client) GC(grace time.Duration, dryRun bool) (*gc.Report, error) {
	resp, err := c.call(Request{
		Action:       "gc",
		GraceSeconds: int64(grace / time.Second),
		DryRun:       dryRun,
	})
	if err != nil {
		return nil, err
	}
	return resp.GCReport, nil
}
