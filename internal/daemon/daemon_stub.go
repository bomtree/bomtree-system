//go:build !linux

package daemon

import (
	"errors"
	"time"

	"github.com/bomtree/bomtree-system/internal/gc"
)

const (
	ProtocolVersion   = "1"
	DefaultSocketPath = "/run/bomtree/bomtreed.sock"
	DefaultRunDir     = "/run/bomtree"
	DefaultStoreDir   = "/bomtree"
)

// ErrDaemonUnsupported indicates bomtreed is only available on Linux.
var ErrDaemonUnsupported = errors.New("bomtreed daemon is only supported on Linux")

// Request is a single JSON-line RPC request sent from bomtree to bomtreed.
type Request struct {
	Action       string `json:"action"`
	ClosureHash  string `json:"closure_hash,omitempty"`
	MountID      string `json:"mount_id,omitempty"`
	DryRun       bool   `json:"dry_run,omitempty"`
	GraceSeconds int64  `json:"grace_seconds,omitempty"`
}

// Response is a single JSON-line RPC response returned by bomtreed.
type Response struct {
	OK           bool       `json:"ok"`
	Error        string     `json:"error,omitempty"`
	Version      string     `json:"version,omitempty"`
	StoreDir     string     `json:"store_dir,omitempty"`
	MountID      string     `json:"mount_id,omitempty"`
	UsrMountPath string     `json:"usr_mount_path,omitempty"`
	KernelEROFS  bool       `json:"kernel_erofs,omitempty"`
	GCReport     *gc.Report `json:"gc_report,omitempty"`
}

// Client is a stub on non-Linux platforms where bomtreed is unsupported.
type Client struct {
	SocketPath string
}

// NewClient constructs a stub Client.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	return &Client{SocketPath: socketPath}
}

// Available always returns false on non-Linux platforms.
func Available(string) bool { return false }

func (c *Client) Ping() (*Response, error)                 { return nil, ErrDaemonUnsupported }
func (c *Client) PrepareMount(string) (*Response, error)   { return nil, ErrDaemonUnsupported }
func (c *Client) ReleaseMount(string) error                { return ErrDaemonUnsupported }
func (c *Client) GC(time.Duration, bool) (*gc.Report, error) { return nil, ErrDaemonUnsupported }
