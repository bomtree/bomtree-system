//go:build darwin

package shell

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/bomtree/bomtree-system/internal/eval"
)

// LaunchConfig configures a native Bomtree shell or command execution.
type LaunchConfig struct {
	StoreDir     string            `json:"store_dir"`
	RunDir       string            `json:"run_dir,omitempty"`
	ClosureHash  string            `json:"closure_hash"`
	UsrDir       string            `json:"usr_dir"`
	AllowHostUsr bool              `json:"allow_host_usr,omitempty"`
	Command      []string          `json:"command,omitempty"`
	WorkDir      string            `json:"work_dir,omitempty"`
	HomeDir      string            `json:"home_dir,omitempty"`
	User         string            `json:"user,omitempty"`
	Term         string            `json:"term,omitempty"`
	Env          map[string]string `json:"env,omitempty"`

	Stdin  io.Reader `json:"-"`
	Stdout io.Writer `json:"-"`
	Stderr io.Writer `json:"-"`
}

// MaybeRunInit is a no-op on macOS (no Linux namespace re-exec helper).
func MaybeRunInit() {}

// Launch is not yet implemented on macOS (Phase 3 will add native Darwin shell execution).
func Launch(_ context.Context, _ LaunchConfig) (int, error) {
	return 125, fmt.Errorf("bomtree shell: native macOS shell execution is not implemented yet (Phase 3)")
}

// DefaultUserToolsPath returns the XDG path ~/.config/bomtree/shell.bt on macOS.
func DefaultUserToolsPath() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "bomtree", "shell.bt")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "bomtree", "shell.bt")
	}
	return ""
}

// LoadUserTools evaluates a personal user-tools overlay Starlark file (~/.config/bomtree/shell.bt).
func LoadUserTools(path string) (*eval.WorkspaceConfig, error) {
	if path == "" {
		path = DefaultUserToolsPath()
	}
	return eval.EvalWorkspace(path)
}
