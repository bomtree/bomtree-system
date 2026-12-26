//go:build darwin

package shell

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/gc"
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

// Launch registers an ephemeral active-mount GC root and executes cfg.Command
// (or the caller's shell, falling back to /bin/zsh) with a minimal system PATH
// prefixed by the materialized closure's bin directory (hiding /opt/homebrew),
// while preserving the caller's real HOME and working directory.
func Launch(ctx context.Context, cfg LaunchConfig) (int, error) {
	if cfg.UsrDir == "" {
		return 125, fmt.Errorf("shell: UsrDir is required")
	}
	if cfg.HomeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			cfg.HomeDir = h
		}
	}
	if cfg.WorkDir == "" {
		if wd, err := os.Getwd(); err == nil {
			cfg.WorkDir = wd
		}
	}
	if cfg.User == "" {
		cfg.User = os.Getenv("USER")
	}
	if cfg.Term == "" {
		cfg.Term = os.Getenv("TERM")
	}

	if cfg.StoreDir != "" && cfg.RunDir != "" && cfg.ClosureHash != "" {
		mountRootFile, err := gc.RegisterActiveMount(cfg.StoreDir, cfg.RunDir, gc.RootRecord{
			Name:     "shell-" + cfg.ClosureHash,
			PID:      os.Getpid(),
			Closures: []string{cfg.ClosureHash},
		})
		if err != nil {
			return 125, fmt.Errorf("registering active mount GC root: %w", err)
		}
		defer func() { _ = gc.UnregisterActiveMount(mountRootFile) }()
	}

	argv := resolveDarwinShellCommand(cfg, os.Getenv("SHELL"))
	if len(argv) == 0 || argv[0] == "" {
		return 125, fmt.Errorf("shell: empty command")
	}

	caCert := findClosureCACert(cfg.UsrDir)
	env := buildDarwinShellEnv(cfg, caCert)

	// Resolve bare command names against the shell's own PATH (not the caller's /opt/homebrew PATH).
	exe := argv[0]
	if !filepath.IsAbs(exe) && !containsSlash(exe) {
		closureBin := filepath.Join(cfg.UsrDir, "bin")
		for _, dir := range []string{closureBin, "/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
			cand := filepath.Join(dir, exe)
			if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
				exe = cand
				break
			}
		}
	}

	cmd := exec.CommandContext(ctx, exe, argv[1:]...)
	cmd.Dir = cfg.WorkDir
	cmd.Env = env
	cmd.Stdin = cfg.Stdin
	if cmd.Stdin == nil {
		cmd.Stdin = os.Stdin
	}
	cmd.Stdout = cfg.Stdout
	if cmd.Stdout == nil {
		cmd.Stdout = os.Stdout
	}
	cmd.Stderr = cfg.Stderr
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 125, err
	}
	return 0, nil
}

func containsSlash(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return true
		}
	}
	return false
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
