//go:build linux

package shell

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/gc"
	"github.com/bomtree/bomtree-system/internal/sandbox"
)

const initEnvKey = "BOMTREE_SHELL_INIT"
const initCfgKey = "BOMTREE_SHELL_CFG"

// LaunchConfig configures an isolated, distro-agnostic Bomtree shell or command execution.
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

	// Runtime-only streams (not serialized to init helper).
	Stdin  io.Reader `json:"-"`
	Stdout io.Writer `json:"-"`
	Stderr io.Writer `json:"-"`
}

// MaybeRunInit executes the shell namespace setup if re-exec'd with BOMTREE_SHELL_INIT=1.
// MUST be called at the start of main() / TestMain().
func MaybeRunInit() {
	if os.Getenv(initEnvKey) != "1" {
		return
	}
	cfgPath := os.Getenv(initCfgKey)
	if cfgPath == "" {
		fmt.Fprintln(os.Stderr, "bomtree-shell: missing config path")
		os.Exit(125)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bomtree-shell: read config: %v\n", err)
		os.Exit(125)
	}
	var cfg LaunchConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "bomtree-shell: parse config: %v\n", err)
		os.Exit(125)
	}
	code, err := runShellInit(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bomtree-shell: %v\n", err)
		if code == 0 {
			code = 125
		}
	}
	os.Exit(code)
}

// Launch registers an ephemeral active-mount GC root, enters an isolated user+mount
// namespace preserving the caller's real UID/GID and host network, pivots into a
// minimal tmpfs root with merged-/usr symlinks and sanitized /etc, and executes
// cfg.Command (or an interactive shell).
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

	// Register ephemeral GC root for the duration of the shell if StoreDir + RunDir are set.
	var mountRootFile string
	if cfg.StoreDir != "" && cfg.RunDir != "" && cfg.ClosureHash != "" {
		var err error
		mountRootFile, err = gc.RegisterActiveMount(cfg.StoreDir, cfg.RunDir, gc.RootRecord{
			Name:     "shell-" + cfg.ClosureHash,
			PID:      os.Getpid(),
			Closures: []string{cfg.ClosureHash},
		})
		if err != nil {
			return 125, fmt.Errorf("registering active mount GC root: %w", err)
		}
		defer func() { _ = gc.UnregisterActiveMount(mountRootFile) }()
	}

	tmpDir, err := os.MkdirTemp("", "bomtree-shell-*")
	if err != nil {
		return 125, err
	}
	defer os.RemoveAll(tmpDir)

	cfgPath := filepath.Join(tmpDir, "shell-cfg.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		return 125, err
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		return 125, err
	}

	cmd := exec.CommandContext(ctx, "/proc/self/exe")
	cmd.Env = []string{
		initEnvKey + "=1",
		initCfgKey + "=" + cfgPath,
	}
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

	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		if hint := sandbox.UsernsRestrictionHint(err); hint != "" {
			return 125, fmt.Errorf("%w\n%s", err, hint)
		}
		return 125, err
	}
	return 0, nil
}

func runShellInit(cfg LaunchConfig) (int, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return 125, fmt.Errorf("mount MS_PRIVATE /: %w", err)
	}

	stageDir, err := os.MkdirTemp("", "bomtree-root-*")
	if err != nil {
		return 125, err
	}
	newRoot := filepath.Join(stageDir, "root")
	if err := os.MkdirAll(newRoot, 0o755); err != nil {
		return 125, err
	}
	if err := unix.Mount("tmpfs", newRoot, "tmpfs", 0, "mode=0755"); err != nil {
		return 125, fmt.Errorf("mount tmpfs newRoot: %w", err)
	}

	// Mount /usr read-only (with optional host /usr underneath for foreign-distro dev mode).
	targetUsr := filepath.Join(newRoot, "usr")
	if err := os.MkdirAll(targetUsr, 0o755); err != nil {
		return 125, err
	}
	if cfg.AllowHostUsr {
		opts := fmt.Sprintf("lowerdir=%s:/usr", cfg.UsrDir)
		if err := unix.Mount("overlay", targetUsr, "overlay", unix.MS_RDONLY|unix.MS_NOSUID, opts); err != nil {
			return 125, fmt.Errorf("overlayfs mount /usr (%s): %w", opts, err)
		}
	} else {
		if err := bindMount(cfg.UsrDir, targetUsr, true, true); err != nil {
			return 125, fmt.Errorf("bind /usr: %w", err)
		}
	}

	// Distro-agnostic merged-/usr symlinks (works even on non-merged or musl hosts).
	for _, sym := range []struct{ link, target string }{
		{"bin", "usr/bin"},
		{"sbin", "usr/sbin"},
		{"lib", "usr/lib"},
		{"lib64", "usr/lib64"},
	} {
		if err := os.Symlink(sym.target, filepath.Join(newRoot, sym.link)); err != nil {
			return 125, fmt.Errorf("symlink /%s: %w", sym.link, err)
		}
	}

	// Mount /proc, /dev (recursive for TTY/pts), and /tmp (RW).
	if err := bindMount("/proc", filepath.Join(newRoot, "proc"), false, true); err != nil {
		return 125, fmt.Errorf("bind /proc: %w", err)
	}
	if err := bindMount("/dev", filepath.Join(newRoot, "dev"), false, true); err != nil {
		return 125, fmt.Errorf("bind /dev: %w", err)
	}
	if err := bindMount("/tmp", filepath.Join(newRoot, "tmp"), false, true); err != nil {
		return 125, fmt.Errorf("bind /tmp: %w", err)
	}

	// Mount $HOME and $PWD (RW), skipping / and system dirs so we never clobber newRoot.
	if cfg.HomeDir != "" && filepath.Clean(cfg.HomeDir) != "/" {
		if info, err := os.Stat(cfg.HomeDir); err == nil && info.IsDir() {
			if err := bindMount(cfg.HomeDir, filepath.Join(newRoot, strings.TrimPrefix(filepath.Clean(cfg.HomeDir), "/")), false, true); err != nil {
				return 125, fmt.Errorf("bind HOME: %w", err)
			}
		}
	}
	if shouldBindWorkDir(cfg.WorkDir, cfg.HomeDir) {
		cleanWD := filepath.Clean(cfg.WorkDir)
		if info, err := os.Stat(cleanWD); err == nil && info.IsDir() {
			if err := bindMount(cleanWD, filepath.Join(newRoot, strings.TrimPrefix(cleanWD, "/")), false, true); err != nil {
				return 125, fmt.Errorf("bind PWD: %w", err)
			}
		}
	}

	// Foreign-distro /etc hygiene (Section 6.3):
	//   - Pass through resolv.conf, hosts, passwd, group, localtime (RO)
	//   - Mask host /etc/ld.so.cache and /etc/ld.so.conf.d with empty replacements
	//   - Prefer closure's ca-certificates bundle over host's
	etcDir := filepath.Join(newRoot, "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		return 125, err
	}
	for _, f := range []string{"resolv.conf", "hosts", "passwd", "group", "localtime"} {
		src := filepath.Join("/etc", f)
		if info, err := os.Stat(src); err == nil && info.Mode().IsRegular() {
			dst := filepath.Join(etcDir, f)
			if err := copyFileSimple(src, dst, 0o444); err != nil {
				return 125, err
			}
		}
	}
	// Empty masked ld.so.cache & ld.so.conf.d.
	if err := os.WriteFile(filepath.Join(etcDir, "ld.so.cache"), nil, 0o444); err != nil {
		return 125, err
	}
	if err := os.MkdirAll(filepath.Join(etcDir, "ld.so.conf.d"), 0o755); err != nil {
		return 125, err
	}

	// CA certificates: prefer closure's /usr/share/factory/etc/ssl/certs/ca-certificates.crt.
	sslDir := filepath.Join(etcDir, "ssl", "certs")
	if err := os.MkdirAll(sslDir, 0o755); err != nil {
		return 125, err
	}
	closureCA := filepath.Join(targetUsr, "share", "factory", "etc", "ssl", "certs", "ca-certificates.crt")
	hostCA := "/etc/ssl/certs/ca-certificates.crt"
	if info, err := os.Stat(closureCA); err == nil && info.Mode().IsRegular() {
		_ = copyFileSimple(closureCA, filepath.Join(sslDir, "ca-certificates.crt"), 0o444)
	} else if info, err := os.Stat(hostCA); err == nil && info.Mode().IsRegular() {
		_ = copyFileSimple(hostCA, filepath.Join(sslDir, "ca-certificates.crt"), 0o444)
	}

	// pivot_root into minimal tmpfs rootfs and detach host root.
	oldRoot := filepath.Join(newRoot, ".oldroot")
	if err := os.MkdirAll(oldRoot, 0o700); err != nil {
		return 125, err
	}
	if err := unix.PivotRoot(newRoot, oldRoot); err != nil {
		return 125, fmt.Errorf("pivot_root: %w", err)
	}
	chdirTarget := cfg.WorkDir
	if chdirTarget == "" {
		chdirTarget = "/"
	}
	if err := os.Chdir(chdirTarget); err != nil {
		_ = os.Chdir("/")
	}
	if err := unix.Unmount("/.oldroot", unix.MNT_DETACH); err != nil {
		return 125, fmt.Errorf("unmount /.oldroot: %w", err)
	}
	_ = os.Remove("/.oldroot")

	// Determine command to execute.
	argv := cfg.Command
	if len(argv) == 0 {
		if _, err := os.Stat("/bin/bash"); err == nil {
			argv = []string{"/bin/bash"}
		} else {
			argv = []string{"/bin/sh"}
		}
	}

	env := buildShellEnv(cfg)
	// Ensure exec.LookPath searches the shell's configured PATH instead of the stripped re-exec env.
	for _, kv := range env {
		if after, ok := strings.CutPrefix(kv, "PATH="); ok {
			_ = os.Setenv("PATH", after)
			break
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 127, err
	}
	return 0, nil
}

// DefaultUserToolsPath returns ~/.config/bomtree/shell.bt.
func DefaultUserToolsPath() string {
	if cfgDir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(cfgDir, "bomtree", "shell.bt")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "bomtree", "shell.bt")
	}
	return ""
}

// LoadUserTools evaluates a personal user-tools overlay Starlark file (e.g. ~/.config/bomtree/shell.bt).
func LoadUserTools(path string) (*eval.WorkspaceConfig, error) {
	if path == "" {
		path = DefaultUserToolsPath()
	}
	return eval.EvalWorkspace(path)
}

func bindMount(src, dst string, readOnly, recursive bool) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	flags := uintptr(unix.MS_BIND)
	if recursive {
		flags |= unix.MS_REC
	}
	if err := unix.Mount(src, dst, "", flags, ""); err != nil {
		return err
	}
	if readOnly {
		remount := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID)
		if recursive {
			remount |= unix.MS_REC
		}
		if err := unix.Mount("", dst, "", remount, ""); err != nil {
			// Ignore EINVAL on nested read-only bind mounts in unprivileged userns when already covered.
			if err != unix.EPERM && err != unix.EINVAL {
				return err
			}
		}
	}
	return nil
}

func buildShellEnv(cfg LaunchConfig) []string {
	merged := map[string]string{
		"PATH":            "/usr/bin:/bin",
		"BOMTREE_SHELL":   "1",
		"BOMTREE_CLOSURE": cfg.ClosureHash,
		"SSL_CERT_FILE":   "/etc/ssl/certs/ca-certificates.crt",
	}
	if cfg.HomeDir != "" {
		merged["HOME"] = cfg.HomeDir
	}
	if cfg.User != "" {
		merged["USER"] = cfg.User
	}
	if cfg.Term != "" {
		merged["TERM"] = cfg.Term
	}
	for k, v := range cfg.Env {
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func isUnder(p, base string) bool {
	if base == "" {
		return false
	}
	rel, err := filepath.Rel(base, p)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && rel != "..")
}

func shouldBindWorkDir(workDir, homeDir string) bool {
	if workDir == "" {
		return false
	}
	cleanWD := filepath.Clean(workDir)
	if cleanWD == "/" || cleanWD == "." {
		return false
	}
	if homeDir != "" {
		cleanHome := filepath.Clean(homeDir)
		if cleanHome != "/" && isUnder(cleanWD, cleanHome) {
			return false
		}
	}
	for _, sys := range []string{"/tmp", "/proc", "/sys", "/dev", "/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64"} {
		if isUnder(cleanWD, sys) {
			return false
		}
	}
	return true
}

func copyFileSimple(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, mode)
}
