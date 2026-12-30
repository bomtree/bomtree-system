//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	initEnvKey   = "BOMTREE_SANDBOX_INIT"
	initCfgKey   = "BOMTREE_SANDBOX_CFG"
	buildHostStr = "bomtree-build"
)

// Config configures a Phase 2 hermetic build sandbox invocation.
type Config struct {
	WorkDir        string            `json:"work_dir"`
	UsrDir         string            `json:"usr_dir,omitempty"`
	WrappersUsrDir string            `json:"wrappers_usr_dir,omitempty"` // contains lib/bomtree-wrappers/bin/*
	AllowHostUsr   bool              `json:"allow_host_usr,omitempty"`
	SrcMainDir     string            `json:"src_main_dir,omitempty"`
	ExtraSrcs      map[string]string `json:"extra_srcs,omitempty"` // "<name>" -> host dir
	SrcDeps        map[string]string `json:"src_deps,omitempty"`   // "<name>@<ver>" -> host dir
	BridgesDir     string            `json:"bridges_dir,omitempty"`
	OutDir         string            `json:"out_dir"`
	BuildCmd       string            `json:"build_cmd"`
	Env            map[string]string `json:"env,omitempty"`
	Package        string            `json:"package,omitempty"`
	Version        string            `json:"version,omitempty"`
	DisableSeccomp bool              `json:"disable_seccomp,omitempty"`
}

// Result holds captured output from a sandboxed Phase 2 build.
type Result struct {
	Stdout string
	Stderr string
}

// MaybeRunInit checks whether the current process was re-executed as the sandbox
// init helper. It MUST be called at the very start of main() / TestMain().
func MaybeRunInit() {
	if os.Getenv(initEnvKey) != "1" {
		return
	}
	cfgPath := os.Getenv(initCfgKey)
	if cfgPath == "" {
		fmt.Fprintln(os.Stderr, "bomtree-sandbox: missing config path")
		os.Exit(125)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bomtree-sandbox: read config: %v\n", err)
		os.Exit(125)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "bomtree-sandbox: parse config: %v\n", err)
		os.Exit(125)
	}
	code, err := runInit(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bomtree-sandbox: %v\n", err)
		if code == 0 {
			code = 125
		}
	}
	os.Exit(code)
}

// Run executes cfg.BuildCmd inside isolated Linux namespaces (user, mount, net,
// pid, ipc, uts) with pivot_root, deterministic environment variables, read-only
// inputs, and the seccomp baseline filter.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.WorkDir == "" {
		return nil, fmt.Errorf("sandbox: WorkDir is required")
	}
	if cfg.OutDir == "" {
		return nil, fmt.Errorf("sandbox: OutDir is required")
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return nil, err
	}

	cfgPath := filepath.Join(cfg.WorkDir, "sandbox-cfg.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		return nil, err
	}

	hostBuildDir := filepath.Join(cfg.WorkDir, "build")
	hostTmpDir := filepath.Join(cfg.WorkDir, "tmp")
	_ = RemoveAllWritable(hostBuildDir)
	_ = RemoveAllWritable(hostTmpDir)
	defer func() { _ = RemoveAllWritable(hostBuildDir) }()
	defer func() { _ = RemoveAllWritable(hostTmpDir) }()

	cmd := exec.CommandContext(ctx, "/proc/self/exe")
	cmd.Env = []string{
		initEnvKey + "=1",
		initCfgKey + "=" + cfgPath,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER |
			unix.CLONE_NEWNS |
			unix.CLONE_NEWNET |
			unix.CLONE_NEWPID |
			unix.CLONE_NEWIPC |
			unix.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	res := &Result{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		stdoutTail := tailLines(res.Stdout, 200, 16384)
		hint := UsernsRestrictionHint(err)
		if hint == "" && !cfg.AllowHostUsr && strings.Contains(msg, "fork/exec /bin/sh: no such file or directory") {
			hint = "hint: no /bin/sh found in the hermetic build sandbox. Run 'bomtree bootstrap --run --stage 1' (or re-run install-user.sh / install-daemon.sh) to bootstrap the native base, or pass --host-toolchain."
		}
		var extra strings.Builder
		if msg != "" {
			extra.WriteByte('\n')
			extra.WriteString(msg)
		}
		if stdoutTail != "" {
			extra.WriteString("\n--- stdout (tail) ---\n")
			extra.WriteString(stdoutTail)
		}
		if hint != "" {
			extra.WriteByte('\n')
			extra.WriteString(hint)
		}
		return res, fmt.Errorf("sandbox build %s:%s failed: %w%s", cfg.Package, cfg.Version, err, extra.String())
	}
	return res, nil
}

func tailLines(s string, maxLines, maxBytes int) string {
	s = strings.TrimSpace(s)
	if s == "" || maxLines <= 0 || maxBytes <= 0 {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	out := strings.Join(lines, "\n")
	if len(out) > maxBytes {
		out = out[len(out)-maxBytes:]
		if idx := strings.IndexByte(out, '\n'); idx >= 0 && idx+1 < len(out) {
			out = out[idx+1:]
		}
	}
	return strings.TrimSpace(out)
}

func runInit(cfg Config) (int, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Make all mounts private so nothing propagates back to the host namespace.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return 125, fmt.Errorf("mount MS_PRIVATE /: %w", err)
	}
	if err := unix.Sethostname([]byte(buildHostStr)); err != nil {
		return 125, fmt.Errorf("sethostname: %w", err)
	}

	newRoot := filepath.Join(cfg.WorkDir, "rootfs")
	if err := os.MkdirAll(newRoot, 0o755); err != nil {
		return 125, err
	}
	if err := unix.Mount("tmpfs", newRoot, "tmpfs", 0, "mode=0755"); err != nil {
		return 125, fmt.Errorf("mount tmpfs newRoot: %w", err)
	}

	// Set up /usr (read-only).
	targetUsr := filepath.Join(newRoot, "usr")
	if err := os.MkdirAll(targetUsr, 0o755); err != nil {
		return 125, err
	}
	if err := mountUsr(cfg, targetUsr); err != nil {
		return 125, err
	}

	// Merged-/usr FHS symlinks.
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

	// /src/main (read-only).
	if cfg.SrcMainDir != "" {
		dst := filepath.Join(newRoot, "src", "main")
		if err := bindMountRO(cfg.SrcMainDir, dst); err != nil {
			return 125, fmt.Errorf("mount /src/main: %w", err)
		}
	}

	// /src/extra/<name> (read-only).
	var extraKeys []string
	for k := range cfg.ExtraSrcs {
		extraKeys = append(extraKeys, k)
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		cleanKey := filepath.Clean(filepath.FromSlash(k))
		if k == "" || filepath.IsAbs(cleanKey) || cleanKey == "." || cleanKey == ".." ||
			strings.Contains(cleanKey, string(os.PathSeparator)) || strings.Contains(k, "/") || strings.Contains(k, `\`) {
			return 125, fmt.Errorf("unsafe extra_src key %q", k)
		}
		dst := filepath.Join(newRoot, "src", "extra", cleanKey)
		if err := bindMountRO(cfg.ExtraSrcs[k], dst); err != nil {
			return 125, fmt.Errorf("mount /src/extra/%s: %w", k, err)
		}
	}

	// /src/deps/<name>@<ver> (read-only).
	var depKeys []string
	for k := range cfg.SrcDeps {
		depKeys = append(depKeys, k)
	}
	sort.Strings(depKeys)
	for _, k := range depKeys {
		cleanKey := filepath.Clean(filepath.FromSlash(k))
		if filepath.IsAbs(cleanKey) || cleanKey == ".." || strings.HasPrefix(cleanKey, ".."+string(os.PathSeparator)) {
			return 125, fmt.Errorf("unsafe src_dep key %q", k)
		}
		dst := filepath.Join(newRoot, "src", "deps", cleanKey)
		if err := bindMountRO(cfg.SrcDeps[k], dst); err != nil {
			return 125, fmt.Errorf("mount /src/deps/%s: %w", k, err)
		}
	}

	// /src/bridges (read-only offline Go/Rust registries).
	if cfg.BridgesDir != "" {
		dst := filepath.Join(newRoot, "src", "bridges")
		if err := bindMountRO(cfg.BridgesDir, dst); err != nil {
			return 125, fmt.Errorf("mount /src/bridges: %w", err)
		}
	}

	// /out (read-write).
	targetOut := filepath.Join(newRoot, "out")
	if err := os.MkdirAll(targetOut, 0o755); err != nil {
		return 125, err
	}
	if err := unix.Mount(cfg.OutDir, targetOut, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return 125, fmt.Errorf("bind mount /out: %w", err)
	}

	// Writable /build directory bind-mounted from disk (under cfg.WorkDir) and
	// seeded from /src/main (if present), avoiding RAM-backed tmpfs exhaustion on large builds.
	hostBuildDir := filepath.Join(cfg.WorkDir, "build")
	if err := os.MkdirAll(hostBuildDir, 0o755); err != nil {
		return 125, err
	}
	buildDir := filepath.Join(newRoot, "build")
	if err := os.MkdirAll(buildDir, 0o755); err != nil {
		return 125, err
	}
	if err := unix.Mount(hostBuildDir, buildDir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return 125, fmt.Errorf("bind mount /build: %w", err)
	}
	if cfg.SrcMainDir != "" {
		if err := copyTree(cfg.SrcMainDir, buildDir); err != nil {
			return 125, fmt.Errorf("copying /src/main to /build: %w", err)
		}
	}

	// Writable /tmp directory bind-mounted from disk (under cfg.WorkDir) with sticky bit.
	hostTmpDir := filepath.Join(cfg.WorkDir, "tmp")
	if err := os.MkdirAll(hostTmpDir, os.ModeSticky|0o777); err != nil {
		return 125, err
	}
	if err := os.Chmod(hostTmpDir, os.ModeSticky|0o777); err != nil {
		return 125, err
	}
	tmpDir := filepath.Join(newRoot, "tmp")
	if err := os.MkdirAll(tmpDir, os.ModeSticky|0o777); err != nil {
		return 125, err
	}
	if err := unix.Mount(hostTmpDir, tmpDir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return 125, fmt.Errorf("bind mount /tmp: %w", err)
	}

	// /proc.
	procDir := filepath.Join(newRoot, "proc")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		return 125, err
	}
	if err := unix.Mount("proc", procDir, "proc", 0, ""); err != nil {
		return 125, fmt.Errorf("mount /proc: %w", err)
	}

	// Minimal /dev.
	devDir := filepath.Join(newRoot, "dev")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		return 125, err
	}
	for _, node := range []string{"null", "zero", "urandom", "random"} {
		dst := filepath.Join(devDir, node)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o666)
		if err != nil {
			return 125, err
		}
		_ = f.Close()
		if err := unix.Mount("/dev/"+node, dst, "", unix.MS_BIND, ""); err != nil {
			return 125, fmt.Errorf("bind /dev/%s: %w", node, err)
		}
	}
	for _, sym := range []struct{ link, target string }{
		{"fd", "/proc/self/fd"},
		{"stdin", "/proc/self/fd/0"},
		{"stdout", "/proc/self/fd/1"},
		{"stderr", "/proc/self/fd/2"},
	} {
		_ = os.Symlink(sym.target, filepath.Join(devDir, sym.link))
	}

	// Minimal hermetic /etc.
	etcDir := filepath.Join(newRoot, "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		return 125, err
	}
	etcFiles := map[string]string{
		"passwd":        "root:x:0:0:bomtree:/build:/bin/sh\n",
		"group":         "root:x:0:\n",
		"hosts":         "127.0.0.1 localhost bomtree-build\n::1 localhost\n",
		"nsswitch.conf": "hosts: files\n",
	}
	for name, content := range etcFiles {
		if err := os.WriteFile(filepath.Join(etcDir, name), []byte(content), 0o644); err != nil {
			return 125, err
		}
	}
	if cfg.AllowHostUsr {
		if info, err := os.Stat("/etc/alternatives"); err == nil && info.IsDir() {
			if err := bindMountRO("/etc/alternatives", filepath.Join(etcDir, "alternatives")); err != nil {
				return 125, fmt.Errorf("mount /etc/alternatives: %w", err)
			}
		}
	}

	// pivot_root into newRoot and detach the host root completely.
	oldRoot := filepath.Join(newRoot, ".oldroot")
	if err := os.MkdirAll(oldRoot, 0o700); err != nil {
		return 125, err
	}
	if err := unix.PivotRoot(newRoot, oldRoot); err != nil {
		return 125, fmt.Errorf("pivot_root: %w", err)
	}
	if err := os.Chdir("/build"); err != nil {
		return 125, fmt.Errorf("chdir /build: %w", err)
	}
	if err := unix.Unmount("/.oldroot", unix.MNT_DETACH); err != nil {
		return 125, fmt.Errorf("unmount /.oldroot: %w", err)
	}
	_ = os.Remove("/.oldroot")

	if !cfg.DisableSeccomp {
		if err := installSeccompBaseline(); err != nil {
			return 125, err
		}
	}

	env := buildEnv(cfg.Env)
	child := exec.Command("/bin/sh", "-eu", "-c", cfg.BuildCmd)
	child.Dir = "/build"
	child.Env = env
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	child.Stdin = os.Stdin

	if err := child.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 125, err
	}
	return 0, nil
}

func mountUsr(cfg Config, targetUsr string) error {
	var layers []string
	if cfg.WrappersUsrDir != "" {
		layers = append(layers, cfg.WrappersUsrDir)
	}
	if cfg.UsrDir != "" {
		layers = append(layers, cfg.UsrDir)
	}
	if cfg.AllowHostUsr {
		layers = append(layers, "/usr")
	}

	switch len(layers) {
	case 0:
		return fmt.Errorf("no /usr layers provided for sandbox")
	case 1:
		return bindMountRO(layers[0], targetUsr)
	default:
		opts := "lowerdir=" + strings.Join(layers, ":")
		if err := unix.Mount("overlay", targetUsr, "overlay", unix.MS_RDONLY, opts); err != nil {
			return fmt.Errorf("overlayfs mount /usr (%s): %w", opts, err)
		}
		return nil
	}
}

func bindMountRO(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s -> %s: %w", src, dst, err)
	}
	if err := unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("remount RO %s: %w", dst, err)
	}
	return nil
}

func buildEnv(extra map[string]string) []string {
	merged := map[string]string{
		"PATH":              "/usr/lib/bomtree-wrappers/bin:/usr/bin:/bin",
		"SOURCE_DATE_EPOCH": "0",
		"TZ":                "UTC",
		"LC_ALL":            "C.UTF-8",
		"HOME":              "/build",
		"TMPDIR":            "/tmp",
		"SRC":               "/src/main",
		"SRC_EXTRA":         "/src/extra",
		"OUT":               "/out",
		"PKG_CONFIG_PATH":   "/usr/lib/pkgconfig:/usr/share/pkgconfig",
	}
	for k, v := range extra {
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

func copyTree(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			lnk, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_ = os.Remove(target)
			return os.Symlink(lnk, target)
		case mode.IsDir():
			return os.MkdirAll(target, 0o755)
		case mode.IsRegular():
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			perm := os.FileMode(0o644)
			if mode.Perm()&0o111 != 0 {
				perm = 0o755
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, in); err != nil {
				_ = out.Close()
				return err
			}
			return out.Close()
		}
		return nil
	})
}
