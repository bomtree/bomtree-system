//go:build darwin

package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Config configures a Phase 2 build sandbox invocation.
type Config struct {
	WorkDir        string            `json:"work_dir"`
	UsrDir         string            `json:"usr_dir,omitempty"`
	WrappersUsrDir string            `json:"wrappers_usr_dir,omitempty"`
	AllowHostUsr   bool              `json:"allow_host_usr,omitempty"`
	SrcMainDir     string            `json:"src_main_dir,omitempty"`
	ExtraSrcs      map[string]string `json:"extra_srcs,omitempty"`
	SrcDeps        map[string]string `json:"src_deps,omitempty"`
	BridgesDir     string            `json:"bridges_dir,omitempty"`
	OutDir         string            `json:"out_dir"`
	BuildCmd       string            `json:"build_cmd"`
	Env            map[string]string `json:"env,omitempty"`
	Package        string            `json:"package,omitempty"`
	Version        string            `json:"version,omitempty"`
	DisableSeccomp bool              `json:"disable_seccomp,omitempty"`
}

// Result holds captured output from a Phase 2 build.
type Result struct {
	Stdout string
	Stderr string
}

// MaybeRunInit is a no-op on macOS (no Linux namespace re-exec helper).
func MaybeRunInit() {}

// UsernsRestrictionHint returns an empty string on macOS.
func UsernsRestrictionHint(error) string { return "" }

// Run executes a native macOS Phase 2 build with a scrubbed deterministic environment,
// isolated temp WorkDir/HOME/TMPDIR, pinned MACOSX_DEPLOYMENT_TARGET=14.0, Xcode CLT
// SDKROOT, and best-effort sandbox-exec network denial.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.WorkDir == "" || cfg.OutDir == "" {
		return nil, fmt.Errorf("sandbox: WorkDir and OutDir are required")
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "bomtree-build-tmp-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = RemoveAllWritable(tmpDir) }()

	// Stage extra sources under tmpDir/src_extra/<name> so recipes can read $SRC_EXTRA/<name>.
	if len(cfg.ExtraSrcs) > 0 {
		extraRoot := filepath.Join(tmpDir, "src_extra")
		if err := os.MkdirAll(extraRoot, 0o755); err != nil {
			return nil, err
		}
		for key, hostDir := range cfg.ExtraSrcs {
			cleanKey := filepath.Clean(filepath.FromSlash(key))
			if key == "" || filepath.IsAbs(cleanKey) || cleanKey == "." || cleanKey == ".." ||
				strings.Contains(cleanKey, string(os.PathSeparator)) || strings.Contains(key, "/") || strings.Contains(key, `\`) {
				return nil, fmt.Errorf("unsafe extra_src key %q", key)
			}
			dst := filepath.Join(extraRoot, cleanKey)
			_ = os.Remove(dst)
			if err := os.Symlink(hostDir, dst); err != nil {
				return nil, fmt.Errorf("linking extra source %s: %w", key, err)
			}
		}
	}

	// Stage source dependencies under WorkDir/.src_deps so recipes can access them predictably.
	if len(cfg.SrcDeps) > 0 {
		depsRoot := filepath.Join(cfg.WorkDir, ".src_deps")
		if err := os.MkdirAll(depsRoot, 0o755); err != nil {
			return nil, err
		}
		for key, hostDir := range cfg.SrcDeps {
			dst := filepath.Join(depsRoot, filepath.FromSlash(key))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return nil, err
			}
			_ = os.Remove(dst)
			if err := os.Symlink(hostDir, dst); err != nil {
				return nil, fmt.Errorf("linking source dep %s: %w", key, err)
			}
		}
	}

	// Copy main source tree into WorkDir when present so builds never mutate store files.
	if cfg.SrcMainDir != "" {
		if err := copyDirDarwin(cfg.SrcMainDir, cfg.WorkDir); err != nil {
			return nil, fmt.Errorf("staging source tree into WorkDir: %w", err)
		}
	}

	// Detect Xcode CLT SDK path.
	sdkRoot := ""
	if out, err := exec.CommandContext(ctx, "/usr/bin/xcrun", "--show-sdk-path").Output(); err == nil {
		sdkRoot = strings.TrimSpace(string(out))
	} else {
		return nil, fmt.Errorf("bomtree sandbox: Xcode Command Line Tools SDK not found (run 'xcode-select --install'): %w", err)
	}

	// Best-effort network denial via macOS Seatbelt (sandbox-exec).
	sandboxExecPath := ""
	if _, err := os.Stat("/usr/bin/sandbox-exec"); err == nil {
		sandboxExecPath = "/usr/bin/sandbox-exec"
	} else {
		fmt.Fprintln(os.Stderr, "bomtree sandbox: warning: /usr/bin/sandbox-exec not available; running Phase 2 build without network denial")
	}

	exe, args, _ := buildDarwinExecCommand(sandboxExecPath, cfg.BuildCmd)
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = cfg.WorkDir
	cmd.Env = buildDarwinEnv(cfg, tmpDir, sdkRoot)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	res := &Result{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		label := cfg.Package
		if cfg.Version != "" {
			label += ":" + cfg.Version
		}
		if res.Stderr != "" {
			return res, fmt.Errorf("sandbox build %s failed: %w\n%s", label, err, strings.TrimSpace(res.Stderr))
		}
		return res, fmt.Errorf("sandbox build %s failed: %w", label, err)
	}
	return res, nil
}

func copyDirDarwin(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(p string, d os.DirEntry, walkErr error) error {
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
			tgt, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_ = os.Remove(target)
			return os.Symlink(tgt, target)
		case mode.IsDir():
			return os.MkdirAll(target, 0o755)
		case mode.IsRegular():
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			perm := os.FileMode(0o644)
			if mode.Perm()&0o111 != 0 {
				perm = 0o755
			}
			return os.WriteFile(target, data, perm)
		default:
			return fmt.Errorf("unsupported file type at %q: %s", rel, mode)
		}
	})
}
