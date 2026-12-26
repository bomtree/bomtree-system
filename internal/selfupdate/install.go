package selfupdate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bomtree/bomtree-system/internal/version"
)

// DaemonMode controls whether bomtreed is updated alongside bomtree.
type DaemonMode int

const (
	DaemonAuto DaemonMode = iota
	DaemonAlways
	DaemonNever
)

// Options configures self-update discovery and installation.
type Options struct {
	CurrentVersion string
	TargetVersion  string
	Repo           string
	APIBase        string
	HTTPClient     *http.Client
	GOOS           string
	GOARCH         string
	BomtreePath    string
	BinDir         string
	DaemonMode     DaemonMode
	NoRestart      bool
	Force          bool
	RestartDaemon  func(ctx context.Context) (restarted bool, note string, err error)
}

// Plan describes what a self-update will change before downloading or replacing binaries.
type Plan struct {
	CurrentVersion    string
	TargetVersion     string
	UpdateAvailable   bool
	Release           *ReleaseInfo
	BomtreePath       string
	UpdateDaemon      bool
	BomtreedPath      string
	WillRestartDaemon bool
}

// Result summarizes the outcome of Apply.
type Result struct {
	OldVersion      string
	NewVersion      string
	BomtreePath     string
	BomtreedPath    string
	DaemonUpdated   bool
	DaemonRestarted bool
	RestartNote     string
}

func (o *Options) withDefaults() Options {
	out := *o
	if out.CurrentVersion == "" {
		out.CurrentVersion = version.Version
	}
	if out.TargetVersion == "" {
		out.TargetVersion = "latest"
	}
	if out.Repo == "" {
		out.Repo = DefaultRepo
	}
	if out.APIBase == "" {
		if env := strings.TrimSpace(os.Getenv("BOMTREE_UPDATE_API_URL")); env != "" {
			out.APIBase = env
		} else {
			out.APIBase = DefaultAPIBase
		}
	}
	if out.GOOS == "" {
		out.GOOS = runtime.GOOS
	}
	if out.GOARCH == "" {
		out.GOARCH = runtime.GOARCH
	}
	return out
}

// ResolveBomtreePath returns the target path to the bomtree binary.
func ResolveBomtreePath(opts Options) (string, error) {
	if opts.BinDir != "" {
		return filepath.Join(opts.BinDir, "bomtree"), nil
	}
	if opts.BomtreePath != "" {
		return opts.BomtreePath, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolving bomtree executable path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return exe, nil
	}
	return resolved, nil
}

// Check resolves the target install paths, checks GitHub Releases, and builds an update Plan.
func Check(ctx context.Context, opts Options) (*Plan, error) {
	o := opts.withDefaults()

	bomtreePath, err := ResolveBomtreePath(o)
	if err != nil {
		return nil, err
	}

	var updateDaemon bool
	var bomtreedPath string
	if o.GOOS == "linux" {
		sibling := filepath.Join(filepath.Dir(bomtreePath), "bomtreed")
		switch o.DaemonMode {
		case DaemonAuto:
			if info, err := os.Stat(sibling); err == nil && info.Mode().IsRegular() {
				updateDaemon = true
				bomtreedPath = sibling
			}
		case DaemonAlways:
			updateDaemon = true
			bomtreedPath = sibling
		case DaemonNever:
			updateDaemon = false
		}
	} else {
		if o.DaemonMode == DaemonAlways {
			return nil, fmt.Errorf("bomtreed daemon is only supported on Linux (current platform: %s)", o.GOOS)
		}
	}

	willRestart := false
	if updateDaemon && !o.NoRestart && o.GOOS == "linux" {
		if o.RestartDaemon != nil {
			willRestart = true
		} else {
			willRestart = hasSystemdBomtreed(ctx)
		}
	}

	rel, err := FetchRelease(ctx, o.HTTPClient, o.APIBase, o.Repo, o.TargetVersion, o.GOOS, o.GOARCH)
	if err != nil {
		return nil, err
	}

	available := o.Force || IsNewer(o.CurrentVersion, rel.TagName)
	return &Plan{
		CurrentVersion:    o.CurrentVersion,
		TargetVersion:     rel.TagName,
		UpdateAvailable:   available,
		Release:           rel,
		BomtreePath:       bomtreePath,
		UpdateDaemon:      updateDaemon,
		BomtreedPath:      bomtreedPath,
		WillRestartDaemon: willRestart,
	}, nil
}

// Apply downloads, verifies, and atomically installs the binaries described by plan.
func Apply(ctx context.Context, plan *Plan, opts Options) (*Result, error) {
	if plan == nil || plan.Release == nil {
		return nil, fmt.Errorf("internal error: nil update plan")
	}
	o := opts.withDefaults()

	// Pre-flight writability check before downloading or replacing anything.
	if err := checkDirWritable(filepath.Dir(plan.BomtreePath)); err != nil {
		return nil, err
	}
	if plan.UpdateDaemon && filepath.Dir(plan.BomtreedPath) != filepath.Dir(plan.BomtreePath) {
		if err := checkDirWritable(filepath.Dir(plan.BomtreedPath)); err != nil {
			return nil, err
		}
	}

	tmpDir, err := os.MkdirTemp("", "bomtree-selfupdate-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	bomtreeTmp, bomtreedTmp, err := DownloadAndVerify(ctx, o.HTTPClient, plan.Release, tmpDir, plan.UpdateDaemon)
	if err != nil {
		return nil, err
	}

	if err := atomicInstallFile(bomtreeTmp, plan.BomtreePath, 0o755); err != nil {
		return nil, fmt.Errorf("installing %s: %w", plan.BomtreePath, err)
	}

	res := &Result{
		OldVersion:  plan.CurrentVersion,
		NewVersion:  plan.TargetVersion,
		BomtreePath: plan.BomtreePath,
	}

	if plan.UpdateDaemon {
		if err := atomicInstallFile(bomtreedTmp, plan.BomtreedPath, 0o755); err != nil {
			return nil, fmt.Errorf("installing %s: %w", plan.BomtreedPath, err)
		}
		res.BomtreedPath = plan.BomtreedPath
		res.DaemonUpdated = true

		if !o.NoRestart {
			restartFn := o.RestartDaemon
			if restartFn == nil {
				restartFn = defaultRestartDaemon
			}
			restarted, note, err := restartFn(ctx)
			res.DaemonRestarted = restarted
			res.RestartNote = note
			if err != nil {
				return res, fmt.Errorf("updated binaries, but failed to restart bomtreed.service: %w", err)
			}
		}
	}

	return res, nil
}

// PromptConfirm displays a concise summary of the pending update and asks the user for confirmation.
// Returns true only for "y" or "yes" (case-insensitive); empty input, "n", or EOF returns false, nil.
func PromptConfirm(in io.Reader, out io.Writer, plan *Plan) (bool, error) {
	if plan == nil {
		return false, fmt.Errorf("nil update plan")
	}
	fmt.Fprintf(out, "New Bomtree version %s available (current: %s).\n", plan.TargetVersion, plan.CurrentVersion)
	if plan.UpdateDaemon {
		fmt.Fprintf(out, "Will replace:\n  - %s\n  - %s\n", plan.BomtreePath, plan.BomtreedPath)
		if plan.WillRestartDaemon {
			fmt.Fprintln(out, "Will restart bomtreed.service after updating.")
		}
	} else {
		fmt.Fprintf(out, "Will replace: %s\n", plan.BomtreePath)
	}
	if plan.Release != nil && plan.Release.HTMLURL != "" {
		fmt.Fprintf(out, "Release: %s\n", plan.Release.HTMLURL)
	}
	fmt.Fprintf(out, "Install Bomtree %s? [y/N]: ", plan.TargetVersion)

	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

func checkDirWritable(dir string) error {
	probe, err := os.CreateTemp(dir, ".bomtree-update-probe-*")
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("cannot write to %s: permission denied (re-run with sudo: sudo bomtree self-update)", dir)
		}
		return fmt.Errorf("cannot write to %s: %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// atomicInstallFile copies src into a temp file in filepath.Dir(dst) and atomically renames
// it over dst to avoid ETXTBSY when updating a running binary on Linux.
func atomicInstallFile(src, dst string, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".new-*")
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("permission denied writing to %s (re-run with sudo: sudo bomtree self-update)", dir)
		}
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func hasSystemdBomtreed(ctx context.Context) bool {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	if _, err := os.Stat("/etc/systemd/system/bomtreed.service"); err == nil {
		return true
	}
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "bomtreed.service")
	return cmd.Run() == nil
}

func defaultRestartDaemon(ctx context.Context) (bool, string, error) {
	if !hasSystemdBomtreed(ctx) {
		return false, "systemd bomtreed.service not detected; restart bomtreed manually if running", nil
	}
	cmd := exec.CommandContext(ctx, "systemctl", "restart", "bomtreed.service")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return false, "", fmt.Errorf("systemctl restart bomtreed.service: %w (%s)", err, msg)
		}
		return false, "", fmt.Errorf("systemctl restart bomtreed.service: %w", err)
	}
	return true, "restarted bomtreed.service", nil
}
