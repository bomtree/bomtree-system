//go:build linux

package generation

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/bomtree/bomtree-system/internal/store"
)

// SoftRebootOptions configures staging /run/nextroot for systemd-soft-reboot.
type SoftRebootOptions struct {
	StoreDir string
	RunDir   string
	NextRoot string
	TargetID int  // 0 selects generations/current
	DryRun   bool // resolve generation and paths without mounting
}

// SoftRebootResult describes the prepared soft-reboot target.
type SoftRebootResult struct {
	GenerationID int    `json:"generation_id"`
	ClosureHash  string `json:"closure_hash"`
	CFSPath      string `json:"cfs_path"`
	CFSMount     string `json:"cfs_mount"`
	NextRoot     string `json:"next_root"`
	BootMode     string `json:"boot_mode"`
	DryRun       bool   `json:"dry_run,omitempty"`
}

type mountInfoEntry struct {
	MountPoint string
	FSType     string
	Options    string
	SuperOpts  string
}

func parseMountInfo(data []byte) []mountInfoEntry {
	var out []mountInfoEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		lfields := strings.Fields(left)
		rfields := strings.Fields(right)
		if len(lfields) < 5 || len(rfields) < 3 {
			continue
		}
		out = append(out, mountInfoEntry{
			MountPoint: unescapeMountPath(lfields[4]),
			FSType:     rfields[0],
			Options:    lfields[5],
			SuperOpts:  rfields[2],
		})
	}
	return out
}

func unescapeMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

func isMountedIn(entries []mountInfoEntry, target string) bool {
	clean := filepath.Clean(target)
	for _, e := range entries {
		if filepath.Clean(e.MountPoint) == clean {
			return true
		}
	}
	return false
}

func activeCFSMountsForUsr(entries []mountInfoEntry, runDir string) map[string]bool {
	keep := make(map[string]bool)
	prefix := filepath.Clean(runDir) + string(os.PathSeparator) + "cfs-"
	// Find the topmost /usr mount entry.
	var usrEntry *mountInfoEntry
	for i := range entries {
		if filepath.Clean(entries[i].MountPoint) == "/usr" {
			usrEntry = &entries[i]
		}
	}
	if usrEntry == nil {
		return keep
	}
	for _, opt := range strings.Split(usrEntry.SuperOpts, ",") {
		if !strings.HasPrefix(opt, "lowerdir=") {
			continue
		}
		val := strings.TrimPrefix(opt, "lowerdir=")
		// Support both single-colon (:) and data-only double-colon (::).
		val = strings.ReplaceAll(val, "::", ":")
		for _, dir := range strings.Split(val, ":") {
			clean := filepath.Clean(dir)
			if strings.HasPrefix(clean, prefix) {
				keep[clean] = true
			}
		}
	}
	return keep
}

// PrepareSoftReboot mounts the target generation's composefs image at /run/nextroot/usr
// (with a non-recursive bind of / at /run/nextroot) so `systemctl soft-reboot` switches
// cleanly to the new /usr without restarting the kernel.
func PrepareSoftReboot(opts SoftRebootOptions) (*SoftRebootResult, error) {
	storeDir := opts.StoreDir
	if storeDir == "" {
		storeDir = "/bomtree"
	}
	runDir := opts.RunDir
	if runDir == "" {
		runDir = "/run/bomtree"
	}
	nextRoot := opts.NextRoot
	if nextRoot == "" {
		nextRoot = "/run/nextroot"
	}

	mgr := NewManager(store.New(storeDir), "", "", "")
	var (
		gen *Generation
		err error
	)
	if opts.TargetID > 0 {
		gen, err = mgr.Get(opts.TargetID)
	} else {
		gen, err = mgr.Current()
		if err == nil && gen == nil {
			err = fmt.Errorf("no active generation in %s", mgr.CurrentPath())
		}
	}
	if err != nil {
		return nil, err
	}

	closureHex := store.TrimHashPrefix(gen.ClosureHash)
	if len(closureHex) < 12 {
		return nil, fmt.Errorf("generation %d has invalid closure hash %q", gen.ID, gen.ClosureHash)
	}
	cfsPath := filepath.Join(storeDir, "env", closureHex+".cfs")
	if _, err := os.Stat(cfsPath); err != nil && gen.CFSPath != "" {
		if _, err2 := os.Stat(gen.CFSPath); err2 == nil {
			cfsPath = gen.CFSPath
		}
	}
	if _, err := os.Stat(cfsPath); err != nil {
		return nil, fmt.Errorf("generation %d .cfs missing at %s: %w", gen.ID, cfsPath, err)
	}
	cfsMount := filepath.Join(runDir, "cfs-"+closureHex[:12])
	res := &SoftRebootResult{
		GenerationID: gen.ID,
		ClosureHash:  closureHex,
		CFSPath:      cfsPath,
		CFSMount:     cfsMount,
		NextRoot:     nextRoot,
		BootMode:     "composefs",
		DryRun:       opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}

	miBytes, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("reading /proc/self/mountinfo: %w", err)
	}
	entries := parseMountInfo(miBytes)

	nextUsr := filepath.Join(nextRoot, "usr")
	if isMountedIn(entries, nextUsr) {
		_ = unix.Unmount(nextUsr, unix.MNT_DETACH)
	}
	if isMountedIn(entries, nextRoot) {
		_ = unix.Unmount(nextRoot, unix.MNT_DETACH)
	}

	if err := os.MkdirAll(nextRoot, 0o755); err != nil {
		return nil, err
	}
	// Non-recursive bind mount of / exposes BOMTREE_ROOT's /etc, /var, /bomtree, /home, /root
	// and empty /usr mountpoint without carrying over the currently active /usr overlay.
	if err := unix.Mount("/", nextRoot, "", unix.MS_BIND, ""); err != nil {
		return nil, fmt.Errorf("bind-mounting / to %s: %w", nextRoot, err)
	}
	rootMounted := true
	if err := unix.Mount("", nextRoot, "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		_ = unix.Unmount(nextRoot, unix.MNT_DETACH)
		return nil, fmt.Errorf("making %s private: %w", nextRoot, err)
	}

	newlyMountedCFS := false
	if !isMountedIn(entries, cfsMount) {
		if err := os.MkdirAll(cfsMount, 0o755); err != nil {
			_ = unix.Unmount(nextRoot, unix.MNT_DETACH)
			return nil, err
		}
		if err := mountEROFSLoop(cfsPath, cfsMount); err != nil {
			_ = unix.Unmount(nextRoot, unix.MNT_DETACH)
			return nil, err
		}
		newlyMountedCFS = true
	}

	cleanupOnErr := func() {
		_ = unix.Unmount(nextUsr, unix.MNT_DETACH)
		if rootMounted {
			_ = unix.Unmount(nextRoot, unix.MNT_DETACH)
		}
		if newlyMountedCFS {
			_ = unix.Unmount(cfsMount, unix.MNT_DETACH)
		}
	}

	objectsDir := filepath.Join(storeDir, "objects")
	if err := os.MkdirAll(nextUsr, 0o755); err != nil {
		cleanupOnErr()
		return nil, err
	}
	// Host OS /usr must NOT set MS_NOSUID so sudo (04755) works on the host system.
	optsDataOnly := fmt.Sprintf("lowerdir=%s::%s,redirect_dir=on,metacopy=on", cfsMount, objectsDir)
	if err := unix.Mount("overlay", nextUsr, "overlay", unix.MS_RDONLY, optsDataOnly); err != nil {
		optsFallback := fmt.Sprintf("lowerdir=%s:%s,redirect_dir=on,metacopy=on", cfsMount, objectsDir)
		if err2 := unix.Mount("overlay", nextUsr, "overlay", unix.MS_RDONLY, optsFallback); err2 != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("mounting composefs overlay at %s: %w", nextUsr, err2)
		}
	}

	if err := verifyNextRootInit(nextRoot); err != nil {
		cleanupOnErr()
		return nil, err
	}

	if err := os.MkdirAll(runDir, 0o755); err != nil {
		cleanupOnErr()
		return nil, err
	}
	_ = writeFileAtomic(filepath.Join(runDir, "generation-id"), []byte(fmt.Sprintf("%d\n", gen.ID)), 0o644)
	_ = writeFileAtomic(filepath.Join(runDir, "closure-hash"), []byte(closureHex+"\n"), 0o644)
	_ = writeFileAtomic(filepath.Join(runDir, "cfs-mount"), []byte(cfsMount+"\n"), 0o644)
	_ = writeFileAtomic(filepath.Join(runDir, "boot-mode"), []byte("composefs\n"), 0o644)
	return res, nil
}

func mountEROFSLoop(cfsPath, mountPoint string) error {
	out, err := exec.Command("mount", "-t", "erofs", "-o", "ro,loop", cfsPath, mountPoint).CombinedOutput()
	if err == nil {
		return nil
	}
	loOut, loErr := exec.Command("losetup", "-f", "--show", "-r", cfsPath).CombinedOutput()
	if loErr != nil {
		return fmt.Errorf("mount erofs failed (%w: %s); losetup fallback failed (%w: %s)",
			err, strings.TrimSpace(string(out)), loErr, strings.TrimSpace(string(loOut)))
	}
	loopDev := strings.TrimSpace(string(loOut))
	if out2, err2 := exec.Command("mount", "-t", "erofs", "-o", "ro", loopDev, mountPoint).CombinedOutput(); err2 != nil {
		_ = exec.Command("losetup", "-d", loopDev).Run()
		return fmt.Errorf("mount erofs on %s: %w: %s", loopDev, err2, strings.TrimSpace(string(out2)))
	}
	return nil
}

func verifyNextRootInit(nextRoot string) error {
	candidates := []string{
		filepath.Join(nextRoot, "usr/lib/systemd/systemd"),
		filepath.Join(nextRoot, "usr/sbin/init"),
		filepath.Join(nextRoot, "usr/bin/init"),
	}
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		var buf [4]byte
		n, rerr := f.Read(buf[:])
		_ = f.Close()
		if rerr == nil && n > 0 {
			return nil
		}
	}
	return fmt.Errorf("no readable executable init binary found in %s/usr", nextRoot)
}

// CleanupStaleCFSMounts unmounts and removes any <runDir>/cfs-* EROFS mounts
// that are no longer backing /usr (e.g. after a completed systemctl soft-reboot).
func CleanupStaleCFSMounts(runDir string) ([]string, error) {
	if runDir == "" {
		runDir = "/run/bomtree"
	}
	miBytes, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("reading /proc/self/mountinfo: %w", err)
	}
	entries := parseMountInfo(miBytes)
	keep := activeCFSMountsForUsr(entries, runDir)
	if raw, err := os.ReadFile(filepath.Join(runDir, "cfs-mount")); err == nil {
		if p := strings.TrimSpace(string(raw)); p != "" {
			keep[filepath.Clean(p)] = true
		}
	}

	prefix := filepath.Clean(runDir) + string(os.PathSeparator) + "cfs-"
	seen := make(map[string]bool)
	var removed []string
	for _, e := range entries {
		mp := filepath.Clean(e.MountPoint)
		if !strings.HasPrefix(mp, prefix) || keep[mp] || seen[mp] {
			continue
		}
		seen[mp] = true
		if err := unix.Unmount(mp, unix.MNT_DETACH); err != nil && err != unix.EINVAL && err != unix.ENOENT {
			return removed, fmt.Errorf("unmounting stale cfs mount %s: %w", mp, err)
		}
		_ = os.Remove(mp)
		removed = append(removed, mp)
	}
	return removed, nil
}
