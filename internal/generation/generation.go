package generation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/etc"
	"github.com/bomtree/bomtree-system/internal/gc"
	"github.com/bomtree/bomtree-system/internal/store"
)

const (
	RebootNone       = "none"
	RebootSoftReboot = "soft-reboot"
	RebootFull       = "reboot"
)

// PackageEntry records a package included in a system generation.
type PackageEntry struct {
	Package    string `json:"package"`
	Version    string `json:"version"`
	Output     string `json:"output"`
	OutputHash string `json:"output_hash"`
}

// Generation describes an immutable Bomtree OS generation stored under
// <store>/generations/<id>/generation.json. It intentionally embeds the GC root
// JSON fields so internal/gc keeps its closure, manifests, and blobs alive.
type Generation struct {
	// GC root fields (compatible with gc.RootRecord).
	Name         string    `json:"name"`
	Kind         string    `json:"kind"`
	CreatedAt    time.Time `json:"created_at"`
	Closures     []string  `json:"closures,omitempty"`
	PkgHashes    []string  `json:"pkg_hashes,omitempty"`
	SrcHashes    []string  `json:"src_hashes,omitempty"`
	Realisations []string  `json:"realisations,omitempty"`
	RepoCommits  []string  `json:"repo_commits,omitempty"`

	// OS generation metadata.
	ID             int            `json:"id"`
	ParentID       int            `json:"parent_id,omitempty"`
	Profile        string         `json:"profile"`
	Desktop        []string       `json:"desktop,omitempty"`
	DisplayManager string         `json:"display_manager,omitempty"`
	ClosureHash    string         `json:"closure_hash"`
	CFSPath        string         `json:"cfs_path"`
	KernelPath     string         `json:"kernel_path,omitempty"`
	KernelSHA256   string         `json:"kernel_sha256,omitempty"`
	InitrdPath     string         `json:"initrd_path,omitempty"`
	InitrdSHA256   string         `json:"initrd_sha256,omitempty"`
	Packages       []PackageEntry `json:"packages,omitempty"`
	EtcSnapshot    string         `json:"etc_snapshot,omitempty"`
	RebootMode     string         `json:"reboot_mode"`
	BootEntry      string         `json:"boot_entry,omitempty"`
}

// Manager manages atomic OS generations, /etc sync/snapshots, and systemd-boot entries.
type Manager struct {
	Store     *store.Store
	EtcDir    string
	VarLibDir string
	BootDir   string
}

// NewManager returns a Manager operating on the given directories.
func NewManager(st *store.Store, etcDir, varLibDir, bootDir string) *Manager {
	return &Manager{
		Store:     st,
		EtcDir:    etcDir,
		VarLibDir: varLibDir,
		BootDir:   bootDir,
	}
}

// ApplyOptions configures creating and activating a new OS generation.
type ApplyOptions struct {
	Profile                string
	Desktop                []string
	DisplayManager         string
	ManageDesktopUnits     bool
	DesktopEnabled         bool
	DisplayManagerService  string
	Manifests              []*store.Manifest
	Realisations           []string
	SrcHashes              []string
	RepoCommits            []string
	KernelPath             string
	InitrdPath             string
	RootParam              string
	ExtraKernelArgs        string
	BootTimeoutSeconds     int
	BootConsoleMode        string
	SkipEtcSync            bool
	MaterializeDirFallback bool
	EnableFSVerity         bool
	RequireFSVerity        bool
}

// ApplyResult summarizes a completed Apply operation.
type ApplyResult struct {
	Generation          *Generation     `json:"generation"`
	EtcReport           *etc.SyncReport `json:"etc_report,omitempty"`
	CFSCacheHit         bool            `json:"cfs_cache_hit"`
	DirFallback         string          `json:"dir_fallback,omitempty"`
	FSVerityEnabled     int             `json:"fs_verity_enabled,omitempty"`
	FSVerityAlready     int             `json:"fs_verity_already,omitempty"`
	FSVerityUnsupported int             `json:"fs_verity_unsupported,omitempty"`
}

// RollbackOptions configures switching back to a previous generation.
type RollbackOptions struct {
	TargetID int  // 0 selects the previous generation before current
	WithEtc  bool // restore /etc snapshot taken when TargetID was created
}

// RollbackResult summarizes a completed Rollback operation.
type RollbackResult struct {
	PreviousID      int    `json:"previous_id"`
	ActiveID        int    `json:"active_id"`
	RebootMode      string `json:"reboot_mode"`
	EtcRestored     bool   `json:"etc_restored"`
	PreRollbackSnap string `json:"pre_rollback_snapshot,omitempty"`
}

// DetermineRebootMode reports whether transitioning from prev to next requires
// no reboot, systemd-soft-reboot (userspace-only change), or a full reboot (kernel/initrd change).
func DetermineRebootMode(prev, next *Generation) string {
	if prev == nil {
		return RebootFull
	}
	if prev.KernelSHA256 != next.KernelSHA256 || prev.InitrdSHA256 != next.InitrdSHA256 {
		return RebootFull
	}
	if prev.ClosureHash == next.ClosureHash {
		return RebootNone
	}
	return RebootSoftReboot
}

// GenerationsDir returns <store>/generations.
func (m *Manager) GenerationsDir() string {
	return filepath.Join(m.Store.Root, "generations")
}

// CurrentPath returns <store>/generations/current.
func (m *Manager) CurrentPath() string {
	return filepath.Join(m.GenerationsDir(), "current")
}

// List returns all stored generations sorted by ID ascending.
func (m *Manager) List() ([]*Generation, error) {
	dir := m.GenerationsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Generation
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		id, err := strconv.Atoi(de.Name())
		if err != nil {
			continue
		}
		gen, err := m.Get(id)
		if err != nil {
			continue
		}
		out = append(out, gen)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Get loads generation metadata by numeric ID.
func (m *Manager) Get(id int) (*Generation, error) {
	p := filepath.Join(m.GenerationsDir(), strconv.Itoa(id), "generation.json")
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("generation %d not found: %w", id, err)
	}
	var gen Generation
	if err := json.Unmarshal(data, &gen); err != nil {
		return nil, fmt.Errorf("parsing generation %d: %w", id, err)
	}
	return &gen, nil
}

// Current returns the currently active generation, or nil if no generation is active yet.
func (m *Manager) Current() (*Generation, error) {
	tgt, err := os.Readlink(m.CurrentPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	id, err := strconv.Atoi(filepath.Base(tgt))
	if err != nil {
		return nil, fmt.Errorf("invalid current generation symlink target %q", tgt)
	}
	return m.Get(id)
}

// Apply compiles a .cfs closure, snapshots & syncs /etc from factory defaults,
// records a new immutable generation, updates systemd-boot, and flips the current symlink.
func (m *Manager) Apply(opts ApplyOptions) (*ApplyResult, error) {
	if m.Store == nil {
		return nil, fmt.Errorf("generation.Apply: Store is required")
	}
	if len(opts.Manifests) == 0 {
		return nil, fmt.Errorf("generation.Apply: at least one package manifest is required")
	}
	if err := m.Store.EnsureDirs(); err != nil {
		return nil, err
	}

	cfsPath, tree, hit, err := composefs.CompileOrGet(m.Store, opts.Manifests)
	if err != nil {
		return nil, fmt.Errorf("compiling closure .cfs: %w", err)
	}
	var dirFallback string
	if opts.MaterializeDirFallback {
		usrDir, _, _, err := composefs.MaterializeUsrTree(m.Store, opts.Manifests)
		if err != nil {
			return nil, fmt.Errorf("materializing fallback .dir: %w", err)
		}
		dirFallback = usrDir
	}

	unlock, err := gc.LockShared(m.Store.Root)
	if err != nil {
		return nil, err
	}
	defer unlock()

	existing, err := m.List()
	if err != nil {
		return nil, err
	}
	nextID := 1
	for _, g := range existing {
		if g.ID >= nextID {
			nextID = g.ID + 1
		}
	}
	prev, err := m.Current()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// Build package list & GC root hash lists deterministically.
	pkgs := make([]PackageEntry, 0, len(opts.Manifests))
	pkgHashSet := make(map[string]bool, len(opts.Manifests))
	var pkgHashes []string
	for _, mf := range opts.Manifests {
		pkgs = append(pkgs, PackageEntry{
			Package:    mf.Package,
			Version:    mf.Version,
			Output:     mf.Output,
			OutputHash: mf.OutputHash,
		})
		if !pkgHashSet[mf.OutputHash] {
			pkgHashSet[mf.OutputHash] = true
			pkgHashes = append(pkgHashes, mf.OutputHash)
		}
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Package != pkgs[j].Package {
			return pkgs[i].Package < pkgs[j].Package
		}
		if pkgs[i].Version != pkgs[j].Version {
			return pkgs[i].Version < pkgs[j].Version
		}
		return pkgs[i].OutputHash < pkgs[j].OutputHash
	})
	sort.Strings(pkgHashes)

	profile := opts.Profile
	if profile == "" {
		profile = "workstation"
	}

	gen := &Generation{
		Name:           fmt.Sprintf("gen-%d", nextID),
		Kind:           "generation",
		CreatedAt:      time.Now().UTC(),
		Closures:       []string{tree.ClosureHash},
		PkgHashes:      pkgHashes,
		SrcHashes:      append([]string(nil), opts.SrcHashes...),
		Realisations:   append([]string(nil), opts.Realisations...),
		RepoCommits:    append([]string(nil), opts.RepoCommits...),
		ID:             nextID,
		Profile:        profile,
		Desktop:        append([]string(nil), opts.Desktop...),
		DisplayManager: opts.DisplayManager,
		ClosureHash:    tree.ClosureHash,
		CFSPath:        cfsPath,
		Packages:       pkgs,
	}
	if prev != nil {
		gen.ParentID = prev.ID
	}

	// Compute kernel & initrd digests (explicit paths first, then closure entries).
	copyKernelFrom := opts.KernelPath
	if opts.KernelPath != "" {
		h, err := sha256File(opts.KernelPath)
		if err != nil {
			return nil, fmt.Errorf("hashing kernel %s: %w", opts.KernelPath, err)
		}
		gen.KernelSHA256 = h
		gen.KernelPath = fmt.Sprintf("/bomtree/gen-%d/vmlinuz", nextID)
	} else if kh := findClosureKernelHash(tree); kh != "" {
		gen.KernelSHA256 = "sha256:" + kh
		gen.KernelPath = fmt.Sprintf("/bomtree/gen-%d/vmlinuz", nextID)
		objPath := m.Store.ObjectPath(kh)
		if _, statErr := os.Stat(objPath); statErr == nil {
			copyKernelFrom = objPath
		}
	}

	copyInitrdFrom := opts.InitrdPath
	if opts.InitrdPath != "" {
		h, err := sha256File(opts.InitrdPath)
		if err != nil {
			return nil, fmt.Errorf("hashing initrd %s: %w", opts.InitrdPath, err)
		}
		gen.InitrdSHA256 = h
		gen.InitrdPath = fmt.Sprintf("/bomtree/gen-%d/initrd.img", nextID)
	} else if prev != nil && prev.InitrdSHA256 != "" && m.BootDir != "" && prev.InitrdPath != "" {
		prevInitrd := filepath.Join(m.BootDir, filepath.FromSlash(strings.TrimPrefix(prev.InitrdPath, "/")))
		if _, statErr := os.Stat(prevInitrd); statErr == nil {
			copyInitrdFrom = prevInitrd
			gen.InitrdSHA256 = prev.InitrdSHA256
			gen.InitrdPath = fmt.Sprintf("/bomtree/gen-%d/initrd.img", nextID)
		}
	}

	gen.RebootMode = DetermineRebootMode(prev, gen)

	// Snapshot & sync /etc from factory defaults in the new closure.
	var etcRep *etc.SyncReport
	if !opts.SkipEtcSync && m.EtcDir != "" && m.VarLibDir != "" {
		if opts.ManageDesktopUnits {
			const (
				relDefaultTarget  = "systemd/system/default.target"
				relDisplayManager = "systemd/system/display-manager.service"
			)
			var extraFiles []etc.FactoryFile
			var removeTracked []string
			if opts.DesktopEnabled {
				extraFiles = append(extraFiles, etc.FactoryFile{
					RelPath:       relDefaultTarget,
					Mode:          0o777,
					SymlinkTarget: "/usr/lib/systemd/system/graphical.target",
				})
				if opts.DisplayManagerService != "" {
					extraFiles = append(extraFiles, etc.FactoryFile{
						RelPath:       relDisplayManager,
						Mode:          0o777,
						SymlinkTarget: "/usr/lib/systemd/system/" + opts.DisplayManagerService,
					})
				} else {
					removeTracked = append(removeTracked, relDisplayManager)
				}
			} else {
				removeTracked = append(removeTracked, relDisplayManager)
				db, dbErr := etc.LoadState(etc.StateDBPath(m.VarLibDir))
				if dbErr == nil {
					if _, tracked := db.Files[relDefaultTarget]; tracked {
						extraFiles = append(extraFiles, etc.FactoryFile{
							RelPath:       relDefaultTarget,
							Mode:          0o777,
							SymlinkTarget: "/usr/lib/systemd/system/multi-user.target",
						})
					}
				}
			}
			etcRep, err = etc.SyncFromTreeWithExtras(m.Store, tree, m.EtcDir, m.VarLibDir, strconv.Itoa(nextID), extraFiles, removeTracked)
		} else {
			etcRep, err = etc.SyncFromTree(m.Store, tree, m.EtcDir, m.VarLibDir, strconv.Itoa(nextID))
		}
		if err != nil {
			return nil, fmt.Errorf("syncing /etc factory defaults: %w", err)
		}
		gen.EtcSnapshot = etcRep.SnapshotDir
	}

	// Write systemd-boot entry and update loader.conf if BootDir configured.
	if m.BootDir != "" {
		entryPath, err := WriteBootEntry(m.BootDir, gen, BootOptions{
			RootParam:      opts.RootParam,
			ExtraArgs:      opts.ExtraKernelArgs,
			CopyKernelFrom: copyKernelFrom,
			CopyInitrdFrom: copyInitrdFrom,
			TimeoutSeconds: opts.BootTimeoutSeconds,
			ConsoleMode:    opts.BootConsoleMode,
			SetDefault:     true,
		})
		if err != nil {
			return nil, fmt.Errorf("writing systemd-boot entry: %w", err)
		}
		gen.BootEntry = entryPath
	}

	// Persist immutable generation record atomically.
	genDir := filepath.Join(m.GenerationsDir(), strconv.Itoa(nextID))
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(gen, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(filepath.Join(genDir, "generation.json"), data, 0o644); err != nil {
		return nil, err
	}

	// Atomically switch generations/current symlink.
	if err := switchCurrentSymlink(m.GenerationsDir(), nextID); err != nil {
		return nil, err
	}

	// Profile-based fs-verity (opt-in on server/sealed profiles or explicit flag).
	var verityEnabled, verityAlready, verityUnsupported int
	if opts.EnableFSVerity || profile == "server" || profile == "sealed" {
		var vErr error
		verityEnabled, verityAlready, verityUnsupported, vErr = store.EnableFSVerityForManifests(m.Store, opts.Manifests)
		if vErr != nil {
			return nil, fmt.Errorf("enabling fs-verity: %w", vErr)
		}
		if opts.RequireFSVerity && verityUnsupported > 0 {
			return nil, fmt.Errorf("fs-verity required by profile %q but unsupported on %d object(s)", profile, verityUnsupported)
		}
	}

	return &ApplyResult{
		Generation:          gen,
		EtcReport:           etcRep,
		CFSCacheHit:         hit,
		DirFallback:         dirFallback,
		FSVerityEnabled:     verityEnabled,
		FSVerityAlready:     verityAlready,
		FSVerityUnsupported: verityUnsupported,
	}, nil
}

// Rollback switches generations/current and systemd-boot default back to TargetID
// (or the previous generation if TargetID == 0), optionally restoring /etc from its snapshot.
func (m *Manager) Rollback(opts RollbackOptions) (*RollbackResult, error) {
	if m.Store == nil {
		return nil, fmt.Errorf("generation.Rollback: Store is required")
	}
	prev, err := m.Current()
	if err != nil {
		return nil, err
	}
	if prev == nil {
		return nil, fmt.Errorf("no active generation to roll back from")
	}

	targetID := opts.TargetID
	if targetID == 0 {
		if prev.ParentID > 0 {
			targetID = prev.ParentID
		} else {
			gens, err := m.List()
			if err != nil {
				return nil, err
			}
			for i := len(gens) - 1; i >= 0; i-- {
				if gens[i].ID < prev.ID {
					targetID = gens[i].ID
					break
				}
			}
		}
	}
	if targetID <= 0 {
		return nil, fmt.Errorf("no previous generation available for rollback")
	}

	target, err := m.Get(targetID)
	if err != nil {
		return nil, err
	}

	// Verify target .cfs image exists (prefer runtime store path over build-time CFSPath).
	cfsPath := filepath.Join(m.Store.Root, "env", store.TrimHashPrefix(target.ClosureHash)+".cfs")
	if _, err := os.Stat(cfsPath); err != nil && target.CFSPath != "" {
		if _, err2 := os.Stat(target.CFSPath); err2 == nil {
			cfsPath = target.CFSPath
		}
	}
	if _, err := os.Stat(cfsPath); err != nil {
		return nil, fmt.Errorf("target generation %d .cfs missing at %s: %w", targetID, cfsPath, err)
	}

	res := &RollbackResult{
		PreviousID: prev.ID,
		ActiveID:   target.ID,
		RebootMode: DetermineRebootMode(prev, target),
	}

	if opts.WithEtc {
		if m.EtcDir == "" || m.VarLibDir == "" {
			return nil, fmt.Errorf("EtcDir and VarLibDir are required for --with-etc rollback")
		}
		snapsDir := etc.SnapshotsDir(m.VarLibDir)
		preID := fmt.Sprintf("pre-rollback-%d", time.Now().UTC().UnixNano())
		preSnap, err := etc.Snapshot(m.EtcDir, snapsDir, preID)
		if err != nil {
			return nil, fmt.Errorf("creating safety /etc snapshot: %w", err)
		}
		res.PreRollbackSnap = preSnap
		if err := etc.RestoreSnapshot(snapsDir, strconv.Itoa(target.ID), m.EtcDir); err != nil {
			return nil, fmt.Errorf("restoring /etc snapshot for generation %d: %w", target.ID, err)
		}
		res.EtcRestored = true
	}

	if m.BootDir != "" {
		if err := SetDefaultBootEntry(m.BootDir, target.ID, 0, ""); err != nil {
			return nil, fmt.Errorf("updating systemd-boot default: %w", err)
		}
	}
	if err := switchCurrentSymlink(m.GenerationsDir(), target.ID); err != nil {
		return nil, err
	}
	return res, nil
}

func findClosureKernelHash(tree *composefs.MergedTree) string {
	for _, e := range tree.Entries {
		if e.Type != "reg" {
			continue
		}
		if e.Path == "usr/boot/vmlinuz" || (strings.HasPrefix(e.Path, "usr/lib/modules/") && strings.HasSuffix(e.Path, "/vmlinuz")) {
			return e.SHA256
		}
	}
	return ""
}

func switchCurrentSymlink(gensDir string, id int) error {
	if err := os.MkdirAll(gensDir, 0o755); err != nil {
		return err
	}
	target := strconv.Itoa(id)
	tmp := filepath.Join(gensDir, fmt.Sprintf(".current-%d", time.Now().UnixNano()))
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(gensDir, "current")); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bomtree-gen-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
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
