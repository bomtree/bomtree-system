package oci

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/etc"
	"github.com/bomtree/bomtree-system/internal/store"
)

const (
	MaxPackageLayers = 120

	sbomRootPath = "usr/share/bomtree/sbom.json"
)

var (
	mergedUsrRootSymlinks = map[string]string{
		"bin":   "usr/bin",
		"sbin":  "usr/sbin",
		"lib":   "usr/lib",
		"lib64": "usr/lib64",
	}

	baselinePasswd = strings.Join([]string{
		"root:x:0:0:root:/root:/bin/sh",
		"nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin",
		"nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin",
		"",
	}, "\n")

	baselineGroup = strings.Join([]string{
		"root:x:0:",
		"nonroot:x:65532:",
		"nogroup:x:65534:",
		"",
	}, "\n")

	baselineNSSwitch = "hosts: files dns\n"

	baselineOSRelease = strings.Join([]string{
		`NAME="Bomtree Linux"`,
		"ID=bomtree",
		`PRETTY_NAME="Bomtree Linux"`,
		"",
	}, "\n")
)

// RootEntry describes a single normalized entry emitted into an OCI layer tar.
type RootEntry struct {
	Path       string // clean relative slash path (no leading "/" or "./")
	Type       string // "dir", "reg", or "symlink"
	Mode       uint32 // full permission + special bits (e.g. 0o755, 0o644, 0o1777, 0o700, 0o777)
	Size       int64
	ObjectPath string // if non-empty, stream regular file bytes from disk
	InlineData []byte // used when ObjectPath == "" for regular files
	Target     string // link target for symlinks
}

// RootfsOptions configures extra files added on top of the merged package tree.
type RootfsOptions struct {
	OverlayDir string
	SBOMBytes  []byte
}

// BuildSingleLayerRootfs constructs the full deterministic, sorted container rootfs entry list
// for a single-layer image directly from merged package metadata and object store paths.
func BuildSingleLayerRootfs(st *store.Store, tree *composefs.MergedTree, opts RootfsOptions) ([]RootEntry, error) {
	if st == nil || tree == nil {
		return nil, fmt.Errorf("BuildSingleLayerRootfs: store and merged tree are required")
	}

	entries := make(map[string]RootEntry)

	// 1. FHS skeleton + 2. merged-/usr symlinks + 3. baseline /etc
	applySkeletonAndBaseline(entries)

	// 4. Merged package tree
	for _, e := range tree.Entries {
		clean := path.Clean(filepath.ToSlash(e.Path))
		if clean == "." || clean == "" {
			continue
		}
		if _, isRootSym := mergedUsrRootSymlinks[clean]; isRootSym {
			continue
		}
		re, err := storeEntryToRootEntry(st, e, clean)
		if err != nil {
			return nil, err
		}
		insertEntry(entries, re)
	}

	// 5. Factory /etc (overwrites baseline /etc if provided by packages)
	if err := applyFactoryEtc(entries, st, tree); err != nil {
		return nil, err
	}

	// 6. Optional SBOM
	if len(opts.SBOMBytes) > 0 {
		insertEntry(entries, RootEntry{
			Path:       sbomRootPath,
			Type:       "reg",
			Mode:       0o644,
			Size:       int64(len(opts.SBOMBytes)),
			InlineData: opts.SBOMBytes,
		})
	}

	// 7. Optional overlay directory (wins over everything)
	if opts.OverlayDir != "" {
		if err := applyOverlayDir(entries, opts.OverlayDir); err != nil {
			return nil, err
		}
	}

	return sortedEntries(entries), nil
}

// BuildPackageLayersRootfs constructs per-package layers plus a top glue layer
// containing FHS skeleton, merged-/usr symlinks, auto-synthesized /usr/lib/<soname>
// symlinks, baseline/factory /etc, optional SBOM, and optional overlay files.
func BuildPackageLayersRootfs(
	st *store.Store,
	manifests []*store.Manifest,
	tree *composefs.MergedTree,
	opts RootfsOptions,
) (pkgLayers [][]RootEntry, glueLayer []RootEntry, layerComments []string, err error) {
	if st == nil || tree == nil {
		return nil, nil, nil, fmt.Errorf("BuildPackageLayersRootfs: store and merged tree are required")
	}
	if len(manifests) > MaxPackageLayers {
		return nil, nil, nil, fmt.Errorf(
			"package layer mode supports at most %d manifests (got %d) to stay under overlayfs stack limits; use --layers single",
			MaxPackageLayers, len(manifests),
		)
	}

	sortedManifests := make([]*store.Manifest, len(manifests))
	copy(sortedManifests, manifests)
	sort.Slice(sortedManifests, func(i, j int) bool {
		if sortedManifests[i].OutputHash != sortedManifests[j].OutputHash {
			return sortedManifests[i].OutputHash < sortedManifests[j].OutputHash
		}
		if sortedManifests[i].Package != sortedManifests[j].Package {
			return sortedManifests[i].Package < sortedManifests[j].Package
		}
		return sortedManifests[i].Output < sortedManifests[j].Output
	})

	manifestPaths := make(map[string]bool)
	for _, m := range sortedManifests {
		layer := make(map[string]RootEntry)
		for _, e := range m.Entries {
			clean := path.Clean(filepath.ToSlash(e.Path))
			if clean == "." || clean == "" {
				continue
			}
			if _, isRootSym := mergedUsrRootSymlinks[clean]; isRootSym {
				continue
			}
			re, err := storeEntryToRootEntry(st, e, clean)
			if err != nil {
				return nil, nil, nil, err
			}
			insertEntry(layer, re)
			manifestPaths[clean] = true
		}
		pkgLayers = append(pkgLayers, sortedEntries(layer))
		layerComments = append(layerComments, fmt.Sprintf("bomtree package %s:%s (%s)", m.Package, m.Version, m.Output))
	}

	glue := make(map[string]RootEntry)
	applySkeletonAndBaseline(glue)

	// Auto-synthesized /usr/lib/<soname> symlinks (entries in tree.Entries not in any raw manifest).
	for _, e := range tree.Entries {
		clean := path.Clean(filepath.ToSlash(e.Path))
		if manifestPaths[clean] || e.Type != "symlink" {
			continue
		}
		if strings.HasPrefix(clean, "usr/lib/") {
			re, err := storeEntryToRootEntry(st, e, clean)
			if err != nil {
				return nil, nil, nil, err
			}
			insertEntry(glue, re)
		}
	}

	if err := applyFactoryEtc(glue, st, tree); err != nil {
		return nil, nil, nil, err
	}
	if len(opts.SBOMBytes) > 0 {
		insertEntry(glue, RootEntry{
			Path:       sbomRootPath,
			Type:       "reg",
			Mode:       0o644,
			Size:       int64(len(opts.SBOMBytes)),
			InlineData: opts.SBOMBytes,
		})
	}
	if opts.OverlayDir != "" {
		if err := applyOverlayDir(glue, opts.OverlayDir); err != nil {
			return nil, nil, nil, err
		}
	}

	glueLayer = sortedEntries(glue)
	layerComments = append(layerComments, "bomtree rootfs glue (FHS, merged-/usr, /etc, overlay)")
	return pkgLayers, glueLayer, layerComments, nil
}

func applySkeletonAndBaseline(entries map[string]RootEntry) {
	// FHS directories
	for _, d := range []struct {
		path string
		mode uint32
	}{
		{"dev", 0o755},
		{"etc", 0o755},
		{"home", 0o755},
		{"home/nonroot", 0o755},
		{"proc", 0o755},
		{"root", 0o700},
		{"run", 0o755},
		{"sys", 0o755},
		{"tmp", 0o1777},
		{"usr", 0o755},
		{"var", 0o755},
		{"var/log", 0o755},
		{"var/tmp", 0o1777},
	} {
		insertEntry(entries, RootEntry{Path: d.path, Type: "dir", Mode: d.mode})
	}
	insertEntry(entries, RootEntry{Path: "var/run", Type: "symlink", Mode: 0o777, Target: "../run"})

	// Merged-/usr root symlinks
	for _, name := range []string{"bin", "lib", "lib64", "sbin"} {
		entries[name] = RootEntry{
			Path:   name,
			Type:   "symlink",
			Mode:   0o777,
			Target: mergedUsrRootSymlinks[name],
		}
	}

	// Minimal baseline /etc (deliberately omits resolv.conf and hosts)
	for _, f := range []struct {
		path string
		body string
	}{
		{"etc/passwd", baselinePasswd},
		{"etc/group", baselineGroup},
		{"etc/nsswitch.conf", baselineNSSwitch},
		{"etc/os-release", baselineOSRelease},
	} {
		data := []byte(f.body)
		insertEntry(entries, RootEntry{
			Path:       f.path,
			Type:       "reg",
			Mode:       0o644,
			Size:       int64(len(data)),
			InlineData: data,
		})
	}
}

func applyFactoryEtc(entries map[string]RootEntry, st *store.Store, tree *composefs.MergedTree) error {
	factoryFiles, err := etc.CollectFactoryFromTree(st, tree)
	if err != nil {
		return fmt.Errorf("collecting factory /etc: %w", err)
	}
	for _, ff := range factoryFiles {
		dst := path.Clean("etc/" + strings.TrimPrefix(ff.RelPath, "/"))
		if ff.SymlinkTarget != "" {
			insertEntry(entries, RootEntry{
				Path:   dst,
				Type:   "symlink",
				Mode:   0o777,
				Target: ff.SymlinkTarget,
			})
			continue
		}
		mode := ff.Mode
		if mode == 0 {
			mode = 0o644
		}
		insertEntry(entries, RootEntry{
			Path:       dst,
			Type:       "reg",
			Mode:       mode,
			Size:       int64(len(ff.Content)),
			InlineData: ff.Content,
		})
	}
	return nil
}

func applyOverlayDir(entries map[string]RootEntry, overlayDir string) error {
	info, err := os.Stat(overlayDir)
	if err != nil {
		return fmt.Errorf("overlay directory %s: %w", overlayDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("overlay path %s is not a directory", overlayDir)
	}

	return filepath.WalkDir(overlayDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(overlayDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		clean := path.Clean(filepath.ToSlash(rel))
		if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			return fmt.Errorf("unsafe overlay entry path %q", rel)
		}

		// Preserve merged-/usr symlinks when an overlay contains bin/, sbin/, lib/, lib64/.
		if _, isRootSym := mergedUsrRootSymlinks[clean]; isRootSym {
			if d.IsDir() {
				return nil
			}
			clean = "usr/" + clean
		} else {
			for rootSym := range mergedUsrRootSymlinks {
				if strings.HasPrefix(clean, rootSym+"/") {
					clean = "usr/" + clean
					break
				}
			}
		}

		linfo, err := os.Lstat(p)
		if err != nil {
			return err
		}
		mode := linfo.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			tgt, err := os.Readlink(p)
			if err != nil {
				return err
			}
			insertEntry(entries, RootEntry{
				Path:   clean,
				Type:   "symlink",
				Mode:   0o777,
				Target: tgt,
			})
		case mode.IsDir():
			dirMode := uint32(mode.Perm())
			if mode&os.ModeSticky != 0 {
				dirMode |= 0o1000
			}
			if dirMode == 0 {
				dirMode = 0o755
			}
			insertEntry(entries, RootEntry{
				Path: clean,
				Type: "dir",
				Mode: dirMode,
			})
		case mode.IsRegular():
			regMode := uint32(mode.Perm())
			if mode&os.ModeSetuid != 0 {
				regMode |= 0o4000
			}
			if mode&os.ModeSetgid != 0 {
				regMode |= 0o2000
			}
			if regMode == 0 {
				regMode = 0o644
			}
			insertEntry(entries, RootEntry{
				Path:       clean,
				Type:       "reg",
				Mode:       regMode,
				Size:       linfo.Size(),
				ObjectPath: p,
			})
		default:
			return fmt.Errorf("unsupported file type in overlay at %q: %s", rel, mode)
		}
		return nil
	})
}

func storeEntryToRootEntry(st *store.Store, e store.Entry, clean string) (RootEntry, error) {
	switch e.Type {
	case "dir":
		mode := e.Mode
		if mode == 0 {
			mode = 0o755
		}
		return RootEntry{Path: clean, Type: "dir", Mode: mode}, nil
	case "symlink":
		return RootEntry{Path: clean, Type: "symlink", Mode: 0o777, Target: e.Target}, nil
	case "reg":
		objPath := st.ObjectPath(e.SHA256)
		mode := e.Mode
		if mode == 0 {
			mode = 0o644
		}
		return RootEntry{
			Path:       clean,
			Type:       "reg",
			Mode:       mode,
			Size:       e.Size,
			ObjectPath: objPath,
		}, nil
	default:
		return RootEntry{}, fmt.Errorf("unsupported store entry type %q at %q", e.Type, clean)
	}
}

func insertEntry(entries map[string]RootEntry, re RootEntry) {
	entries[re.Path] = re
	for dir := path.Dir(re.Path); dir != "." && dir != "/"; dir = path.Dir(dir) {
		if _, exists := entries[dir]; !exists {
			entries[dir] = RootEntry{Path: dir, Type: "dir", Mode: 0o755}
		}
	}
}

func sortedEntries(entries map[string]RootEntry) []RootEntry {
	out := make([]RootEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out
}
