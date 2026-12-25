package composefs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/store"
)

// MergedTree is the deduplicated in-memory view of one or more package manifests,
// ready to compile into a single EROFS .cfs image or materialize into a fallback /usr tree.
type MergedTree struct {
	ClosureHash       string        `json:"closure_hash"` // sha256:<hex>
	Entries           []store.Entry `json:"entries"`
	SymlinksGenerated int           `json:"symlinks_generated"`
	LibConflicts      []string      `json:"lib_conflicts,omitempty"`
}

// ClosureHash computes the deterministic sha256:<hex> hash over the sorted manifest OutputHashes.
func ClosureHash(manifests []*store.Manifest) string {
	hashes := make([]string, len(manifests))
	for i, m := range manifests {
		hashes[i] = m.OutputHash
	}
	sort.Strings(hashes)
	raw, _ := json.Marshal(hashes)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// MergeManifests merges multiple package manifests purely in memory (zero disk stat calls),
// verifies there are no conflicting non-identical file paths, and synthesizes standard
// /usr/lib/<soname> symlinks for unconflicted libraries under /usr/lib/bomtree/<pkg>-<hash>/.
func MergeManifests(manifests []*store.Manifest) (*MergedTree, error) {
	type ownedEntry struct {
		entry store.Entry
		owner string
	}
	merged := make(map[string]ownedEntry)

	// Sort manifests deterministically for reproducible error messages and merge order.
	sorted := make([]*store.Manifest, len(manifests))
	copy(sorted, manifests)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].OutputHash != sorted[j].OutputHash {
			return sorted[i].OutputHash < sorted[j].OutputHash
		}
		return sorted[i].Package < sorted[j].Package
	})

	for _, m := range sorted {
		owner := fmt.Sprintf("%s:%s(%s)", m.Package, m.Version, m.Output)
		for _, e := range m.Entries {
			clean := path.Clean(filepath.ToSlash(e.Path))
			if clean == "." || clean == "" {
				continue
			}
			if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
				return nil, fmt.Errorf("unsafe entry path %q in %s", e.Path, owner)
			}
			e.Path = clean

			if prev, exists := merged[clean]; exists {
				if prev.entry.Type == "dir" && e.Type == "dir" {
					continue
				}
				if entriesEqual(prev.entry, e) {
					continue
				}
				return nil, fmt.Errorf("path conflict at %q between %s and %s", clean, prev.owner, owner)
			}
			merged[clean] = ownedEntry{entry: e, owner: owner}

			// Ensure all ancestor directories exist.
			for dir := path.Dir(clean); dir != "." && dir != "/"; dir = path.Dir(dir) {
				if _, ok := merged[dir]; !ok {
					merged[dir] = ownedEntry{
						entry: store.Entry{Path: dir, Type: "dir", Mode: 0o755},
						owner: owner,
					}
				}
			}
		}
	}

	// Scan usr/lib/bomtree/<pkg>-<hash>/<soname> to synthesize /usr/lib/<soname> symlinks
	// for every unconflicted shared library (leaving conflicted variants isolated via DT_RUNPATH).
	type libCandidate struct {
		soname string
		target string // relative to usr/lib, e.g. "bomtree/libgreet-abc123/libgreet.so.1"
	}
	candidates := make(map[string][]libCandidate)
	for p, oe := range merged {
		if !strings.HasPrefix(p, "usr/lib/bomtree/") {
			continue
		}
		if oe.entry.Type != "reg" && oe.entry.Type != "symlink" {
			continue
		}
		rest := strings.TrimPrefix(p, "usr/lib/bomtree/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 {
			continue
		}
		libDirName, soname := parts[0], parts[1]
		if !strings.HasSuffix(soname, ".so") && !strings.Contains(soname, ".so.") {
			continue
		}
		relTarget := "bomtree/" + libDirName + "/" + soname
		candidates[soname] = append(candidates[soname], libCandidate{soname: soname, target: relTarget})
	}

	var sonames []string
	for s := range candidates {
		sonames = append(sonames, s)
	}
	sort.Strings(sonames)

	symlinksGenerated := 0
	var conflicts []string
	for _, soname := range sonames {
		list := candidates[soname]
		// Deduplicate identical targets.
		seenTgt := make(map[string]bool)
		var unique []libCandidate
		for _, c := range list {
			if !seenTgt[c.target] {
				seenTgt[c.target] = true
				unique = append(unique, c)
			}
		}
		dstPath := "usr/lib/" + soname
		if len(unique) > 1 {
			conflicts = append(conflicts, soname)
			continue
		}
		if _, exists := merged[dstPath]; exists {
			continue
		}
		merged[dstPath] = ownedEntry{
			entry: store.Entry{
				Path:   dstPath,
				Type:   "symlink",
				Mode:   0o777,
				Target: unique[0].target,
			},
			owner: "composefs:auto-symlink",
		}
		symlinksGenerated++
	}

	entries := make([]store.Entry, 0, len(merged))
	for _, oe := range merged {
		entries = append(entries, oe.entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	return &MergedTree{
		ClosureHash:       ClosureHash(sorted),
		Entries:           entries,
		SymlinksGenerated: symlinksGenerated,
		LibConflicts:      conflicts,
	}, nil
}

func entriesEqual(a, b store.Entry) bool {
	return a.Type == b.Type &&
		a.Mode == b.Mode &&
		a.Size == b.Size &&
		a.SHA256 == b.SHA256 &&
		a.Target == b.Target
}

// MaterializeUsrTree builds an unprivileged fallback /usr directory at <st.Root>/env/<hash>.dir
// (stripping the leading "usr/" prefix so the directory can be bind-mounted directly at /usr).
// Returns cache hit immediately if the directory already exists.
func MaterializeUsrTree(st *store.Store, manifests []*store.Manifest) (usrDir string, tree *MergedTree, cacheHit bool, err error) {
	tree, err = MergeManifests(manifests)
	if err != nil {
		return "", nil, false, err
	}
	envDir := filepath.Join(st.Root, "env")
	if err := os.MkdirAll(envDir, 0o755); err != nil {
		return "", nil, false, err
	}
	usrDir = filepath.Join(envDir, store.TrimHashPrefix(tree.ClosureHash)+".dir")
	if info, statErr := os.Stat(usrDir); statErr == nil && info.IsDir() {
		return usrDir, tree, true, nil
	}

	tmpDir, err := os.MkdirTemp(filepath.Join(st.Root, "tmp"), "envdir-")
	if err != nil {
		return "", nil, false, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	var stripped []store.Entry
	for _, e := range tree.Entries {
		if e.Path == "usr" {
			continue
		}
		if strings.HasPrefix(e.Path, "usr/") {
			copyE := e
			copyE.Path = strings.TrimPrefix(e.Path, "usr/")
			stripped = append(stripped, copyE)
		}
	}
	matManifest := &store.Manifest{
		Kind:    "binary",
		Package: "closure",
		Version: "env",
		Output:  "out",
		Entries: stripped,
	}
	if err := st.MaterializeManifest(matManifest, tmpDir); err != nil {
		return "", nil, false, err
	}
	if err := os.Rename(tmpDir, usrDir); err != nil {
		if info, statErr := os.Stat(usrDir); statErr == nil && info.IsDir() {
			return usrDir, tree, true, nil
		}
		return "", nil, false, err
	}
	cleanup = false
	return usrDir, tree, false, nil
}
