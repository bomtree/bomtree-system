package etc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/store"
)

const (
	StateFormatVersion = 1
	DefaultStateDBName = "etc-state.db"
	DefaultSnapshots   = "etc-snapshots"
	FactoryEtcPrefix   = "usr/share/factory/etc/"
)

// StateDB tracks accepted factory baselines and pending upgrades for /etc files.
type StateDB struct {
	FormatVersion int                   `json:"format_version"`
	Files         map[string]FileRecord `json:"files"`
}

// FileRecord stores the baseline factory digest/content and any pending factory update
// preserved because an administrator modified the local /etc file.
type FileRecord struct {
	FactorySHA256         string `json:"factory_sha256"`
	Mode                  uint32 `json:"mode"`
	FactoryContent        string `json:"factory_content,omitempty"`         // base64
	SymlinkTarget         string `json:"symlink_target,omitempty"`          // for symlinks
	PendingFactorySHA256  string `json:"pending_factory_sha256,omitempty"`  // hex or symlink marker
	PendingMode           uint32 `json:"pending_mode,omitempty"`
	PendingFactoryContent string `json:"pending_factory_content,omitempty"` // base64
	PendingSymlinkTarget  string `json:"pending_symlink_target,omitempty"`
}

// FactoryFile describes a single default configuration entry sourced from /usr/share/factory/etc/.
type FactoryFile struct {
	RelPath       string // slash-separated path relative to /etc
	Mode          uint32
	Content       []byte
	SymlinkTarget string
}

// SyncStatus describes the action taken for a factory file during Sync.
type SyncStatus string

const (
	StatusInstalled         SyncStatus = "installed"
	StatusUpdated           SyncStatus = "updated"
	StatusUnchanged         SyncStatus = "unchanged"
	StatusConflictPreserved SyncStatus = "conflict_preserved"
	StatusRemoved           SyncStatus = "removed"
)

// SyncEntry reports the result for a single /etc path.
type SyncEntry struct {
	RelPath string     `json:"path"`
	Status  SyncStatus `json:"status"`
}

// SyncReport summarizes a Sync invocation.
type SyncReport struct {
	SnapshotDir string      `json:"snapshot_dir,omitempty"`
	Installed   int         `json:"installed"`
	Updated     int         `json:"updated"`
	Unchanged   int         `json:"unchanged"`
	Conflicts   int         `json:"conflicts"`
	Removed     int         `json:"removed,omitempty"`
	Entries     []SyncEntry `json:"entries,omitempty"`
}

// SyncOptions configures syncing factory defaults into etcDir.
type SyncOptions struct {
	EtcDir             string
	VarLibDir          string
	GenID              string
	SkipSnapshot       bool
	FactoryFiles       []FactoryFile
	RemoveTrackedPaths []string
}

// SnapshotInfo describes a stored per-generation /etc snapshot.
type SnapshotInfo struct {
	GenID     string    `json:"gen_id"`
	CreatedAt time.Time `json:"created_at"`
	FileCount int       `json:"file_count"`
	Path      string    `json:"path,omitempty"`
}

// StateDBPath returns the canonical path to etc-state.db under varLibDir.
func StateDBPath(varLibDir string) string {
	return filepath.Join(varLibDir, DefaultStateDBName)
}

// SnapshotsDir returns the canonical path to etc-snapshots under varLibDir.
func SnapshotsDir(varLibDir string) string {
	return filepath.Join(varLibDir, DefaultSnapshots)
}

// LoadState reads etc-state.db, returning an empty initialized DB if it does not yet exist.
func LoadState(dbPath string) (*StateDB, error) {
	data, err := os.ReadFile(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &StateDB{
				FormatVersion: StateFormatVersion,
				Files:         make(map[string]FileRecord),
			}, nil
		}
		return nil, err
	}
	var db StateDB
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", dbPath, err)
	}
	if db.Files == nil {
		db.Files = make(map[string]FileRecord)
	}
	if db.FormatVersion == 0 {
		db.FormatVersion = StateFormatVersion
	}
	return &db, nil
}

// SaveState atomically persists etc-state.db.
func SaveState(dbPath string, db *StateDB) error {
	if db.FormatVersion == 0 {
		db.FormatVersion = StateFormatVersion
	}
	if db.Files == nil {
		db.Files = make(map[string]FileRecord)
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(dbPath, data, 0o644)
}

func factoryHash(ff FactoryFile) string {
	if ff.SymlinkTarget != "" {
		sum := sha256.Sum256([]byte("symlink:" + ff.SymlinkTarget))
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(ff.Content)
	return hex.EncodeToString(sum[:])
}

func hashLocalPath(fullPath string) (digest string, content []byte, symlinkTarget string, exists bool, err error) {
	info, err := os.Lstat(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, "", false, nil
		}
		return "", nil, "", false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		tgt, err := os.Readlink(fullPath)
		if err != nil {
			return "", nil, "", true, err
		}
		sum := sha256.Sum256([]byte("symlink:" + tgt))
		return hex.EncodeToString(sum[:]), nil, tgt, true, nil
	}
	if info.IsDir() {
		return "", nil, "", true, fmt.Errorf("%s is a directory, expected regular file or symlink", fullPath)
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return "", nil, "", true, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), data, "", true, nil
}

func normalizeFileMode(m uint32) uint32 {
	if m == 0 {
		return 0o644
	}
	return m & 0o777
}

func validateRelPath(rel string) (string, error) {
	clean := path.Clean(filepath.ToSlash(strings.TrimPrefix(rel, "/")))
	if clean == "." || clean == "" || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("unsafe /etc relative path %q", rel)
	}
	return clean, nil
}

// CollectFactoryFromDir scans a directory tree representing /usr/share/factory/etc/.
func CollectFactoryFromDir(factoryDir string) ([]FactoryFile, error) {
	var files []FactoryFile
	if _, err := os.Stat(factoryDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	err := filepath.WalkDir(factoryDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(factoryDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			tgt, err := os.Readlink(p)
			if err != nil {
				return err
			}
			files = append(files, FactoryFile{
				RelPath:       slashRel,
				Mode:          0o777,
				SymlinkTarget: tgt,
			})
		case info.IsDir():
			return nil
		case info.Mode().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files = append(files, FactoryFile{
				RelPath: slashRel,
				Mode:    normalizeFileMode(uint32(info.Mode().Perm())),
				Content: data,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].RelPath < files[j].RelPath
	})
	return files, nil
}

// CollectFactoryFromTree extracts all usr/share/factory/etc/* entries from a merged closure tree
// backed by st's content-addressed object store.
func CollectFactoryFromTree(st *store.Store, tree *composefs.MergedTree) ([]FactoryFile, error) {
	if tree == nil {
		return nil, nil
	}
	var files []FactoryFile
	for _, e := range tree.Entries {
		if !strings.HasPrefix(e.Path, FactoryEtcPrefix) {
			continue
		}
		rel := strings.TrimPrefix(e.Path, FactoryEtcPrefix)
		if rel == "" {
			continue
		}
		switch e.Type {
		case "dir":
			continue
		case "symlink":
			files = append(files, FactoryFile{
				RelPath:       rel,
				Mode:          0o777,
				SymlinkTarget: e.Target,
			})
		case "reg":
			if st == nil {
				return nil, fmt.Errorf("store is required to read factory file %q", e.Path)
			}
			data, err := os.ReadFile(st.ObjectPath(e.SHA256))
			if err != nil {
				return nil, fmt.Errorf("reading factory blob for %s: %w", e.Path, err)
			}
			files = append(files, FactoryFile{
				RelPath: rel,
				Mode:    normalizeFileMode(e.Mode),
				Content: data,
			})
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].RelPath < files[j].RelPath
	})
	return files, nil
}

// Sync applies factory default files into opts.EtcDir using ucf-style baseline tracking.
// When opts.GenID is set and !opts.SkipSnapshot, etcDir is snapshotted first.
func Sync(opts SyncOptions) (*SyncReport, error) {
	if opts.EtcDir == "" || opts.VarLibDir == "" {
		return nil, fmt.Errorf("etc.Sync: EtcDir and VarLibDir are required")
	}
	if err := os.MkdirAll(opts.EtcDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.VarLibDir, 0o755); err != nil {
		return nil, err
	}

	rep := &SyncReport{}
	if opts.GenID != "" && !opts.SkipSnapshot {
		snapDir, err := Snapshot(opts.EtcDir, SnapshotsDir(opts.VarLibDir), opts.GenID)
		if err != nil {
			return nil, fmt.Errorf("snapshotting %s: %w", opts.EtcDir, err)
		}
		rep.SnapshotDir = snapDir
	}

	dbPath := StateDBPath(opts.VarLibDir)
	db, err := LoadState(dbPath)
	if err != nil {
		return nil, err
	}

	sorted := make([]FactoryFile, len(opts.FactoryFiles))
	copy(sorted, opts.FactoryFiles)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RelPath < sorted[j].RelPath
	})

	for _, ff := range sorted {
		rel, err := validateRelPath(ff.RelPath)
		if err != nil {
			return nil, err
		}
		ff.RelPath = rel
		newHash := factoryHash(ff)
		newMode := normalizeFileMode(ff.Mode)
		dst := filepath.Join(opts.EtcDir, filepath.FromSlash(rel))

		etcHash, _, _, exists, err := hashLocalPath(dst)
		if err != nil {
			return nil, fmt.Errorf("inspecting %s: %w", dst, err)
		}

		rec, tracked := db.Files[rel]

		if !exists {
			if err := installFactoryFile(dst, ff); err != nil {
				return nil, err
			}
			db.Files[rel] = makeFileRecord(newHash, newMode, ff)
			rep.Installed++
			rep.Entries = append(rep.Entries, SyncEntry{RelPath: rel, Status: StatusInstalled})
			continue
		}

		if tracked && newHash == rec.FactorySHA256 {
			// Factory file has not changed; clear any stale pending state.
			if rec.PendingFactorySHA256 != "" {
				rec.PendingFactorySHA256 = ""
				rec.PendingMode = 0
				rec.PendingFactoryContent = ""
				rec.PendingSymlinkTarget = ""
				db.Files[rel] = rec
			}
			rep.Unchanged++
			rep.Entries = append(rep.Entries, SyncEntry{RelPath: rel, Status: StatusUnchanged})
			continue
		}

		if etcHash == newHash || (tracked && etcHash == rec.FactorySHA256) {
			if etcHash != newHash {
				if err := installFactoryFile(dst, ff); err != nil {
					return nil, err
				}
			}
			db.Files[rel] = makeFileRecord(newHash, newMode, ff)
			if tracked && etcHash != newHash {
				rep.Updated++
				rep.Entries = append(rep.Entries, SyncEntry{RelPath: rel, Status: StatusUpdated})
			} else {
				rep.Unchanged++
				rep.Entries = append(rep.Entries, SyncEntry{RelPath: rel, Status: StatusUnchanged})
			}
			continue
		}

		// Local admin edits differ from factory baseline and factory shipped a new version.
		// Preserve local file untouched and record pending upgrade for 3-way diff/merge.
		if !tracked {
			rec = FileRecord{
				FactorySHA256: etcHash,
				Mode:          newMode,
			}
		}
		rec.PendingFactorySHA256 = newHash
		rec.PendingMode = newMode
		if ff.SymlinkTarget != "" {
			rec.PendingFactoryContent = ""
			rec.PendingSymlinkTarget = ff.SymlinkTarget
		} else {
			rec.PendingFactoryContent = base64.StdEncoding.EncodeToString(ff.Content)
			rec.PendingSymlinkTarget = ""
		}
		db.Files[rel] = rec
		rep.Conflicts++
		rep.Entries = append(rep.Entries, SyncEntry{RelPath: rel, Status: StatusConflictPreserved})
	}

	if len(opts.RemoveTrackedPaths) > 0 {
		present := make(map[string]bool, len(sorted))
		for _, ff := range sorted {
			present[ff.RelPath] = true
		}
		toRemove := make([]string, 0, len(opts.RemoveTrackedPaths))
		seenRemove := make(map[string]bool, len(opts.RemoveTrackedPaths))
		for _, rawRel := range opts.RemoveTrackedPaths {
			rel, err := validateRelPath(rawRel)
			if err != nil {
				return nil, err
			}
			if present[rel] || seenRemove[rel] {
				continue
			}
			seenRemove[rel] = true
			toRemove = append(toRemove, rel)
		}
		sort.Strings(toRemove)
		for _, rel := range toRemove {
			rec, tracked := db.Files[rel]
			if !tracked {
				continue
			}
			dst := filepath.Join(opts.EtcDir, filepath.FromSlash(rel))
			etcHash, _, _, exists, err := hashLocalPath(dst)
			if err != nil {
				return nil, fmt.Errorf("inspecting %s: %w", dst, err)
			}
			if !exists {
				delete(db.Files, rel)
				continue
			}
			if etcHash == rec.FactorySHA256 {
				if err := os.Remove(dst); err != nil {
					return nil, fmt.Errorf("removing %s: %w", dst, err)
				}
				delete(db.Files, rel)
				rep.Removed++
				rep.Entries = append(rep.Entries, SyncEntry{RelPath: rel, Status: StatusRemoved})
			} else {
				// Admin modified the managed path; leave it untouched and release ownership.
				delete(db.Files, rel)
			}
		}
	}

	if err := SaveState(dbPath, db); err != nil {
		return nil, err
	}
	return rep, nil
}

// SyncFromTree extracts usr/share/factory/etc/* from tree and syncs it into etcDir.
func SyncFromTree(st *store.Store, tree *composefs.MergedTree, etcDir, varLibDir, genID string) (*SyncReport, error) {
	return SyncFromTreeWithExtras(st, tree, etcDir, varLibDir, genID, nil, nil)
}

// SyncFromTreeWithExtras extracts usr/share/factory/etc/* from tree, merges extraFiles
// (overriding any matching RelPath), and syncs the result into etcDir while optionally
// removing unmodified tracked paths in removeTracked.
func SyncFromTreeWithExtras(
	st *store.Store,
	tree *composefs.MergedTree,
	etcDir, varLibDir, genID string,
	extraFiles []FactoryFile,
	removeTracked []string,
) (*SyncReport, error) {
	files, err := CollectFactoryFromTree(st, tree)
	if err != nil {
		return nil, err
	}
	if len(extraFiles) > 0 {
		byPath := make(map[string]FactoryFile, len(files)+len(extraFiles))
		for _, ff := range files {
			byPath[ff.RelPath] = ff
		}
		for _, ff := range extraFiles {
			rel, err := validateRelPath(ff.RelPath)
			if err != nil {
				return nil, err
			}
			ff.RelPath = rel
			byPath[rel] = ff
		}
		files = make([]FactoryFile, 0, len(byPath))
		for _, ff := range byPath {
			files = append(files, ff)
		}
		sort.Slice(files, func(i, j int) bool {
			return files[i].RelPath < files[j].RelPath
		})
	}
	return Sync(SyncOptions{
		EtcDir:             etcDir,
		VarLibDir:          varLibDir,
		GenID:              genID,
		FactoryFiles:       files,
		RemoveTrackedPaths: removeTracked,
	})
}

func makeFileRecord(hash string, mode uint32, ff FactoryFile) FileRecord {
	rec := FileRecord{
		FactorySHA256: hash,
		Mode:          mode,
	}
	if ff.SymlinkTarget != "" {
		rec.SymlinkTarget = ff.SymlinkTarget
	} else {
		rec.FactoryContent = base64.StdEncoding.EncodeToString(ff.Content)
	}
	return rec
}

func installFactoryFile(dst string, ff FactoryFile) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if ff.SymlinkTarget != "" {
		tmp := dst + ".bomtree-tmp"
		_ = os.Remove(tmp)
		if err := os.Symlink(ff.SymlinkTarget, tmp); err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	return writeFileAtomic(dst, ff.Content, os.FileMode(normalizeFileMode(ff.Mode)))
}

// Snapshot copies etcDir into <snapshotsDir>/<genID>/files/ atomically and writes snapshot.json.
func Snapshot(etcDir, snapshotsDir, genID string) (string, error) {
	if genID == "" {
		return "", fmt.Errorf("etc.Snapshot: genID is required")
	}
	safeGen := store.SafeName(genID)
	if err := os.MkdirAll(snapshotsDir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(snapshotsDir, safeGen)
	tmpDir, err := os.MkdirTemp(snapshotsDir, ".snap-*")
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	filesRoot := filepath.Join(tmpDir, "files")
	if err := os.MkdirAll(filesRoot, 0o755); err != nil {
		return "", err
	}

	count, err := copyTree(etcDir, filesRoot)
	if err != nil {
		return "", err
	}

	meta := SnapshotInfo{
		GenID:     genID,
		CreatedAt: time.Now().UTC(),
		FileCount: count,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return "", err
	}
	metaBytes = append(metaBytes, '\n')
	if err := os.WriteFile(filepath.Join(tmpDir, "snapshot.json"), metaBytes, 0o644); err != nil {
		return "", err
	}

	// Replace any existing snapshot with the same ID atomically.
	backup := ""
	if _, err := os.Stat(dst); err == nil {
		backup = dst + ".old-" + fmt.Sprintf("%d", time.Now().UnixNano())
		if err := os.Rename(dst, backup); err != nil {
			return "", err
		}
	}
	if err := os.Rename(tmpDir, dst); err != nil {
		if backup != "" {
			_ = os.Rename(backup, dst)
		}
		return "", err
	}
	if backup != "" {
		_ = os.RemoveAll(backup)
	}
	cleanup = false
	return dst, nil
}

// RestoreSnapshot replaces the contents of etcDir with snapshot <snapshotsDir>/<genID>/files/.
func RestoreSnapshot(snapshotsDir, genID, etcDir string) error {
	safeGen := store.SafeName(genID)
	srcFiles := filepath.Join(snapshotsDir, safeGen, "files")
	info, err := os.Stat(srcFiles)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("etc snapshot %q not found at %s", genID, srcFiles)
	}
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		return err
	}

	// Collect snapshot relative paths so extra files in etcDir can be removed cleanly.
	snapPaths := make(map[string]bool)
	err = filepath.WalkDir(srcFiles, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcFiles, p)
		if err != nil {
			return err
		}
		if rel != "." {
			snapPaths[rel] = true
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Remove entries in etcDir that are not present in the snapshot (deepest first).
	var toRemove []string
	err = filepath.WalkDir(etcDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(etcDir, p)
		if err != nil {
			return err
		}
		if rel != "." && !snapPaths[rel] {
			toRemove = append(toRemove, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(toRemove, func(i, j int) bool {
		return len(toRemove[i]) > len(toRemove[j])
	})
	for _, p := range toRemove {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}

	// Copy snapshot entries back into etcDir.
	_, err = copyTree(srcFiles, etcDir)
	return err
}

// ListSnapshots lists stored /etc snapshots sorted by creation time ascending.
func ListSnapshots(snapshotsDir string) ([]SnapshotInfo, error) {
	entries, err := os.ReadDir(snapshotsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []SnapshotInfo
	for _, de := range entries {
		if !de.IsDir() || strings.HasPrefix(de.Name(), ".") {
			continue
		}
		metaPath := filepath.Join(snapshotsDir, de.Name(), "snapshot.json")
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var info SnapshotInfo
		if err := json.Unmarshal(data, &info); err != nil {
			continue
		}
		info.Path = filepath.Join(snapshotsDir, de.Name())
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].GenID < out[j].GenID
	})
	return out, nil
}

func copyTree(srcRoot, dstRoot string) (int, error) {
	count := 0
	if _, err := os.Stat(srcRoot); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	err := filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, walkErr error) error {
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
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_ = os.RemoveAll(target)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(link, target); err != nil {
				return err
			}
			count++
		case info.IsDir():
			if err := os.MkdirAll(target, info.Mode().Perm()); err != nil {
				return err
			}
			if err := os.Chmod(target, info.Mode().Perm()); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := writeFileAtomic(target, data, info.Mode().Perm()); err != nil {
				return err
			}
			count++
		}
		return nil
	})
	return count, err
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bomtree-etc-*")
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
	// Replace symlinks cleanly via atomic rename.
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
