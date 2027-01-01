package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
)

const FormatVersion = 1

// Store manages the content-addressed Bomtree store (/bomtree or ~/.local/share/bomtree).
type Store struct {
	Root string
}

// New returns a Store rooted at root.
func New(root string) *Store {
	return &Store{Root: root}
}

// Entry describes a single normalized filesystem entry inside a source or package manifest.
// Timestamps are intentionally omitted for determinism.
type Entry struct {
	Path   string `json:"path"`             // slash-separated path relative to manifest root
	Type   string `json:"type"`             // "reg", "dir", or "symlink"
	Mode   uint32 `json:"mode"`             // normalized mode (reg: 0644/0755, dir: 0755, symlink: 0777)
	Size   int64  `json:"size,omitempty"`   // byte size for regular files
	SHA256 string `json:"sha256,omitempty"` // lowercase hex digest for regular files
	Target string `json:"target,omitempty"` // link target for symlinks
}

// Manifest indexes a Phase 1 source tree or a Phase 2 content-addressed output split.
type Manifest struct {
	FormatVersion int     `json:"format_version"`
	Kind          string  `json:"kind"` // "source" or "binary"
	Package       string  `json:"package"`
	Version       string  `json:"version"`
	Output        string  `json:"output"` // "src", "out", "dev", "doc", or "debug"
	TargetOS      string  `json:"target_os"`
	TargetArch    string  `json:"target_arch,omitempty"`
	License       string  `json:"license,omitempty"`
	PURL          string  `json:"purl,omitempty"`
	LibDir        string  `json:"lib_dir,omitempty"` // e.g. /usr/lib/bomtree/<pkg>-<hash>
	Entries       []Entry `json:"entries"`
	OutputHash    string  `json:"output_hash"` // sha256:<hex>
}

// Signature records an algorithm-agile builder attestation over a Realisation payload
// (default: post-quantum hybrid ed25519+ml-dsa-65).
type Signature struct {
	BuilderID string `json:"builder_id"`
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	Sig       string `json:"sig"` // algorithm-prefixed signature string
}

// Realisation maps an input_hash (and effective_input_hash) to content-addressed output hashes.
type Realisation struct {
	FormatVersion      int               `json:"format_version"`
	InputHash          string            `json:"input_hash"`
	EffectiveInputHash string            `json:"effective_input_hash,omitempty"`
	Package            string            `json:"package"`
	Version            string            `json:"version"`
	TargetOS           string            `json:"target_os"`
	TargetArch         string            `json:"target_arch"`
	Outputs            map[string]string `json:"outputs"` // output name -> sha256:<output_hash>
	Signatures         []Signature       `json:"signatures,omitempty"`
}

// TrimHashPrefix strips a "sha256:" prefix if present and returns lowercase hex.
func TrimHashPrefix(h string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "sha256:")
}

// SafeName sanitizes a package or version string for use in manifest filenames.
func SafeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// EnsureDirs creates the standard store subdirectories.
func (s *Store) EnsureDirs() error {
	for _, sub := range []string{"objects", "src", "pkg", "realisations", "tmp", "bootstrap"} {
		if err := os.MkdirAll(filepath.Join(s.Root, sub), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// BootstrapBaseMeta records the persisted pure-native bootstrap base for an architecture.
type BootstrapBaseMeta struct {
	FormatVersion int               `json:"format_version"`
	Arch          string            `json:"arch"`
	Stage         int               `json:"stage"`
	Verified      bool              `json:"verified"`
	FromCache     bool              `json:"from_cache,omitempty"`
	Packages      map[string]string `json:"packages"`                 // pkg name -> out output_hash
	Realisations  []string          `json:"realisations,omitempty"`   // committed input_hashes
	ShellPackages []string          `json:"shell_packages,omitempty"` // ordered out hashes for interactive shell fallback (bash, ncurses, glibc, busybox)
}

// BootstrapDir returns <store>/bootstrap/<arch>.
func (s *Store) BootstrapDir(arch string) string {
	return filepath.Join(s.Root, "bootstrap", SafeName(arch))
}

// BootstrapUsrDir returns <store>/bootstrap/<arch>/usr.
func (s *Store) BootstrapUsrDir(arch string) string {
	return filepath.Join(s.BootstrapDir(arch), "usr")
}

// BootstrapMetaPath returns <store>/bootstrap/<arch>/base.json.
func (s *Store) BootstrapMetaPath(arch string) string {
	return filepath.Join(s.BootstrapDir(arch), "base.json")
}

// ReadBootstrapBase reads and parses <store>/bootstrap/<arch>/base.json.
func (s *Store) ReadBootstrapBase(arch string) (*BootstrapBaseMeta, error) {
	raw, err := os.ReadFile(s.BootstrapMetaPath(arch))
	if err != nil {
		return nil, err
	}
	var meta BootstrapBaseMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("parsing bootstrap metadata for %s: %w", arch, err)
	}
	return &meta, nil
}

// WriteBootstrapBase atomically writes <store>/bootstrap/<arch>/base.json.
func (s *Store) WriteBootstrapBase(arch string, meta *BootstrapBaseMeta) error {
	if meta.FormatVersion == 0 {
		meta.FormatVersion = FormatVersion
	}
	if meta.Arch == "" {
		meta.Arch = arch
	}
	return s.writeJSONAtomic(s.BootstrapMetaPath(arch), meta)
}

// ObjectPath returns the sharded path for a lowercase hex SHA-256 object hash.
func (s *Store) ObjectPath(sha256Hex string) string {
	h := TrimHashPrefix(sha256Hex)
	if len(h) < 2 {
		return filepath.Join(s.Root, "objects", h)
	}
	return filepath.Join(s.Root, "objects", h[:2], h)
}

// HasBlob reports whether an object with sha256Hex exists in the store.
func (s *Store) HasBlob(sha256Hex string) bool {
	h := TrimHashPrefix(sha256Hex)
	if len(h) != 64 {
		return false
	}
	info, err := os.Stat(s.ObjectPath(h))
	return err == nil && info.Mode().IsRegular()
}

// PutBlob streams r into a temp file, hashes it with SHA-256, sets mode 0444,
// and atomically commits it into objects/<xx>/<sha256>.
func (s *Store) PutBlob(r io.Reader) (sha256Hex string, size int64, err error) {
	if err := s.EnsureDirs(); err != nil {
		return "", 0, err
	}
	tmpPath, err := s.tempFilePath("blob-")
	if err != nil {
		return "", 0, err
	}
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", 0, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), r)
	if err != nil {
		_ = f.Close()
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}

	sum := hex.EncodeToString(hasher.Sum(nil))
	dst := s.ObjectPath(sum)
	if s.HasBlob(sum) {
		return sum, n, nil
	}
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		if s.HasBlob(sum) {
			return sum, n, nil
		}
		return "", 0, err
	}
	cleanup = false
	return sum, n, nil
}

// PutVerifiedBlob streams r into a temporary file, verifies its SHA-256 matches
// expectedSHA256 before committing it into objects/, and deletes the temp file on mismatch.
func (s *Store) PutVerifiedBlob(r io.Reader, expectedSHA256 string) (size int64, err error) {
	want := TrimHashPrefix(expectedSHA256)
	if err := s.EnsureDirs(); err != nil {
		return 0, err
	}
	tmpPath, err := s.tempFilePath("blob-")
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), r)
	if err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}

	got := hex.EncodeToString(hasher.Sum(nil))
	if got != want {
		return 0, fmt.Errorf("tampered blob: got sha256:%s, expected sha256:%s", got, want)
	}
	if s.HasBlob(want) {
		return n, nil
	}
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return 0, err
	}
	dst := s.ObjectPath(want)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		if s.HasBlob(want) {
			return n, nil
		}
		return 0, err
	}
	cleanup = false
	return n, nil
}

// PutBlobFromFile ingests a local file into objects/.
func (s *Store) PutBlobFromFile(path string) (sha256Hex string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return s.PutBlob(f)
}

// ComputeEntriesHash computes the canonical sha256:<hex> hash over sorted Entries.
func ComputeEntriesHash(entries []Entry) (string, error) {
	sorted := make([]Entry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Path < sorted[j].Path
	})
	raw, err := json.Marshal(sorted)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ComputeOutputHash computes the content-addressed OutputHash solely from m.Entries.
func (m *Manifest) ComputeOutputHash() (string, error) {
	return ComputeEntriesHash(m.Entries)
}

// CheckCaseCollisions detects manifest entries whose slash-separated paths collide
// when lowercased (unsafe on default case-insensitive macOS APFS volumes).
func CheckCaseCollisions(entries []Entry) error {
	seen := make(map[string]string, len(entries))
	for _, e := range entries {
		lower := strings.ToLower(e.Path)
		if prev, exists := seen[lower]; exists && prev != e.Path {
			return fmt.Errorf("case-only filename collision between %q and %q; use a case-sensitive APFS volume for the Bomtree store", prev, e.Path)
		}
		seen[lower] = e.Path
	}
	return nil
}

// IngestDir walks rootDir, stores every regular file blob in objects/, normalizes modes,
// omits timestamps, sorts entries, and returns the entries plus canonical sha256:<hex> tree hash.
func (s *Store) IngestDir(rootDir string) ([]Entry, string, error) {
	if err := s.EnsureDirs(); err != nil {
		return nil, "", err
	}

	var entries []Entry
	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(rootDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if runtime.GOOS == "darwin" && d.Name() == ".DS_Store" {
			return nil
		}
		slashRel := filepath.ToSlash(rel)

		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			entries = append(entries, Entry{
				Path:   slashRel,
				Type:   "symlink",
				Mode:   0o777,
				Target: target,
			})
		case mode.IsDir():
			entries = append(entries, Entry{
				Path: slashRel,
				Type: "dir",
				Mode: 0o755,
			})
		case mode.IsRegular():
			digest, size, err := s.PutBlobFromFile(p)
			if err != nil {
				return err
			}
			normMode := uint32(0o644)
			if mode.Perm()&0o111 != 0 {
				normMode = 0o755
				if mode&os.ModeSetuid != 0 {
					normMode |= 0o4000
				}
			}
			entries = append(entries, Entry{
				Path:   slashRel,
				Type:   "reg",
				Mode:   normMode,
				Size:   size,
				SHA256: digest,
			})
		default:
			return fmt.Errorf("unsupported file type at %q: %s", slashRel, mode)
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}

	if runtime.GOOS == "darwin" {
		if err := CheckCaseCollisions(entries); err != nil {
			return nil, "", err
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	treeHash, err := ComputeEntriesHash(entries)
	if err != nil {
		return nil, "", err
	}
	return entries, treeHash, nil
}

// WriteSrcManifest writes a verified Phase 1 source manifest into src/.
func (s *Store) WriteSrcManifest(m *Manifest) (string, error) {
	if m.OutputHash == "" {
		return "", fmt.Errorf("source manifest missing output_hash")
	}
	if m.FormatVersion == 0 {
		m.FormatVersion = FormatVersion
	}
	if m.Kind == "" {
		m.Kind = "source"
	}
	if m.Output == "" {
		m.Output = "src"
	}
	sort.Slice(m.Entries, func(i, j int) bool {
		return m.Entries[i].Path < m.Entries[j].Path
	})
	filename := fmt.Sprintf("%s-%s-%s.manifest",
		TrimHashPrefix(m.OutputHash), SafeName(m.Package), SafeName(m.Version))
	dst := filepath.Join(s.Root, "src", filename)
	if err := s.writeJSONAtomic(dst, m); err != nil {
		return "", err
	}
	return dst, nil
}

// FindSrcManifest looks up a cached Phase 1 source manifest by hash, package, and version.
func (s *Store) FindSrcManifest(hashHex, pkg, ver string) (*Manifest, error) {
	h := TrimHashPrefix(hashHex)
	filename := fmt.Sprintf("%s-%s-%s.manifest", h, SafeName(pkg), SafeName(ver))
	p := filepath.Join(s.Root, "src", filename)
	return ReadManifest(p)
}

// WritePkgManifest writes a content-addressed Phase 2 output manifest into pkg/.
func (s *Store) WritePkgManifest(m *Manifest) (string, error) {
	if m.FormatVersion == 0 {
		m.FormatVersion = FormatVersion
	}
	if m.Kind == "" {
		m.Kind = "binary"
	}
	if m.Output == "" {
		m.Output = "out"
	}
	sort.Slice(m.Entries, func(i, j int) bool {
		return m.Entries[i].Path < m.Entries[j].Path
	})
	if m.OutputHash == "" {
		h, err := m.ComputeOutputHash()
		if err != nil {
			return "", err
		}
		m.OutputHash = h
	}
	filename := fmt.Sprintf("%s-%s-%s-%s.manifest",
		TrimHashPrefix(m.OutputHash), SafeName(m.Package), SafeName(m.Version), SafeName(m.Output))
	dst := filepath.Join(s.Root, "pkg", filename)
	if err := s.writeJSONAtomic(dst, m); err != nil {
		return "", err
	}
	return dst, nil
}

// ReadPkgManifestByHash locates and reads a package manifest in pkg/ matching outputHash and output split name.
func (s *Store) ReadPkgManifestByHash(outputHash, out string) (*Manifest, error) {
	prefix := TrimHashPrefix(outputHash) + "-"
	suffix := "-" + SafeName(out) + ".manifest"
	dir := filepath.Join(s.Root, "pkg")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, de := range entries {
		name := de.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
			return ReadManifest(filepath.Join(dir, name))
		}
	}
	return nil, os.ErrNotExist
}

// ReadManifest reads a JSON manifest file from disk.
func ReadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing manifest %s: %w", path, err)
	}
	return &m, nil
}

// VerifyManifestBlobs ensures every regular file referenced by m exists in objects/.
func (s *Store) VerifyManifestBlobs(m *Manifest) error {
	for _, e := range m.Entries {
		if e.Type == "reg" {
			if !s.HasBlob(e.SHA256) {
				return fmt.Errorf("missing object blob %s for %s:%s (%s)", e.SHA256, m.Package, m.Version, e.Path)
			}
		}
	}
	return nil
}

// MaterializeManifest reconstructs m's directory tree under destDir from objects/.
// Non-executable regular files are hardlinked (falling back to copy on EXDEV).
// Executable regular files are copied and chmod 0755 so immutable 0444 store objects are never mutated.
func (s *Store) MaterializeManifest(m *Manifest, destDir string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest := filepath.Clean(destDir)

	if runtime.GOOS == "darwin" {
		if err := CheckCaseCollisions(m.Entries); err != nil {
			return err
		}
	}

	// Sort so parent directories are created before children.
	entries := make([]Entry, len(m.Entries))
	copy(entries, m.Entries)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	for _, e := range entries {
		if strings.HasPrefix(e.Path, "/") || e.Path == ".." || strings.HasPrefix(e.Path, "../") {
			return fmt.Errorf("unsafe manifest entry path %q", e.Path)
		}
		target := filepath.Join(cleanDest, filepath.FromSlash(e.Path))
		rel, err := filepath.Rel(cleanDest, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("manifest entry %q escapes %s", e.Path, destDir)
		}

		switch e.Type {
		case "dir":
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case "symlink":
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(e.Target, target); err != nil {
				return err
			}
		case "reg":
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			objPath := s.ObjectPath(e.SHA256)
			_ = os.Remove(target)
			if e.Mode&0o111 == 0 {
				if err := os.Link(objPath, target); err == nil {
					continue
				} else if !errors.Is(err, syscall.EXDEV) && !errors.Is(err, syscall.EPERM) {
					return fmt.Errorf("linking %s -> %s: %w", objPath, target, err)
				}
			}
			// Copy executable files (or fallback when hardlink isn't possible) so objects/ stays 0444.
			mode := os.FileMode(0o644)
			if e.Mode&0o111 != 0 {
				mode = 0o755
				if e.Mode&0o4000 != 0 {
					mode |= os.ModeSetuid
				}
			}
			if err := copyFile(objPath, target, mode); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported entry type %q for %q", e.Type, e.Path)
		}
	}
	return nil
}

// WriteRealisation writes a realisation mapping under realisations/<inputHashHex>.json.
func (s *Store) WriteRealisation(inputHash string, r *Realisation) error {
	if r.FormatVersion == 0 {
		r.FormatVersion = FormatVersion
	}
	dst := filepath.Join(s.Root, "realisations", TrimHashPrefix(inputHash)+".json")
	return s.writeJSONAtomic(dst, r)
}

// ReadRealisation reads a realisation mapping for inputHash.
func (s *Store) ReadRealisation(inputHash string) (*Realisation, error) {
	p := filepath.Join(s.Root, "realisations", TrimHashPrefix(inputHash)+".json")
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var r Realisation
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parsing realisation %s: %w", p, err)
	}
	return &r, nil
}

// CanonicalRealisationPayload returns the deterministic bytes signed by builder keys.
func CanonicalRealisationPayload(r *Realisation) ([]byte, error) {
	payload := struct {
		InputHash string            `json:"input_hash"`
		Outputs   map[string]string `json:"outputs"`
	}{
		InputHash: r.InputHash,
		Outputs:   r.Outputs,
	}
	return json.Marshal(payload)
}

func (s *Store) writeJSONAtomic(dst string, v any) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(s.Root, "tmp"), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmpPath, err := s.tempFilePath("json-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Store) tempFilePath(prefix string) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	return filepath.Join(s.Root, "tmp", prefix+hex.EncodeToString(rnd[:])), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode.Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// Apply full mode (including os.ModeSetuid) after writes finish so the kernel
	// does not clear S_ISUID and umask does not strip requested bits.
	return os.Chmod(dst, mode)
}
