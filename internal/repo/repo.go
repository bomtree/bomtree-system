package repo

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/bomtree/bomtree-system/internal/ref"
)

const DefaultBomtreeRepoURL = "https://github.com/bomtree/bomtree.git"
const DefaultBomtreeRepoRev = "daily"

// ResolvedRepo represents a pinned, locally materialized Git repository tree.
type ResolvedRepo struct {
	Alias        string `json:"alias,omitempty"`
	URL          string `json:"url"`
	Rev          string `json:"rev,omitempty"`
	CommitPrefix string `json:"commit_prefix,omitempty"`
	CommitSHA    string `json:"commit_sha"`
	TreeDir      string `json:"-"`
}

// Manager handles Git partial clones, revision/tag-prefix resolution, and /bomtree/repos/ caching.
type Manager struct {
	StoreDir string
	Aliases  map[string]string
	mu       sync.Mutex
	fetched  map[string]bool
}

// NewManager creates a repository manager backed by storeDir.
func NewManager(storeDir string, aliases map[string]string) *Manager {
	merged := map[string]string{
		"bomtree": DefaultBomtreeRepoURL,
	}
	for k, v := range aliases {
		merged[k] = v
	}
	return &Manager{
		StoreDir: storeDir,
		Aliases:  merged,
		fetched:  make(map[string]bool),
	}
}

// ResolveURL resolves a repo alias, github: shorthand, URL, or local path into a canonical Git URL.
func (m *Manager) ResolveURL(repoSpec string) (alias, url string, err error) {
	if repoSpec == "" {
		return "", "", fmt.Errorf("empty repository specifier")
	}
	if m != nil {
		if target, ok := m.Aliases[repoSpec]; ok {
			_, resolved, err := m.ResolveURL(target)
			if err != nil {
				return "", "", fmt.Errorf("resolving alias %q (%q): %w", repoSpec, target, err)
			}
			return repoSpec, resolved, nil
		}
	}
	if strings.HasPrefix(repoSpec, "github:") {
		slug := strings.TrimPrefix(repoSpec, "github:")
		slug = strings.TrimSuffix(slug, ".git")
		parts := strings.Split(slug, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", "", fmt.Errorf("invalid github shorthand %q: expected github:<owner>/<repo>", repoSpec)
		}
		return "", "https://github.com/" + slug + ".git", nil
	}
	if strings.HasPrefix(repoSpec, "https://") ||
		strings.HasPrefix(repoSpec, "http://") ||
		strings.HasPrefix(repoSpec, "ssh://") ||
		strings.HasPrefix(repoSpec, "file://") {
		return "", repoSpec, nil
	}
	if filepath.IsAbs(repoSpec) {
		abs, err := filepath.Abs(repoSpec)
		if err != nil {
			return "", "", err
		}
		return "", "file://" + filepath.ToSlash(abs), nil
	}
	return "", "", fmt.Errorf("unknown repository alias or unsupported URL %q", repoSpec)
}

func isLocalURL(url string) bool {
	return strings.HasPrefix(url, "file://") || filepath.IsAbs(url)
}

func repoID(url string) string {
	sum := sha256.Sum256([]byte(url))
	return hex.EncodeToString(sum[:])[:16]
}

// ResolveAndFetch resolves rev/commitPrefix in the repository, verifies inline tag+prefix pins,
// and returns a ResolvedRepo pointing to an immutable materialized tree in /bomtree/repos/.
func (m *Manager) ResolveAndFetch(ctx context.Context, repoSpec, rev, commitPrefix string) (ResolvedRepo, error) {
	if rev == "" && commitPrefix == "" {
		return ResolvedRepo{}, fmt.Errorf("repository %q: revision or commit prefix is required", repoSpec)
	}
	if commitPrefix != "" && !ref.IsHexSHA(commitPrefix) {
		return ResolvedRepo{}, fmt.Errorf("repository %q: invalid commit prefix %q: must be 4-40 lowercase hex chars", repoSpec, commitPrefix)
	}

	alias, url, err := m.ResolveURL(repoSpec)
	if err != nil {
		return ResolvedRepo{}, err
	}

	id := repoID(url)
	mirrorDir := filepath.Join(m.StoreDir, "repos", "_mirrors", id+".git")
	treeBaseDir := filepath.Join(m.StoreDir, "repos", id)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fetched == nil {
		m.fetched = make(map[string]bool)
	}

	// Fast-path: if rev is a full 40-char commit SHA and the materialized tree is already
	// present in the store, return it directly without invoking git or touching mirrors.
	if len(rev) == 40 && ref.IsHexSHA(rev) {
		if commitPrefix != "" && !strings.HasPrefix(rev, commitPrefix) {
			return ResolvedRepo{}, fmt.Errorf(
				"repository %s: tag/rev %q resolved to commit %s, which does not match pinned prefix %q",
				url, rev, rev, commitPrefix,
			)
		}
		treeDir := filepath.Join(treeBaseDir, rev)
		if info, err := os.Stat(treeDir); err == nil && info.IsDir() {
			return ResolvedRepo{
				Alias:        alias,
				URL:          url,
				Rev:          rev,
				CommitPrefix: commitPrefix,
				CommitSHA:    rev,
				TreeDir:      treeDir,
			}, nil
		}
	}

	justCloned, err := m.ensureMirror(ctx, url, mirrorDir)
	if err != nil {
		return ResolvedRepo{}, err
	}
	if justCloned {
		m.fetched[mirrorDir] = true
	}

	fullSHA, err := m.resolveCommit(ctx, url, mirrorDir, rev, commitPrefix)
	if err != nil {
		return ResolvedRepo{}, err
	}

	treeDir := filepath.Join(treeBaseDir, fullSHA)
	if info, err := os.Stat(treeDir); err == nil && info.IsDir() {
		return ResolvedRepo{
			Alias:        alias,
			URL:          url,
			Rev:          rev,
			CommitPrefix: commitPrefix,
			CommitSHA:    fullSHA,
			TreeDir:      treeDir,
		}, nil
	}

	if err := m.materializeTree(ctx, mirrorDir, fullSHA, treeDir); err != nil {
		return ResolvedRepo{}, err
	}

	return ResolvedRepo{
		Alias:        alias,
		URL:          url,
		Rev:          rev,
		CommitPrefix: commitPrefix,
		CommitSHA:    fullSHA,
		TreeDir:      treeDir,
	}, nil
}

// RefreshMirrors fetches the latest refs and tags for all cached bare repository mirrors
// under <StoreDir>/repos/_mirrors. Errors are collected so one unreachable mirror does not
// block refreshing the remaining mirrors.
func (m *Manager) RefreshMirrors(ctx context.Context) (refreshed int, errs []error) {
	mirrorsRoot := filepath.Join(m.StoreDir, "repos", "_mirrors")
	entries, err := os.ReadDir(mirrorsRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, []error{fmt.Errorf("listing repository mirrors in %s: %w", mirrorsRoot, err)}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fetched == nil {
		m.fetched = make(map[string]bool)
	}

	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasSuffix(entry.Name(), ".git") {
			continue
		}
		mirrorDir := filepath.Join(mirrorsRoot, entry.Name())
		remoteURL := mirrorDir
		if out, err := runGit(ctx, mirrorDir, "config", "--get", "remote.origin.url"); err == nil {
			if u := strings.TrimSpace(out); u != "" {
				remoteURL = u
			}
		}
		if err := fetchMirror(ctx, remoteURL, mirrorDir); err != nil {
			errs = append(errs, err)
			continue
		}
		m.fetched[mirrorDir] = true
		refreshed++
	}
	return refreshed, errs
}

func (m *Manager) ensureMirror(ctx context.Context, url, mirrorDir string) (bool, error) {
	if info, err := os.Stat(mirrorDir); err == nil && info.IsDir() {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(mirrorDir), 0o755); err != nil {
		return false, fmt.Errorf("creating mirror parent dir: %w", err)
	}
	tmpDir, err := m.makeTempDir("mirror-")
	if err != nil {
		return false, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	args := []string{"clone", "--bare"}
	// Only pass --filter=blob:none for remote URLs; local git repos without uploadpack.allowFilter reject it.
	if !isLocalURL(url) {
		args = append(args, "--filter=blob:none")
	}
	args = append(args, url, tmpDir)

	if _, err := runGit(ctx, "", args...); err != nil {
		return false, fmt.Errorf("cloning %s: %w", url, err)
	}
	if err := os.Rename(tmpDir, mirrorDir); err != nil {
		if info, statErr := os.Stat(mirrorDir); statErr == nil && info.IsDir() {
			return false, nil
		}
		return false, fmt.Errorf("committing mirror %s: %w", mirrorDir, err)
	}
	cleanup = false
	return true, nil
}

func fetchMirror(ctx context.Context, url, mirrorDir string) error {
	if _, err := runGit(ctx, mirrorDir,
		"fetch", "--tags", "--force", "--prune", "origin",
		"+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*",
	); err != nil {
		return fmt.Errorf("fetching %s: %w", url, err)
	}
	return nil
}

func isUnpinnedSymbolicRef(target string) bool {
	return target != "" && !ref.IsHexSHA(target)
}

func (m *Manager) resolveCommit(ctx context.Context, url, mirrorDir, rev, commitPrefix string) (string, error) {
	target := rev
	if target == "" {
		target = commitPrefix
	}

	// Unpinned symbolic refs (floating tags like daily or branches like main) refresh from
	// origin at most once per Manager. If offline, fall through to use the cached commit.
	if commitPrefix == "" && !m.fetched[mirrorDir] && isUnpinnedSymbolicRef(target) {
		if err := fetchMirror(ctx, url, mirrorDir); err == nil {
			m.fetched[mirrorDir] = true
		}
	}

	sha, err := revParseCommit(ctx, mirrorDir, target)
	if err != nil {
		if !m.fetched[mirrorDir] {
			if fetchErr := fetchMirror(ctx, url, mirrorDir); fetchErr != nil {
				return "", fetchErr
			}
			m.fetched[mirrorDir] = true
			sha, err = revParseCommit(ctx, mirrorDir, target)
		}
		if err != nil {
			return "", fmt.Errorf("repository %s: cannot resolve revision %q: %w", url, target, err)
		}
	}

	if rev != "" && commitPrefix != "" && !strings.HasPrefix(sha, commitPrefix) {
		if !m.fetched[mirrorDir] {
			if fetchErr := fetchMirror(ctx, url, mirrorDir); fetchErr == nil {
				m.fetched[mirrorDir] = true
				if refreshedSHA, rErr := revParseCommit(ctx, mirrorDir, target); rErr == nil {
					sha = refreshedSHA
				}
			}
		}
		if !strings.HasPrefix(sha, commitPrefix) {
			return "", fmt.Errorf(
				"repository %s: tag/rev %q resolved to commit %s, which does not match pinned prefix %q",
				url, rev, sha, commitPrefix,
			)
		}
	}
	return sha, nil
}

func revParseCommit(ctx context.Context, mirrorDir, rev string) (string, error) {
	// Always peel with ^{commit} so annotated tags resolve to the commit SHA rather than the tag object SHA.
	out, err := runGit(ctx, mirrorDir, "rev-parse", "--verify", rev+"^{commit}")
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(out)
	if len(sha) != 40 || !ref.IsHexSHA(sha) {
		return "", fmt.Errorf("unexpected commit SHA %q for %q", sha, rev)
	}
	return sha, nil
}

func (m *Manager) materializeTree(ctx context.Context, mirrorDir, fullSHA, treeDir string) error {
	if err := os.MkdirAll(filepath.Dir(treeDir), 0o755); err != nil {
		return fmt.Errorf("creating repo cache dir: %w", err)
	}
	tmpDir, err := m.makeTempDir("repo-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	cmd := exec.CommandContext(ctx, "git", "-C", mirrorDir, "archive", "--format=tar", fullSHA)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting git archive: %w", err)
	}

	extractErr := extractTar(stdout, tmpDir)
	waitErr := cmd.Wait()
	if extractErr != nil {
		return fmt.Errorf("extracting repo tree %s: %w", fullSHA, extractErr)
	}
	if waitErr != nil {
		return fmt.Errorf("git archive %s failed: %w: %s", fullSHA, waitErr, strings.TrimSpace(stderr.String()))
	}

	if err := os.Rename(tmpDir, treeDir); err != nil {
		if info, statErr := os.Stat(treeDir); statErr == nil && info.IsDir() {
			return nil
		}
		return fmt.Errorf("committing repo tree %s: %w", treeDir, err)
	}
	cleanup = false
	return nil
}

func (m *Manager) makeTempDir(prefix string) (string, error) {
	base := filepath.Join(m.StoreDir, "tmp")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(base, prefix+hex.EncodeToString(rnd[:]))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func extractTar(r io.Reader, dst string) error {
	tr := tar.NewReader(r)
	cleanDst := filepath.Clean(dst)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}

		cleanName := path.Clean(hdr.Name)
		if cleanName == "." {
			continue
		}
		if strings.HasPrefix(cleanName, "/") || cleanName == ".." || strings.HasPrefix(cleanName, "../") {
			return fmt.Errorf("unsafe tar path %q", hdr.Name)
		}

		target := filepath.Join(cleanDst, filepath.FromSlash(cleanName))
		rel, err := filepath.Rel(cleanDst, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("tar entry escapes destination: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0o755
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		}
	}
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	fullArgs := args
	if dir != "" {
		fullArgs = append([]string{"-C", dir}, args...)
	}
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.String(), nil
}

// RepoFS provides safe read-only access strictly scoped inside a materialized repository tree.
type RepoFS struct {
	Root string
}

// ReadFile reads relPath relative to Root, blocking absolute paths, '..' traversal,
// and symlinks escaping Root.
func (fs *RepoFS) ReadFile(relPath string) ([]byte, error) {
	if fs == nil || fs.Root == "" {
		return nil, fmt.Errorf("uninitialized RepoFS")
	}
	if strings.HasPrefix(relPath, "/") || filepath.IsAbs(relPath) {
		return nil, fmt.Errorf("path %q must be relative to repository root", relPath)
	}
	cleaned := path.Clean(filepath.ToSlash(relPath))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return nil, fmt.Errorf("path %q escapes repository root", relPath)
	}

	rootReal, err := filepath.EvalSymlinks(fs.Root)
	if err != nil {
		return nil, fmt.Errorf("resolving repository root: %w", err)
	}

	candidate := filepath.Join(rootReal, filepath.FromSlash(cleaned))
	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(rootReal, realTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("path %q escapes repository root via symlink", relPath)
	}
	return os.ReadFile(realTarget)
}
