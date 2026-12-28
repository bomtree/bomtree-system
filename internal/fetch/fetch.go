package fetch

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

// FetchSource performs a Phase 1 audited fetch for spec, strictly verifies its SHA-256 hash,
// ingests all files into st/objects/, and writes a verified source manifest in st/src/.
// On cache hit (manifest + all referenced blobs present), zero network access occurs.
func FetchSource(ctx context.Context, st *store.Store, pkg, ver, license, purl string, spec eval.SourceSpec) (*store.Manifest, error) {
	if err := st.EnsureDirs(); err != nil {
		return nil, err
	}
	expectedHex, err := parseSHA256(spec.Hash)
	if err != nil {
		return nil, fmt.Errorf("source %s:%s: %w", pkg, ver, err)
	}

	// Cache lookup first — avoids network when already fetched and verified.
	if cached, err := st.FindSrcManifest(expectedHex, pkg, ver); err == nil {
		if st.VerifyManifestBlobs(cached) == nil {
			return cached, nil
		}
	}

	switch spec.Handler {
	case "https":
		return fetchHTTPS(ctx, st, pkg, ver, license, purl, spec, expectedHex)
	case "https_tarball":
		return fetchHTTPSTarball(ctx, st, pkg, ver, license, purl, spec, expectedHex)
	case "git":
		return fetchGit(ctx, st, pkg, ver, license, purl, spec, expectedHex)
	case "oci":
		return fetchOCI(ctx, st, pkg, ver, license, purl, spec, expectedHex)
	default:
		return nil, fmt.Errorf("source %s:%s: unsupported fetch handler %q", pkg, ver, spec.Handler)
	}
}

// ComputeHash downloads/fetches spec into a temporary store and returns its canonical sha256:<hex> hash.
// Useful for importers, tests, and tooling.
func ComputeHash(ctx context.Context, spec eval.SourceSpec) (string, error) {
	switch spec.Handler {
	case "https", "https_tarball":
		u, err := validateHTTPURL(spec.URL)
		if err != nil {
			return "", err
		}
		tmpFile, gotHex, err := downloadToTemp(ctx, os.TempDir(), u.String())
		if tmpFile != "" {
			_ = os.Remove(tmpFile)
		}
		if err != nil {
			return "", err
		}
		return "sha256:" + gotHex, nil
	case "git":
		tmpRoot, err := os.MkdirTemp("", "bomtree-hash-*")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(tmpRoot)
		tmpStore := store.New(filepath.Join(tmpRoot, "store"))
		treeDir, err := exportGitTree(ctx, tmpRoot, spec.URL, spec.Rev)
		if err != nil {
			return "", err
		}
		_, treeHash, err := tmpStore.IngestDir(treeDir)
		if err != nil {
			return "", err
		}
		return treeHash, nil
	default:
		return "", fmt.Errorf("unsupported handler %q", spec.Handler)
	}
}

func parseSHA256(h string) (string, error) {
	algo, val, ok := strings.Cut(strings.ToLower(strings.TrimSpace(h)), ":")
	if !ok {
		return "", fmt.Errorf("invalid hash %q: expected sha256:<hex>", h)
	}
	if algo != "sha256" {
		return "", fmt.Errorf("unsupported hash algorithm %q (Phase 1 currently verifies sha256)", algo)
	}
	if len(val) != 64 {
		return "", fmt.Errorf("invalid sha256 digest length %d in %q (want 64 hex chars)", len(val), h)
	}
	if _, err := hex.DecodeString(val); err != nil {
		return "", fmt.Errorf("invalid sha256 hex digest %q: %w", h, err)
	}
	return val, nil
}

func validateHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("URL %q: unsupported scheme %q (allowed: https, http)", raw, u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("URL %q: missing host", raw)
	}
	return u, nil
}

var (
	downloadMaxAttempts = 3
	downloadRetryDelay  = 2 * time.Second
)

func shouldRetryDownloadError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.statusCode == http.StatusTooManyRequests || statusErr.statusCode >= 500
	}
	return true
}

type httpStatusError struct {
	url        string
	statusCode int
	status     string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("GET %s: unexpected HTTP status %s", e.url, e.status)
}

func downloadOnce(ctx context.Context, tmpDir, rawURL string) (pathOut, shaHex string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", &httpStatusError{
			url:        rawURL,
			statusCode: resp.StatusCode,
			status:     resp.Status,
		}
	}

	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return "", "", err
	}
	f, err := os.CreateTemp(tmpDir, "fetch-*")
	if err != nil {
		return "", "", err
	}
	p := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(p)
		}
	}()

	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, hasher), resp.Body); err != nil {
		_ = f.Close()
		return "", "", err
	}
	if err := f.Close(); err != nil {
		return "", "", err
	}
	cleanup = false
	return p, hex.EncodeToString(hasher.Sum(nil)), nil
}

func downloadToTemp(ctx context.Context, tmpDir, rawURL string) (pathOut, shaHex string, err error) {
	attempts := downloadMaxAttempts
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			delay := downloadRetryDelay * (1 << (attempt - 1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return "", "", ctx.Err()
			case <-timer.C:
			}
		}
		p, h, err := downloadOnce(ctx, tmpDir, rawURL)
		if err == nil {
			return p, h, nil
		}
		lastErr = err
		if !shouldRetryDownloadError(err) {
			return "", "", err
		}
	}
	return "", "", lastErr
}

func fetchHTTPS(ctx context.Context, st *store.Store, pkg, ver, license, purl string, spec eval.SourceSpec, expectedHex string) (*store.Manifest, error) {
	u, err := validateHTTPURL(spec.URL)
	if err != nil {
		return nil, err
	}
	tmpFile, gotHex, err := downloadToTemp(ctx, filepath.Join(st.Root, "tmp"), u.String())
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmpFile)

	if gotHex != expectedHex {
		return nil, fmt.Errorf("source %s:%s hash mismatch for %s: got sha256:%s, expected sha256:%s",
			pkg, ver, spec.URL, gotHex, expectedHex)
	}

	digest, size, err := st.PutBlobFromFile(tmpFile)
	if err != nil {
		return nil, err
	}
	name := path.Base(u.Path)
	if name == "" || name == "/" || name == "." {
		name = "source"
	}

	m := &store.Manifest{
		Kind:    "source",
		Package: pkg,
		Version: ver,
		Output:  "src",
		License: license,
		PURL:    purl,
		Entries: []store.Entry{
			{
				Path:   name,
				Type:   "reg",
				Mode:   0o644,
				Size:   size,
				SHA256: digest,
			},
		},
		OutputHash: "sha256:" + expectedHex,
	}
	if _, err := st.WriteSrcManifest(m); err != nil {
		return nil, err
	}
	return m, nil
}

func fetchHTTPSTarball(ctx context.Context, st *store.Store, pkg, ver, license, purl string, spec eval.SourceSpec, expectedHex string) (*store.Manifest, error) {
	u, err := validateHTTPURL(spec.URL)
	if err != nil {
		return nil, err
	}
	tmpFile, gotHex, err := downloadToTemp(ctx, filepath.Join(st.Root, "tmp"), u.String())
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmpFile)

	if gotHex != expectedHex {
		return nil, fmt.Errorf("source %s:%s tarball hash mismatch for %s: got sha256:%s, expected sha256:%s",
			pkg, ver, spec.URL, gotHex, expectedHex)
	}

	unpackDir, err := makeTempDir(filepath.Join(st.Root, "tmp"), "unpack-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(unpackDir)

	if err := unpackArchive(ctx, tmpFile, u.Path, unpackDir, spec.StripPrefix, spec.SkipUnsafeSymlinks); err != nil {
		return nil, fmt.Errorf("source %s:%s: unpacking %s: %w", pkg, ver, spec.URL, err)
	}

	entries, _, err := st.IngestDir(unpackDir)
	if err != nil {
		return nil, err
	}
	m := &store.Manifest{
		Kind:       "source",
		Package:    pkg,
		Version:    ver,
		Output:     "src",
		License:    license,
		PURL:       purl,
		Entries:    entries,
		OutputHash: "sha256:" + expectedHex,
	}
	if _, err := st.WriteSrcManifest(m); err != nil {
		return nil, err
	}
	return m, nil
}

func fetchGit(ctx context.Context, st *store.Store, pkg, ver, license, purl string, spec eval.SourceSpec, expectedHex string) (*store.Manifest, error) {
	if spec.Rev == "" {
		return nil, fmt.Errorf("source %s:%s: git handler requires rev", pkg, ver)
	}
	workDir, err := makeTempDir(filepath.Join(st.Root, "tmp"), "gitfetch-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(workDir)

	treeDir, err := exportGitTree(ctx, workDir, spec.URL, spec.Rev)
	if err != nil {
		return nil, fmt.Errorf("source %s:%s: %w", pkg, ver, err)
	}

	// Compute canonical tree hash before committing manifest; reject mismatch loudly.
	entries, treeHash, err := st.IngestDir(treeDir)
	if err != nil {
		return nil, err
	}
	expected := "sha256:" + expectedHex
	if treeHash != expected {
		return nil, fmt.Errorf("source %s:%s git tree hash mismatch for %s@%s: got %s, expected %s",
			pkg, ver, spec.URL, spec.Rev, treeHash, expected)
	}

	m := &store.Manifest{
		Kind:       "source",
		Package:    pkg,
		Version:    ver,
		Output:     "src",
		License:    license,
		PURL:       purl,
		Entries:    entries,
		OutputHash: treeHash,
	}
	if _, err := st.WriteSrcManifest(m); err != nil {
		return nil, err
	}
	return m, nil
}

func exportGitTree(ctx context.Context, workDir, rawURL, rev string) (string, error) {
	mirror := filepath.Join(workDir, "mirror.git")
	treeDir := filepath.Join(workDir, "tree")
	if err := os.MkdirAll(treeDir, 0o755); err != nil {
		return "", err
	}

	cloneArgs := []string{"clone", "--bare"}
	if !strings.HasPrefix(rawURL, "file://") && !filepath.IsAbs(rawURL) {
		cloneArgs = append(cloneArgs, "--filter=blob:none")
	}
	cloneArgs = append(cloneArgs, rawURL, mirror)
	if out, err := exec.CommandContext(ctx, "git", cloneArgs...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("git clone %s: %w: %s", rawURL, err, strings.TrimSpace(string(out)))
	}

	revOut, err := exec.CommandContext(ctx, "git", "-C", mirror, "rev-parse", "--verify", rev+"^{commit}").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git rev-parse %s: %w: %s", rev, err, strings.TrimSpace(string(revOut)))
	}
	sha := strings.TrimSpace(string(revOut))

	cmd := exec.CommandContext(ctx, "git", "-C", mirror, "archive", "--format=tar", sha)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", err
	}
	extractErr := extractTar(stdout, treeDir, "")
	waitErr := cmd.Wait()
	if extractErr != nil {
		return "", fmt.Errorf("extracting git archive %s: %w", sha, extractErr)
	}
	if waitErr != nil {
		return "", fmt.Errorf("git archive %s: %w: %s", sha, waitErr, strings.TrimSpace(stderr.String()))
	}
	return treeDir, nil
}

func unpackArchive(ctx context.Context, archivePath, urlPath, dst, stripPrefix string, skipUnsafeSymlinks bool) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	lower := strings.ToLower(urlPath)
	var magic [6]byte
	n, _ := io.ReadFull(f, magic[:])
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}

	switch {
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") ||
		(n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b):
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		return extractTarOpts(gz, dst, stripPrefix, skipUnsafeSymlinks)
	case strings.HasSuffix(lower, ".tar.bz2") || strings.HasSuffix(lower, ".tbz2") ||
		(n >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h'):
		return extractTarOpts(bzip2.NewReader(f), dst, stripPrefix, skipUnsafeSymlinks)
	case strings.HasSuffix(lower, ".tar.xz") || strings.HasSuffix(lower, ".txz") ||
		(n >= 6 && bytes.Equal(magic[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00})):
		cmd := exec.CommandContext(ctx, "xz", "-dc", archivePath)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		extractErr := extractTarOpts(stdout, dst, stripPrefix, skipUnsafeSymlinks)
		if extractErr != nil {
			// Stop xz so it cannot block forever writing to a pipe nobody reads.
			_ = cmd.Process.Kill()
		} else {
			// tar stops at its end-of-archive marker; drain any trailing bytes so
			// xz can exit instead of blocking on a full pipe (Wait would deadlock).
			_, _ = io.Copy(io.Discard, stdout)
		}
		waitErr := cmd.Wait()
		if extractErr != nil {
			return extractErr
		}
		if waitErr != nil {
			return fmt.Errorf("xz -dc: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
		}
		return nil
	case strings.HasSuffix(lower, ".tar.lz") || strings.HasSuffix(lower, ".tlz") ||
		(n >= 4 && bytes.Equal(magic[:4], []byte{'L', 'Z', 'I', 'P'})):
		lzr, err := newLzipReader(f)
		if err != nil {
			return err
		}
		if err := extractTarOpts(lzr, dst, stripPrefix, skipUnsafeSymlinks); err != nil {
			return err
		}
		// Drain remaining bytes so lzip verifies CRC-32, data size, and member size trailers.
		if _, err := io.Copy(io.Discard, lzr); err != nil {
			return err
		}
		return nil
	default:
		return extractTarOpts(f, dst, stripPrefix, skipUnsafeSymlinks)
	}
}

func extractTar(r io.Reader, dst, stripPrefix string) error {
	return extractTarOpts(r, dst, stripPrefix, false)
}

// extractTarOpts extracts a tar stream into dst. When skipUnsafeSymlinks is true,
// symlinks with an absolute target or a target escaping the extraction root are
// skipped with a warning instead of failing the whole extraction. All other unsafe
// entries (path traversal, absolute or escaping hardlinks) remain hard errors.
func extractTarOpts(r io.Reader, dst, stripPrefix string, skipUnsafeSymlinks bool) error {
	tr := tar.NewReader(r)
	cleanDst := filepath.Clean(dst)
	prefix := strings.Trim(path.Clean(strings.TrimSpace(stripPrefix)), "/")
	if stripPrefix == "" || stripPrefix == "." {
		prefix = ""
	}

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

		// Reject absolute paths and traversal segments BEFORE stripping prefix.
		if strings.HasPrefix(hdr.Name, "/") {
			return fmt.Errorf("unsafe absolute tar path %q", hdr.Name)
		}
		rawClean := path.Clean(hdr.Name)
		if rawClean == "." {
			continue
		}
		if rawClean == ".." || strings.HasPrefix(rawClean, "../") {
			return fmt.Errorf("unsafe tar path %q", hdr.Name)
		}

		relName := rawClean
		if prefix != "" {
			if relName == prefix {
				continue
			}
			if !strings.HasPrefix(relName, prefix+"/") {
				continue
			}
			relName = strings.TrimPrefix(relName, prefix+"/")
		}
		if relName == "" || relName == "." {
			continue
		}

		target := filepath.Join(cleanDst, filepath.FromSlash(relName))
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
			mode := os.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				mode = 0o755
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if path.IsAbs(hdr.Linkname) {
				if skipUnsafeSymlinks {
					fmt.Fprintf(os.Stderr, "warning: skipping unsafe absolute symlink %q -> %q\n", hdr.Name, hdr.Linkname)
					continue
				}
				return fmt.Errorf("unsafe absolute symlink %q -> %q", hdr.Name, hdr.Linkname)
			}
			joined := path.Clean(path.Join(path.Dir(relName), hdr.Linkname))
			if joined == ".." || strings.HasPrefix(joined, "../") {
				if skipUnsafeSymlinks {
					fmt.Fprintf(os.Stderr, "warning: skipping unsafe escaping symlink %q -> %q\n", hdr.Name, hdr.Linkname)
					continue
				}
				return fmt.Errorf("unsafe escaping symlink %q -> %q", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		case tar.TypeLink:
			if strings.HasPrefix(hdr.Linkname, "/") {
				return fmt.Errorf("unsafe absolute hardlink %q -> %q", hdr.Name, hdr.Linkname)
			}
			linkRaw := path.Clean(hdr.Linkname)
			if linkRaw == ".." || strings.HasPrefix(linkRaw, "../") {
				return fmt.Errorf("unsafe hardlink %q -> %q", hdr.Name, hdr.Linkname)
			}
			linkRel := linkRaw
			if prefix != "" {
				if linkRel == prefix || !strings.HasPrefix(linkRel, prefix+"/") {
					return fmt.Errorf("hardlink target %q outside strip_prefix %q", hdr.Linkname, prefix)
				}
				linkRel = strings.TrimPrefix(linkRel, prefix+"/")
			}
			linkTarget := filepath.Join(cleanDst, filepath.FromSlash(linkRel))
			lrel, err := filepath.Rel(cleanDst, linkTarget)
			if err != nil || lrel == ".." || strings.HasPrefix(lrel, ".."+string(os.PathSeparator)) {
				return fmt.Errorf("hardlink target escapes destination: %q", hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Link(linkTarget, target); err != nil {
				// Fall back to regular file copy if hardlinking fails.
				data, readErr := os.ReadFile(linkTarget)
				if readErr != nil {
					return fmt.Errorf("hardlink %q -> %q: %w (copy fallback: %v)", hdr.Name, hdr.Linkname, err, readErr)
				}
				info, statErr := os.Stat(linkTarget)
				perm := os.FileMode(0o644)
				if statErr == nil && info.Mode().Perm()&0o111 != 0 {
					perm = 0o755
				}
				if writeErr := os.WriteFile(target, data, perm); writeErr != nil {
					return writeErr
				}
			}
		}
	}
}

func makeTempDir(base, prefix string) (string, error) {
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
