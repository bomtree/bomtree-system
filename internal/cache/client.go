package cache

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/bomtree/bomtree-system/internal/store"
)

// CacheInfo describes cache metadata stored at cache-info.json.
type CacheInfo struct {
	FormatVersion int    `json:"format_version"`
	Compression   string `json:"compression"`
	HashAlgorithm string `json:"hash_algorithm"`
}

// PushStats summarizes uploaded and deduplicated artifacts during PushRealisation.
type PushStats struct {
	UploadedBlobs     int
	SkippedBlobs      int
	UploadedManifests int
	SkippedManifests  int
	MergedSignatures  int
}

// PullStats summarizes downloaded and deduplicated artifacts during PullRealisation.
type PullStats struct {
	DownloadedBlobs     int
	SkippedBlobs        int
	DownloadedManifests int
	SkippedManifests    int
}

// Client pushes and pulls zstd-compressed per-split tar bundles (pkg/<out>-<split>.tar.zst)
// and hybrid PQ-signed realisations from a static Backend.
type Client struct {
	Backend Backend
}

// NewClient opens rawURL and returns a Client backed by that storage backend.
func NewClient(rawURL string) (*Client, error) {
	backend, err := OpenBackend(rawURL)
	if err != nil {
		return nil, err
	}
	return &Client{Backend: backend}, nil
}

func splitBundlePath(outHash, split string) string {
	return fmt.Sprintf("pkg/%s-%s.tar.zst", store.TrimHashPrefix(outHash), store.SafeName(split))
}

func uniqueRegularBlobs(m *store.Manifest) []string {
	seen := make(map[string]bool)
	var out []string
	for _, e := range m.Entries {
		if e.Type != "reg" {
			continue
		}
		h := store.TrimHashPrefix(e.SHA256)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func writeBundleBlob(tw *tar.Writer, st *store.Store, h string) error {
	f, err := os.Open(st.ObjectPath(h))
	if err != nil {
		return fmt.Errorf("reading local object %s: %w", h, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat local object %s: %w", h, err)
	}
	hdr := &tar.Header{
		Format:   tar.FormatPAX,
		Name:     "blobs/" + h,
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     info.Size(),
		ModTime:  time.Unix(0, 0).UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("writing tar header for blob %s: %w", h, err)
	}
	if _, err := io.Copy(tw, f); err != nil {
		return fmt.Errorf("writing tar body for blob %s: %w", h, err)
	}
	return nil
}

func buildSplitBundle(st *store.Store, m *store.Manifest, blobHashes []string) ([]byte, error) {
	mJSON, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	mJSON = append(mJSON, '\n')

	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)

	if err := tw.WriteHeader(&tar.Header{
		Format:   tar.FormatPAX,
		Name:     "manifest.json",
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(mJSON)),
		ModTime:  time.Unix(0, 0).UTC(),
	}); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return nil, err
	}
	if _, err := tw.Write(mJSON); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return nil, err
	}

	for _, h := range blobHashes {
		if err := writeBundleBlob(tw, st, h); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func extractSplitBundle(st *store.Store, bundlePath, wantOutHash string, compressed []byte) (*store.Manifest, int, int, error) {
	zr, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("opening zstd bundle %s: %w", bundlePath, err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	first, err := tr.Next()
	if err != nil {
		return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: missing manifest.json: %w", bundlePath, err)
	}
	if first.Typeflag != tar.TypeReg || first.Name != "manifest.json" {
		return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: expected manifest.json first, got %q", bundlePath, first.Name)
	}
	rawManifest, err := io.ReadAll(tr)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("reading manifest.json from %s: %w", bundlePath, err)
	}

	var m store.Manifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return nil, 0, 0, fmt.Errorf("parsing manifest in %s: %w", bundlePath, err)
	}
	computedHash, err := m.ComputeOutputHash()
	if err != nil {
		return nil, 0, 0, err
	}
	outHex := store.TrimHashPrefix(wantOutHash)
	if store.TrimHashPrefix(computedHash) != outHex {
		return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: manifest computed %s, expected %s",
			bundlePath, computedHash, wantOutHash)
	}
	m.OutputHash = computedHash

	expectedList := uniqueRegularBlobs(&m)
	expected := make(map[string]bool, len(expectedList))
	for _, h := range expectedList {
		expected[h] = true
	}
	seenBlobs := make(map[string]bool, len(expectedList))

	downloaded, skipped := 0, 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, 0, fmt.Errorf("reading remote bundle %s: %w", bundlePath, err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasPrefix(hdr.Name, "blobs/") {
			return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: unexpected entry %q", bundlePath, hdr.Name)
		}
		h := strings.TrimPrefix(hdr.Name, "blobs/")
		if !expected[h] {
			return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: unexpected entry %q", bundlePath, hdr.Name)
		}
		if seenBlobs[h] {
			return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: duplicate blob entry %q", bundlePath, hdr.Name)
		}
		seenBlobs[h] = true

		if st.HasBlob(h) {
			hasher := sha256.New()
			if _, err := io.Copy(hasher, tr); err != nil {
				return nil, 0, 0, fmt.Errorf("verifying blob %s in %s: %w", h, bundlePath, err)
			}
			gotHex := hex.EncodeToString(hasher.Sum(nil))
			if gotHex != h {
				return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: blob %s mismatch (got sha256:%s)", bundlePath, h, gotHex)
			}
			skipped++
			continue
		}

		if _, err := st.PutVerifiedBlob(tr, h); err != nil {
			return nil, 0, 0, fmt.Errorf("remote bundle %s: %w", bundlePath, err)
		}
		downloaded++
	}

	for _, h := range expectedList {
		if !st.HasBlob(h) {
			return nil, 0, 0, fmt.Errorf("remote bundle %s tampered: missing blob sha256:%s", bundlePath, h)
		}
	}
	return &m, downloaded, skipped, nil
}

// PushRealisation uploads a realisation and one zstd-compressed tar bundle per output split
// (pkg/<output_hash>-<split>.tar.zst) containing manifest.json and its deduplicated blobs.
// If signer is provided, appends a signature; if a remote realisation with identical outputs
// already exists, merges distinct (KeyID, Sig) pairs to support multi-builder N-of-M quorums.
func (c *Client) PushRealisation(
	ctx context.Context,
	st *store.Store,
	inputHash string,
	signer *store.Signer,
	builderID, keyID string,
) (*PushStats, error) {
	r, err := st.ReadRealisation(inputHash)
	if err != nil {
		return nil, err
	}
	if signer != nil {
		if builderID == "" {
			builderID = "local"
		}
		if keyID == "" {
			keyID = "local"
		}
		if err := store.SignRealisation(r, builderID, keyID, signer); err != nil {
			return nil, err
		}
	}

	stats := &PushStats{}

	// Upload cache-info.json if absent.
	if exists, err := c.Backend.Head(ctx, "cache-info.json"); err == nil && !exists {
		infoBytes, _ := json.MarshalIndent(CacheInfo{
			FormatVersion: 1,
			Compression:   "zstd",
			HashAlgorithm: "sha256",
		}, "", "  ")
		infoBytes = append(infoBytes, '\n')
		_ = c.Backend.Put(ctx, "cache-info.json", infoBytes, "application/json")
	}

	var outs []string
	for out := range r.Outputs {
		outs = append(outs, out)
	}
	sort.Strings(outs)

	for _, out := range outs {
		outHash := r.Outputs[out]
		m, err := st.ReadPkgManifestByHash(outHash, out)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("local realisation %s is missing split %q manifest %s (partial pull; pull all splits before pushing)", r.InputHash, out, outHash)
			}
			return nil, fmt.Errorf("reading local manifest %s (%s): %w", outHash, out, err)
		}

		blobHashes := uniqueRegularBlobs(m)
		bundlePath := splitBundlePath(outHash, out)
		exists, err := c.Backend.Head(ctx, bundlePath)
		if err != nil {
			return nil, fmt.Errorf("checking remote bundle %s: %w", bundlePath, err)
		}
		if exists {
			stats.SkippedManifests++
			stats.SkippedBlobs += len(blobHashes)
			continue
		}

		bundleBytes, err := buildSplitBundle(st, m, blobHashes)
		if err != nil {
			return nil, fmt.Errorf("building bundle %s: %w", bundlePath, err)
		}
		if err := c.Backend.Put(ctx, bundlePath, bundleBytes, "application/zstd"); err != nil {
			return nil, fmt.Errorf("uploading bundle %s: %w", bundlePath, err)
		}
		stats.UploadedManifests++
		stats.UploadedBlobs += len(blobHashes)
	}

	// Merge distinct signatures with any existing remote realisation having identical outputs.
	inHex := store.TrimHashPrefix(r.InputHash)
	realPath := fmt.Sprintf("realisations/%s.json", inHex)
	if existingRaw, err := c.Backend.Get(ctx, realPath); err == nil {
		var remote store.Realisation
		if json.Unmarshal(existingRaw, &remote) == nil && outputsEqual(remote.Outputs, r.Outputs) {
			seen := make(map[string]bool)
			for _, s := range r.Signatures {
				seen[s.KeyID+"\x00"+s.Sig] = true
			}
			for _, s := range remote.Signatures {
				k := s.KeyID + "\x00" + s.Sig
				if !seen[k] {
					seen[k] = true
					r.Signatures = append(r.Signatures, s)
					stats.MergedSignatures++
				}
			}
		}
	}

	rJSON, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	rJSON = append(rJSON, '\n')
	if err := c.Backend.Put(ctx, realPath, rJSON, "application/json"); err != nil {
		return nil, fmt.Errorf("uploading realisation %s: %w", realPath, err)
	}
	return stats, nil
}

// ErrEffectiveHashMismatch indicates that a cached remote realisation was built
// against different dependency output hashes than requested.
var ErrEffectiveHashMismatch = errors.New("remote realisation effective_input_hash mismatch")

// PullRealisation fetches a remote realisation, strictly verifies its hybrid PQ quorum
// FIRST (before downloading any bundles), then fetches one pkg/<out>-<split>.tar.zst bundle
// per requested missing split, verifying manifest.json's computed OutputHash and every blob's
// SHA-256 before committing the manifest into st. If splits is non-empty, only those output
// splits present in r.Outputs are fetched; splits whose manifest and blobs are already local
// are skipped without downloading. The full unmodified realisation JSON is always stored so
// its signatures remain valid. Returns os.ErrNotExist if the realisation is not in the cache.
func (c *Client) PullRealisation(
	ctx context.Context,
	st *store.Store,
	inputHash string,
	policy *TrustPolicy,
	splits ...string,
) (*store.Realisation, *PullStats, error) {
	return c.PullRealisationMatching(ctx, st, inputHash, "", policy, splits...)
}

// PullRealisationMatching behaves like PullRealisation, but when expectedEffHash is non-empty
// and the remote realisation carries a distinct EffectiveInputHash (i.e. EffectiveInputHash !=
// InputHash), it returns ErrEffectiveHashMismatch before downloading any split bundles or
// writing the realisation into st.
func (c *Client) PullRealisationMatching(
	ctx context.Context,
	st *store.Store,
	inputHash string,
	expectedEffHash string,
	policy *TrustPolicy,
	splits ...string,
) (*store.Realisation, *PullStats, error) {
	if policy == nil {
		return nil, nil, fmt.Errorf("trust policy is required for remote cache pulls")
	}
	if err := st.EnsureDirs(); err != nil {
		return nil, nil, err
	}

	var wanted map[string]bool
	if len(splits) > 0 {
		wanted = make(map[string]bool, len(splits))
		for _, s := range splits {
			if s != "" {
				wanted[s] = true
			}
		}
		if len(wanted) == 0 {
			wanted = nil
		}
	}

	inHex := store.TrimHashPrefix(inputHash)
	realPath := fmt.Sprintf("realisations/%s.json", inHex)
	realRaw, err := c.Backend.Get(ctx, realPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, os.ErrNotExist
		}
		return nil, nil, fmt.Errorf("fetching realisation %s: %w", realPath, err)
	}

	var r store.Realisation
	if err := json.Unmarshal(realRaw, &r); err != nil {
		return nil, nil, fmt.Errorf("parsing remote realisation %s: %w", realPath, err)
	}
	if store.TrimHashPrefix(r.InputHash) != inHex {
		return nil, nil, fmt.Errorf("remote realisation input_hash mismatch: got %s, requested sha256:%s", r.InputHash, inHex)
	}

	// Verify hybrid PQ quorum BEFORE downloading any bundles.
	// Broken known-key signatures wrap store.ErrBrokenSignature; unknown signers
	// or unmet quorum wrap store.ErrUntrustedSigner.
	if err := store.VerifyRealisation(&r, policy.Keys, policy.Quorum); err != nil {
		return nil, nil, fmt.Errorf("remote realisation rejected: %w", err)
	}

	if expectedEffHash != "" && r.EffectiveInputHash != "" &&
		r.EffectiveInputHash != r.InputHash && r.EffectiveInputHash != expectedEffHash {
		return nil, nil, fmt.Errorf("%w: remote %s != expected %s", ErrEffectiveHashMismatch, r.EffectiveInputHash, expectedEffHash)
	}

	stats := &PullStats{}
	var outs []string
	for out := range r.Outputs {
		if wanted != nil && !wanted[out] {
			continue
		}
		outs = append(outs, out)
	}
	sort.Strings(outs)

	for _, out := range outs {
		wantOutHash := r.Outputs[out]
		outHex := store.TrimHashPrefix(wantOutHash)

		if localM, err := st.ReadPkgManifestByHash(wantOutHash, out); err == nil {
			if computedHash, herr := localM.ComputeOutputHash(); herr == nil && store.TrimHashPrefix(computedHash) == outHex {
				blobHashes := uniqueRegularBlobs(localM)
				allPresent := true
				for _, h := range blobHashes {
					if !st.HasBlob(h) {
						allPresent = false
						break
					}
				}
				if allPresent {
					stats.SkippedManifests++
					stats.SkippedBlobs += len(blobHashes)
					continue
				}
			}
		}

		bundlePath := splitBundlePath(wantOutHash, out)
		compressed, err := c.Backend.Get(ctx, bundlePath)
		if err != nil {
			return nil, nil, fmt.Errorf("fetching bundle %s: %w", bundlePath, err)
		}
		m, dl, sk, err := extractSplitBundle(st, bundlePath, wantOutHash, compressed)
		if err != nil {
			return nil, nil, err
		}
		if _, err := st.WritePkgManifest(m); err != nil {
			return nil, nil, err
		}
		stats.DownloadedManifests++
		stats.DownloadedBlobs += dl
		stats.SkippedBlobs += sk
	}

	if err := st.WriteRealisation(r.InputHash, &r); err != nil {
		return nil, nil, err
	}
	return &r, stats, nil
}

func outputsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

// SignAndPushResult summarizes one verified realisation signed and pushed by SignAndPushFromDir.
type SignAndPushResult struct {
	InputHash string     `json:"input_hash"`
	Package   string     `json:"package"`
	Version   string     `json:"version"`
	Outputs   int        `json:"outputs"`
	Stats     *PushStats `json:"stats"`
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// SignAndPushFromDir reads unsigned realisations and split bundles from a local directory cache
// (created by an unprivileged build job via `cache push --cache file://...`), strictly verifies
// every bundle's manifest OutputHash and every blob's SHA-256 inside an ephemeral store, rejects
// symlinks, strips any pre-existing untrusted signatures, signs with signer, and uploads to c.
// When allowHashes is non-nil, returns an error if any realisation's InputHash is not allowlisted.
func (c *Client) SignAndPushFromDir(
	ctx context.Context,
	srcDir string,
	signer *store.Signer,
	builderID, keyID string,
	allowHashes map[string]bool,
) ([]SignAndPushResult, error) {
	if signer == nil {
		return nil, fmt.Errorf("signing key is required for sign-and-push")
	}
	realDir := filepath.Join(srcDir, "realisations")
	if info, err := os.Lstat(realDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no realisations directory found in %s", srcDir)
		}
		return nil, err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("refusing symlinked or non-directory realisations path %s", realDir)
	}
	pkgDir := filepath.Join(srcDir, "pkg")
	if info, err := os.Lstat(pkgDir); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
		return nil, fmt.Errorf("refusing symlinked or non-directory pkg path %s", pkgDir)
	}

	entries, err := os.ReadDir(realDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, de := range entries {
		if strings.HasSuffix(de.Name(), ".json") {
			names = append(names, de.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, nil
	}

	tmpRoot, err := os.MkdirTemp("", "bomtree-sign-push-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpRoot)

	tmpStore := store.New(tmpRoot)
	if err := tmpStore.EnsureDirs(); err != nil {
		return nil, err
	}

	var results []SignAndPushResult
	for _, name := range names {
		inHex := strings.TrimSuffix(name, ".json")
		if !isLowerHex64(inHex) {
			return nil, fmt.Errorf("invalid realisation filename %q in %s", name, realDir)
		}
		fullReal := filepath.Join(realDir, name)
		rinfo, err := os.Lstat(fullReal)
		if err != nil {
			return nil, err
		}
		if rinfo.Mode()&os.ModeSymlink != 0 || !rinfo.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing symlinked or non-regular realisation file %s", fullReal)
		}
		raw, err := os.ReadFile(fullReal)
		if err != nil {
			return nil, err
		}
		var r store.Realisation
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("parsing realisation %s: %w", name, err)
		}
		if store.TrimHashPrefix(r.InputHash) != inHex {
			return nil, fmt.Errorf("realisation %s input_hash mismatch: got %s", name, r.InputHash)
		}
		canonInHash := "sha256:" + inHex
		if allowHashes != nil && !allowHashes[canonInHash] {
			return nil, fmt.Errorf("realisation %s (%s:%s) is not in allow-hashes", canonInHash, r.Package, r.Version)
		}
		if len(r.Outputs) == 0 {
			return nil, fmt.Errorf("realisation %s (%s:%s) has no outputs", canonInHash, r.Package, r.Version)
		}

		// Never trust signatures produced by an unprivileged build job.
		r.Signatures = nil
		r.InputHash = canonInHash

		var outs []string
		for out := range r.Outputs {
			outs = append(outs, out)
		}
		sort.Strings(outs)

		for _, out := range outs {
			outHash := r.Outputs[out]
			relBundle := splitBundlePath(outHash, out)
			fullBundle := filepath.Join(srcDir, filepath.FromSlash(relBundle))
			binfo, err := os.Lstat(fullBundle)
			if err != nil {
				return nil, fmt.Errorf("realisation %s missing bundle %s: %w", canonInHash, relBundle, err)
			}
			if binfo.Mode()&os.ModeSymlink != 0 || !binfo.Mode().IsRegular() {
				return nil, fmt.Errorf("refusing symlinked or non-regular bundle %s", fullBundle)
			}
			compressed, err := os.ReadFile(fullBundle)
			if err != nil {
				return nil, err
			}
			m, _, _, err := extractSplitBundle(tmpStore, relBundle, outHash, compressed)
			if err != nil {
				return nil, err
			}
			if _, err := tmpStore.WritePkgManifest(m); err != nil {
				return nil, err
			}
		}

		if err := tmpStore.WriteRealisation(canonInHash, &r); err != nil {
			return nil, err
		}
		stats, err := c.PushRealisation(ctx, tmpStore, canonInHash, signer, builderID, keyID)
		if err != nil {
			return nil, fmt.Errorf("pushing signed %s (%s:%s): %w", canonInHash, r.Package, r.Version, err)
		}
		results = append(results, SignAndPushResult{
			InputHash: canonInHash,
			Package:   r.Package,
			Version:   r.Version,
			Outputs:   len(outs),
			Stats:     stats,
		})
	}
	return results, nil
}
