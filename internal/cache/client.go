package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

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

// Client pushes and pulls zstd-compressed content-addressed objects, manifests,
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

// PushRealisation uploads a realisation, its split output manifests, and all missing
// zstd-compressed object blobs. If signer is provided, appends a signature; if a remote
// realisation with identical outputs already exists, merges distinct (KeyID, Sig) pairs
// to support independent multi-builder N-of-M quorums.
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

	enc, err := zstd.NewWriter(nil)
	if err != nil {
		return nil, err
	}
	defer enc.Close()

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

		// Upload missing blobs first so manifests never reference dangling objects.
		for _, e := range m.Entries {
			if e.Type != "reg" {
				continue
			}
			h := store.TrimHashPrefix(e.SHA256)
			remotePath := fmt.Sprintf("objects/%s/%s.zst", h[:2], h)
			exists, err := c.Backend.Head(ctx, remotePath)
			if err != nil {
				return nil, fmt.Errorf("checking remote object %s: %w", h, err)
			}
			if exists {
				stats.SkippedBlobs++
				continue
			}
			raw, err := os.ReadFile(st.ObjectPath(h))
			if err != nil {
				return nil, fmt.Errorf("reading local object %s: %w", h, err)
			}
			compressed := enc.EncodeAll(raw, nil)
			if err := c.Backend.Put(ctx, remotePath, compressed, "application/zstd"); err != nil {
				return nil, fmt.Errorf("uploading object %s: %w", h, err)
			}
			stats.UploadedBlobs++
		}

		// Upload zstd-compressed output manifest.
		outHex := store.TrimHashPrefix(outHash)
		manifestPath := fmt.Sprintf("pkg/%s-%s.manifest.zst", outHex, store.SafeName(out))
		exists, err := c.Backend.Head(ctx, manifestPath)
		if err != nil {
			return nil, fmt.Errorf("checking remote manifest %s: %w", manifestPath, err)
		}
		if exists {
			stats.SkippedManifests++
		} else {
			mJSON, err := json.MarshalIndent(m, "", "  ")
			if err != nil {
				return nil, err
			}
			mJSON = append(mJSON, '\n')
			compressed := enc.EncodeAll(mJSON, nil)
			if err := c.Backend.Put(ctx, manifestPath, compressed, "application/zstd"); err != nil {
				return nil, fmt.Errorf("uploading manifest %s: %w", manifestPath, err)
			}
			stats.UploadedManifests++
		}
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

// PullRealisation fetches a remote realisation, strictly verifies its hybrid PQ quorum
// FIRST (before downloading any manifests or blobs), then verifies every requested
// manifest's computed OutputHash and every blob's SHA-256 before committing into st.
// If splits is non-empty, only those output splits present in r.Outputs are fetched;
// already-present local manifests are reused without re-downloading. The full unmodified
// realisation JSON is always stored so its signatures remain valid.
// Returns os.ErrNotExist if the realisation is not present in the cache.
func (c *Client) PullRealisation(
	ctx context.Context,
	st *store.Store,
	inputHash string,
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

	// Verify hybrid PQ quorum BEFORE downloading any manifests or blobs.
	// Broken known-key signatures wrap store.ErrBrokenSignature; unknown signers
	// or unmet quorum wrap store.ErrUntrustedSigner.
	if err := store.VerifyRealisation(&r, policy.Keys, policy.Quorum); err != nil {
		return nil, nil, fmt.Errorf("remote realisation rejected: %w", err)
	}

	dec, err := zstd.NewReader(nil)
	if err != nil {
		return nil, nil, err
	}
	defer dec.Close()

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

		var m store.Manifest
		needWriteManifest := true
		if localM, err := st.ReadPkgManifestByHash(wantOutHash, out); err == nil {
			if computedHash, herr := localM.ComputeOutputHash(); herr == nil && store.TrimHashPrefix(computedHash) == outHex {
				m = *localM
				needWriteManifest = false
				stats.SkippedManifests++
			}
		}

		if needWriteManifest {
			manifestPath := fmt.Sprintf("pkg/%s-%s.manifest.zst", outHex, store.SafeName(out))
			compressed, err := c.Backend.Get(ctx, manifestPath)
			if err != nil {
				return nil, nil, fmt.Errorf("fetching manifest %s: %w", manifestPath, err)
			}
			rawManifest, err := dec.DecodeAll(compressed, nil)
			if err != nil {
				return nil, nil, fmt.Errorf("decompressing manifest %s: %w", manifestPath, err)
			}

			if err := json.Unmarshal(rawManifest, &m); err != nil {
				return nil, nil, fmt.Errorf("parsing manifest %s: %w", manifestPath, err)
			}
			computedHash, err := m.ComputeOutputHash()
			if err != nil {
				return nil, nil, err
			}
			if store.TrimHashPrefix(computedHash) != outHex {
				return nil, nil, fmt.Errorf("remote manifest %s tampered: computed %s, expected %s",
					manifestPath, computedHash, wantOutHash)
			}
			m.OutputHash = computedHash
		}

		// Fetch and verify every missing blob before committing the manifest.
		for _, e := range m.Entries {
			if e.Type != "reg" {
				continue
			}
			h := store.TrimHashPrefix(e.SHA256)
			if st.HasBlob(h) {
				stats.SkippedBlobs++
				continue
			}
			objRemote := fmt.Sprintf("objects/%s/%s.zst", h[:2], h)
			compBlob, err := c.Backend.Get(ctx, objRemote)
			if err != nil {
				return nil, nil, fmt.Errorf("fetching object %s: %w", h, err)
			}
			rawBlob, err := dec.DecodeAll(compBlob, nil)
			if err != nil {
				return nil, nil, fmt.Errorf("decompressing object %s: %w", h, err)
			}
			sum := sha256.Sum256(rawBlob)
			gotHex := hex.EncodeToString(sum[:])
			if gotHex != h {
				return nil, nil, fmt.Errorf("remote object %s tampered: got sha256:%s, expected sha256:%s",
					objRemote, gotHex, h)
			}
			if _, _, err := st.PutBlob(bytes.NewReader(rawBlob)); err != nil {
				return nil, nil, fmt.Errorf("storing verified object %s: %w", h, err)
			}
			stats.DownloadedBlobs++
		}

		if needWriteManifest {
			if _, err := st.WritePkgManifest(&m); err != nil {
				return nil, nil, err
			}
			stats.DownloadedManifests++
		}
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
