package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

type ociManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Layers        []ociDescriptor `json:"layers"`
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// fetchOCI fetches an OCI image manifest and its layers over the OCI Distribution v2 API,
// verifies every layer digest, applies tar/tar.gz/tar.zst layers with OCI whiteout handling,
// verifies the final canonical tree hash against expectedHex, and stores the source manifest.
//
// Supported URL forms:
//   - oci://<host>/<repo>@sha256:<digest>     (uses https://)
//   - https://<host>/v2/<repo>/manifests/<ref>
//   - http://127.0.0.1:<port>/v2/<repo>/manifests/<ref>  (for local tests/registries)
func fetchOCI(ctx context.Context, st *store.Store, pkg, ver, license, purl string, spec eval.SourceSpec, expectedHex string) (*store.Manifest, error) {
	baseURL, repo, ref, pinnedDigest, err := parseOCIURL(spec.URL, spec.Rev)
	if err != nil {
		return nil, fmt.Errorf("source %s:%s: %w", pkg, ver, err)
	}

	manifestURL := fmt.Sprintf("%s/v2/%s/manifests/%s", baseURL, repo, ref)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", strings.Join([]string{
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", "))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching OCI manifest %s: %w", manifestURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OCI manifest %s returned HTTP %d", manifestURL, resp.StatusCode)
	}
	manifestBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}

	if pinnedDigest != "" {
		sum := sha256.Sum256(manifestBytes)
		got := "sha256:" + hex.EncodeToString(sum[:])
		if got != pinnedDigest {
			return nil, fmt.Errorf("OCI manifest digest mismatch: got %s, want %s", got, pinnedDigest)
		}
	}

	var mf ociManifest
	if err := json.Unmarshal(manifestBytes, &mf); err != nil {
		return nil, fmt.Errorf("parsing OCI manifest: %w", err)
	}
	if len(mf.Layers) == 0 {
		return nil, fmt.Errorf("OCI manifest %s contains no layers", manifestURL)
	}

	stageDir, err := os.MkdirTemp(filepath.Join(st.Root, "tmp"), "oci-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	extractRoot := filepath.Join(stageDir, "rootfs")
	if err := os.MkdirAll(extractRoot, 0o755); err != nil {
		return nil, err
	}

	for i, layer := range mf.Layers {
		algo, wantHex, ok := strings.Cut(strings.ToLower(layer.Digest), ":")
		if !ok || algo != "sha256" || len(wantHex) != 64 {
			return nil, fmt.Errorf("unsupported OCI layer digest %q", layer.Digest)
		}
		blobURL := fmt.Sprintf("%s/v2/%s/blobs/%s", baseURL, repo, layer.Digest)
		blobReq, err := http.NewRequestWithContext(ctx, http.MethodGet, blobURL, nil)
		if err != nil {
			return nil, err
		}
		blobResp, err := http.DefaultClient.Do(blobReq)
		if err != nil {
			return nil, fmt.Errorf("fetching OCI layer %d (%s): %w", i, layer.Digest, err)
		}
		if blobResp.StatusCode != http.StatusOK {
			_ = blobResp.Body.Close()
			return nil, fmt.Errorf("OCI layer %s returned HTTP %d", blobURL, blobResp.StatusCode)
		}
		blobBytes, readErr := io.ReadAll(blobResp.Body)
		_ = blobResp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		sum := sha256.Sum256(blobBytes)
		gotHex := hex.EncodeToString(sum[:])
		if gotHex != wantHex {
			return nil, fmt.Errorf("OCI layer %d digest mismatch: got sha256:%s, want %s", i, gotHex, layer.Digest)
		}
		if err := extractOCILayer(blobBytes, layer.MediaType, extractRoot); err != nil {
			return nil, fmt.Errorf("extracting OCI layer %d: %w", i, err)
		}
	}

	entries, treeHash, err := st.IngestDir(extractRoot)
	if err != nil {
		return nil, err
	}
	wantTree := "sha256:" + expectedHex
	if treeHash != wantTree {
		return nil, fmt.Errorf("OCI source %s:%s tree hash mismatch: got %s, want %s", pkg, ver, treeHash, wantTree)
	}

	m := &store.Manifest{
		FormatVersion: store.FormatVersion,
		Kind:          "source",
		Package:       pkg,
		Version:       ver,
		Output:        "src",
		License:       license,
		PURL:          purl,
		Entries:       entries,
		OutputHash:    treeHash,
	}
	if _, err := st.WriteSrcManifest(m); err != nil {
		return nil, err
	}
	return m, nil
}

func parseOCIURL(rawURL, rev string) (baseURL, repo, ref, pinnedDigest string, err error) {
	if strings.HasPrefix(rawURL, "oci://") {
		rest := strings.TrimPrefix(rawURL, "oci://")
		host, after, ok := strings.Cut(rest, "/")
		if !ok || host == "" || after == "" {
			return "", "", "", "", fmt.Errorf("invalid OCI URL %q", rawURL)
		}
		baseURL = "https://" + host
		if strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "localhost") {
			baseURL = "http://" + host
		}
		if r, dig, hasDig := strings.Cut(after, "@"); hasDig {
			repo = r
			ref = dig
			pinnedDigest = strings.ToLower(dig)
		} else {
			repo = after
			ref = rev
		}
		if ref == "" {
			return "", "", "", "", fmt.Errorf("OCI URL %q requires @sha256:<digest> or rev", rawURL)
		}
		return baseURL, repo, ref, pinnedDigest, nil
	}

	// Support explicit http(s)://<host>/v2/<repo>/manifests/<ref>.
	if strings.HasPrefix(rawURL, "https://") || strings.HasPrefix(rawURL, "http://") {
		idx := strings.Index(rawURL, "/v2/")
		if idx < 0 {
			return "", "", "", "", fmt.Errorf("invalid OCI HTTP URL %q (expected /v2/<repo>/manifests/<ref>)", rawURL)
		}
		baseURL = rawURL[:idx]
		tail := rawURL[idx+len("/v2/"):]
		r, refPart, ok := strings.Cut(tail, "/manifests/")
		if !ok || r == "" || refPart == "" {
			return "", "", "", "", fmt.Errorf("invalid OCI manifest URL %q", rawURL)
		}
		if strings.HasPrefix(strings.ToLower(refPart), "sha256:") {
			pinnedDigest = strings.ToLower(refPart)
		}
		return baseURL, r, refPart, pinnedDigest, nil
	}

	return "", "", "", "", fmt.Errorf("unsupported OCI URL scheme in %q", rawURL)
}

func extractOCILayer(data []byte, mediaType, destRoot string) error {
	var r io.Reader = bytes.NewReader(data)
	mt := strings.ToLower(mediaType)
	switch {
	case strings.Contains(mt, "gzip") || (len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b):
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return err
		}
		defer gr.Close()
		r = gr
	case strings.Contains(mt, "zstd") || (len(data) >= 4 && bytes.Equal(data[:4], []byte{0x28, 0xb5, 0x2f, 0xfd})):
		zr, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}

	tr := tar.NewReader(r)
	cleanRoot := filepath.Clean(destRoot)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./"))
		clean = strings.TrimPrefix(clean, "/")
		if clean == "." || clean == "" {
			continue
		}
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("tar path traversal blocked: %q", hdr.Name)
		}

		base := path.Base(clean)
		dir := path.Dir(clean)
		targetDir := filepath.Join(cleanRoot, filepath.FromSlash(dir))
		targetPath := filepath.Join(cleanRoot, filepath.FromSlash(clean))

		// OCI whiteout handling.
		if base == ".wh..wh..opq" {
			if ents, err := os.ReadDir(targetDir); err == nil {
				for _, de := range ents {
					_ = os.RemoveAll(filepath.Join(targetDir, de.Name()))
				}
			}
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			victim := strings.TrimPrefix(base, ".wh.")
			if victim != "" && victim != "." && victim != ".." {
				_ = os.RemoveAll(filepath.Join(targetDir, victim))
			}
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return err
			}
		case tar.TypeSymlink:
			_ = os.RemoveAll(targetPath)
			if err := os.MkdirAll(targetDir, 0o755); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(targetDir, 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777)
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
		}
	}
}
