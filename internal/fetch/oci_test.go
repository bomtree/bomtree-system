package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

func buildOCITarGz(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), "sha256:" + hex.EncodeToString(sum[:])
}

func TestFetchOCIWhiteoutCacheHitAndTamperRejection(t *testing.T) {
	layer1, dig1 := buildOCITarGz(t, map[string]string{
		"a.txt":   "alpha\n",
		"old.txt": "obsolete\n",
	})
	layer2, dig2 := buildOCITarGz(t, map[string]string{
		"b.txt":       "beta\n",
		".wh.old.txt": "",
	})

	manifest := ociManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Layers: []ociDescriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: dig1, Size: int64(len(layer1))},
			{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: dig2, Size: int64(len(layer2))},
		},
	}
	manifestBytes, _ := json.Marshal(manifest)
	msum := sha256.Sum256(manifestBytes)
	manifestDigest := "sha256:" + hex.EncodeToString(msum[:])

	blobs := map[string][]byte{
		dig1: layer1,
		dig2: layer2,
	}
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/v2/demo/app/manifests/" + manifestDigest:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(manifestBytes)
		case "/v2/demo/app/blobs/" + dig1:
			_, _ = w.Write(blobs[dig1])
		case "/v2/demo/app/blobs/" + dig2:
			_, _ = w.Write(blobs[dig2])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Precompute expected tree hash from a local staging store.
	expStore := store.New(t.TempDir())
	expDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(expDir, "a.txt"), []byte("alpha\n"), 0o644)
	_ = os.WriteFile(filepath.Join(expDir, "b.txt"), []byte("beta\n"), 0o644)
	_, expectedHash, err := expStore.IngestDir(expDir)
	if err != nil {
		t.Fatal(err)
	}

	st := store.New(t.TempDir())
	spec := eval.SourceSpec{
		Handler: "oci",
		URL:     srv.URL + "/v2/demo/app/manifests/" + manifestDigest,
		Hash:    expectedHash,
	}
	m, err := FetchSource(context.Background(), st, "demo-app", "1.0", "MIT", "", spec)
	if err != nil {
		t.Fatalf("FetchSource(oci): %v", err)
	}
	if m.OutputHash != expectedHash || len(m.Entries) != 2 {
		t.Fatalf("unexpected manifest (whiteout failed?): %+v", m)
	}
	for _, e := range m.Entries {
		if e.Path == "old.txt" {
			t.Fatalf("whiteout .wh.old.txt failed to delete old.txt")
		}
	}

	// Second fetch should hit cache with zero HTTP calls.
	prevHits := hits
	if _, err := FetchSource(context.Background(), st, "demo-app", "1.0", "MIT", "", spec); err != nil {
		t.Fatal(err)
	}
	if hits != prevHits {
		t.Fatalf("expected cache hit with zero HTTP calls, got %d new hits", hits-prevHits)
	}

	// Tamper a layer blob and verify rejection.
	tamperStore := store.New(t.TempDir())
	tampered := append([]byte(nil), layer2...)
	tampered[len(tampered)-1] ^= 0xff
	blobs[dig2] = tampered
	if _, err := FetchSource(context.Background(), tamperStore, "demo-app", "1.0", "MIT", "", spec); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected layer digest mismatch error, got %v", err)
	}
}
