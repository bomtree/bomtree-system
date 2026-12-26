package oci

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
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/fetch"
	"github.com/bomtree/bomtree-system/internal/store"
)

func makePkgManifest(t *testing.T, st *store.Store, pkg, ver string, files map[string]struct {
	body string
	mode uint32
	sym  string
}) *store.Manifest {
	t.Helper()
	var entries []store.Entry
	for p, spec := range files {
		if spec.sym != "" {
			entries = append(entries, store.Entry{
				Path:   p,
				Type:   "symlink",
				Mode:   0o777,
				Target: spec.sym,
			})
			continue
		}
		h, n, err := st.PutBlob(strings.NewReader(spec.body))
		if err != nil {
			t.Fatal(err)
		}
		m := spec.mode
		if m == 0 {
			m = 0o644
		}
		entries = append(entries, store.Entry{
			Path:   p,
			Type:   "reg",
			Mode:   m,
			Size:   n,
			SHA256: h,
		})
	}
	mf := &store.Manifest{
		FormatVersion: store.FormatVersion,
		Kind:          "binary",
		Package:       pkg,
		Version:       ver,
		Output:        "out",
		Entries:       entries,
	}
	if _, err := st.WritePkgManifest(mf); err != nil {
		t.Fatal(err)
	}
	return mf
}

func readTarMap(t *testing.T, r io.Reader) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name] = data
	}
}

func readLayerEntries(t *testing.T, blob []byte, compression string) ([]*tar.Header, map[string][]byte, string) {
	t.Helper()
	var r io.Reader = bytes.NewReader(blob)
	switch compression {
	case CompressionGzip:
		gr, err := gzip.NewReader(bytes.NewReader(blob))
		if err != nil {
			t.Fatalf("gzip open: %v", err)
		}
		defer gr.Close()
		r = gr
	case CompressionZstd:
		zr, err := zstd.NewReader(bytes.NewReader(blob))
		if err != nil {
			t.Fatalf("zstd open: %v", err)
		}
		defer zr.Close()
		r = zr
	}
	rawTar, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("reading decompressed layer: %v", err)
	}
	sum := sha256.Sum256(rawTar)
	diffID := "sha256:" + hex.EncodeToString(sum[:])

	var hdrs []*tar.Header
	contents := make(map[string][]byte)
	tr := tar.NewReader(bytes.NewReader(rawTar))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		hdrs = append(hdrs, hdr)
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			contents[hdr.Name] = b
		}
	}
	return hdrs, contents, diffID
}

func TestSplitTag(t *testing.T) {
	cases := []struct {
		in, wantRepo, wantRef string
	}{
		{"nginx", "nginx", "latest"},
		{"my-app:v1.2", "my-app", "v1.2"},
		{"localhost:5000/org/app:sha123", "localhost:5000/org/app", "sha123"},
		{"localhost:5000/org/app", "localhost:5000/org/app", "latest"},
	}
	for _, tc := range cases {
		r, ref := SplitTag(tc.in)
		if r != tc.wantRepo || ref != tc.wantRef {
			t.Errorf("SplitTag(%q) = (%q, %q), want (%q, %q)", tc.in, r, ref, tc.wantRepo, tc.wantRef)
		}
	}
	normCases := map[string]string{
		"nginx":                         "docker.io/library/nginx:latest",
		"my-app:v1.2":                   "docker.io/library/my-app:v1.2",
		"myorg/my-app:v1":               "docker.io/myorg/my-app:v1",
		"ghcr.io/org/app:v1":            "ghcr.io/org/app:v1",
		"localhost:5000/org/app:sha123": "localhost:5000/org/app:sha123",
	}
	for in, want := range normCases {
		if got := NormalizeOCIRef(in); got != want {
			t.Errorf("NormalizeOCIRef(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDeterminismAndCompressionMatrix(t *testing.T) {
	ctx := context.Background()
	st := store.New(t.TempDir())
	mf := makePkgManifest(t, st, "hello", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{
		"usr/bin/sh":                                 {body: "#!/bin/sh\necho hi\n", mode: 0o755},
		"usr/share/factory/etc/app/app.conf":         {body: "from-factory=1\n", mode: 0o644},
		"usr/share/factory/etc/ssl/certs/ca-certificates.crt": {body: "CERT\n", mode: 0o644},
	})

	for _, comp := range []string{CompressionNone, CompressionGzip, CompressionZstd} {
		t.Run(comp, func(t *testing.T) {
			out1 := filepath.Join(t.TempDir(), "img1.tar")
			out2 := filepath.Join(t.TempDir(), "img2.tar")
			opts := BuildOptions{
				Store:       st,
				Platforms:   []PlatformInput{{Arch: "x86_64", Manifests: []*store.Manifest{mf}, Packages: []string{"hello:1.0"}}},
				Tag:         "test/hello:" + comp,
				Format:      FormatOCIArchive,
				Compression: comp,
				LayerMode:   LayerModeSingle,
				OutputPath:  out1,
			}
			res1, err := Build(ctx, opts)
			if err != nil {
				t.Fatalf("Build 1 (%s): %v", comp, err)
			}
			opts.OutputPath = out2
			res2, err := Build(ctx, opts)
			if err != nil {
				t.Fatalf("Build 2 (%s): %v", comp, err)
			}
			if res1.ImageDigest != res2.ImageDigest {
				t.Fatalf("digest mismatch: %s != %s", res1.ImageDigest, res2.ImageDigest)
			}
			b1, _ := os.ReadFile(out1)
			b2, _ := os.ReadFile(out2)
			if !bytes.Equal(b1, b2) {
				t.Fatalf("expected byte-for-byte identical archives for compression=%s", comp)
			}

			// Verify OCI structure, blob digests, and diff_ids.
			files := readTarMap(t, bytes.NewReader(b1))
			if _, ok := files["manifest.json"]; ok {
				t.Fatalf("pure oci-archive must not contain docker manifest.json")
			}
			var layout ImageLayout
			if err := json.Unmarshal(files["oci-layout"], &layout); err != nil || layout.ImageLayoutVersion != "1.0.0" {
				t.Fatalf("invalid oci-layout: %s (%v)", files["oci-layout"], err)
			}
			var idx Index
			if err := json.Unmarshal(files["index.json"], &idx); err != nil || len(idx.Manifests) != 1 {
				t.Fatalf("invalid index.json: %s (%v)", files["index.json"], err)
			}
			desc := idx.Manifests[0]
			if desc.Annotations[AnnotationRefName] != NormalizeOCIRef(opts.Tag) {
				t.Fatalf("missing tag annotation %s: %+v (want %q)", AnnotationRefName, desc.Annotations, NormalizeOCIRef(opts.Tag))
			}
			mfBytes := files["blobs/sha256/"+store.TrimHashPrefix(desc.Digest)]
			var om Manifest
			if err := json.Unmarshal(mfBytes, &om); err != nil {
				t.Fatal(err)
			}
			if om.Layers[0].MediaType != layerMediaType(comp) {
				t.Fatalf("layer mediaType = %s, want %s", om.Layers[0].MediaType, layerMediaType(comp))
			}
			cfgBytes := files["blobs/sha256/"+store.TrimHashPrefix(om.Config.Digest)]
			var ic ImageConfig
			if err := json.Unmarshal(cfgBytes, &ic); err != nil {
				t.Fatal(err)
			}
			layerBlob := files["blobs/sha256/"+store.TrimHashPrefix(om.Layers[0].Digest)]
			lsum := sha256.Sum256(layerBlob)
			if "sha256:"+hex.EncodeToString(lsum[:]) != om.Layers[0].Digest {
				t.Fatalf("layer blob digest mismatch")
			}
			_, _, diffID := readLayerEntries(t, layerBlob, comp)
			if diffID != ic.RootFS.DiffIDs[0] {
				t.Fatalf("diff_id mismatch: got %s, want %s", diffID, ic.RootFS.DiffIDs[0])
			}
			if len(ic.Config.Cmd) != 1 || ic.Config.Cmd[0] != "/bin/sh" {
				t.Fatalf("expected auto-detected Cmd [/bin/sh], got %v", ic.Config.Cmd)
			}
			if !strings.Contains(strings.Join(ic.Config.Env, "\n"), "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt") {
				t.Fatalf("expected SSL_CERT_FILE in Env, got %v", ic.Config.Env)
			}
		})
	}
}

func TestRootfsContentsOverlaySonamesAndSBOM(t *testing.T) {
	ctx := context.Background()
	st := store.New(t.TempDir())

	// Unconflicted library + two conflicting variants of libmath.so.1.
	libGreet := makePkgManifest(t, st, "libgreet", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{
		"usr/lib/bomtree/libgreet-aaa/libgreet.so.1": {body: "greet", mode: 0o755},
	})
	libMathA := makePkgManifest(t, st, "libmath", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{
		"usr/lib/bomtree/libmath-111/libmath.so.1": {body: "m1", mode: 0o755},
	})
	libMathB := makePkgManifest(t, st, "libmath", "2.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{
		"usr/lib/bomtree/libmath-222/libmath.so.1": {body: "m2", mode: 0o755},
	})
	app := makePkgManifest(t, st, "app", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{
		"usr/bin/bash":                        {body: "bash", mode: 0o755},
		"usr/share/factory/etc/app/app.conf":  {body: "factory-val\n", mode: 0o644},
		"usr/share/factory/etc/app/only.conf": {body: "only-factory\n", mode: 0o644},
	})

	overlay := t.TempDir()
	_ = os.MkdirAll(filepath.Join(overlay, "etc", "app"), 0o755)
	_ = os.WriteFile(filepath.Join(overlay, "etc", "app", "app.conf"), []byte("overlay-wins\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(overlay, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(overlay, "bin", "custom"), []byte("custom-bin\n"), 0o755)

	sbomData := []byte(`{"bom":"spdx-test"}`)
	outPath := filepath.Join(t.TempDir(), "docker.tar")
	res, err := Build(ctx, BuildOptions{
		Store: st,
		Platforms: []PlatformInput{{
			Arch:      "x86_64",
			Manifests: []*store.Manifest{libGreet, libMathA, libMathB, app},
			Packages:  []string{"app:1.0", "libgreet:1.0", "libmath:1.0", "libmath:2.0"},
			SBOMBytes: sbomData,
		}},
		Tag:         "test/rootfs:v1",
		Format:      FormatDockerArchive,
		Compression: CompressionNone,
		LayerMode:   LayerModePackage,
		OverlayDir:  overlay,
		ExposedPorts: []string{"8080"},
		OutputPath:  outPath,
	})
	if err != nil {
		t.Fatalf("Build package layers: %v", err)
	}
	if len(res.Platforms[0].LayerDigests) != 5 { // 4 packages + 1 glue layer
		t.Fatalf("expected 5 layers (4 pkgs + glue), got %d", len(res.Platforms[0].LayerDigests))
	}

	raw, _ := os.ReadFile(outPath)
	files := readTarMap(t, bytes.NewReader(raw))
	if _, ok := files["manifest.json"]; !ok {
		t.Fatalf("docker-archive missing manifest.json")
	}
	if _, ok := files["repositories"]; !ok {
		t.Fatalf("docker-archive missing repositories")
	}

	// Flatten all layers in order to verify final effective container rootfs.
	finalMode := make(map[string]int64)
	finalSym := make(map[string]string)
	finalBody := make(map[string][]byte)
	for _, ld := range res.Platforms[0].LayerDigests {
		hdrs, bodies, _ := readLayerEntries(t, files["blobs/sha256/"+store.TrimHashPrefix(ld)], CompressionNone)
		for _, h := range hdrs {
			name := strings.TrimSuffix(h.Name, "/")
			finalMode[name] = h.Mode
			if h.Typeflag == tar.TypeSymlink {
				finalSym[name] = h.Linkname
			}
			if b, ok := bodies[h.Name]; ok {
				finalBody[name] = b
			}
		}
	}

	// Merged-/usr root symlinks
	for link, target := range mergedUsrRootSymlinks {
		if finalSym[link] != target {
			t.Errorf("symlink %s = %q, want %q", link, finalSym[link], target)
		}
	}
	// FHS modes including sticky bit on tmp and var/tmp
	if finalMode["tmp"]&0o7777 != 0o1777 || finalMode["var/tmp"]&0o7777 != 0o1777 {
		t.Errorf("expected sticky 01777 on tmp/var/tmp, got tmp=%o var/tmp=%o", finalMode["tmp"], finalMode["var/tmp"])
	}
	if finalMode["root"]&0o7777 != 0o700 {
		t.Errorf("expected 0700 on root, got %o", finalMode["root"])
	}
	if finalSym["var/run"] != "../run" {
		t.Errorf("expected var/run -> ../run, got %q", finalSym["var/run"])
	}
	// Auto-synthesized unconflicted libgreet.so.1; conflicted libmath.so.1 must NOT be symlinked at /usr/lib/libmath.so.1
	if finalSym["usr/lib/libgreet.so.1"] != "bomtree/libgreet-aaa/libgreet.so.1" {
		t.Errorf("expected libgreet.so.1 symlink, got %q", finalSym["usr/lib/libgreet.so.1"])
	}
	if _, exists := finalSym["usr/lib/libmath.so.1"]; exists {
		t.Errorf("conflicted libmath.so.1 must remain isolated")
	}
	// Factory /etc + overlay precedence + merged-/usr overlay path rewrite
	if string(finalBody["etc/app/app.conf"]) != "overlay-wins\n" {
		t.Errorf("overlay should win for etc/app/app.conf, got %q", finalBody["etc/app/app.conf"])
	}
	if string(finalBody["etc/app/only.conf"]) != "only-factory\n" {
		t.Errorf("factory file missing: %q", finalBody["etc/app/only.conf"])
	}
	if string(finalBody["usr/bin/custom"]) != "custom-bin\n" {
		t.Errorf("overlay bin/custom should be normalized to usr/bin/custom, got %q", finalBody["usr/bin/custom"])
	}
	// Baseline /etc checks (and deliberate omission of resolv.conf & hosts)
	passwd := string(finalBody["etc/passwd"])
	for _, user := range []string{"root:", "nonroot:x:65532:65532:", "nobody:x:65534:65534:"} {
		if !strings.Contains(passwd, user) {
			t.Errorf("etc/passwd missing %q", user)
		}
	}
	for _, forbidden := range []string{"etc/resolv.conf", "etc/hosts"} {
		if _, exists := finalBody[forbidden]; exists {
			t.Errorf("must not bake %s into image", forbidden)
		}
	}
	// Embedded SBOM
	if !bytes.Equal(finalBody[sbomRootPath], sbomData) {
		t.Errorf("embedded SBOM mismatch: %q", finalBody[sbomRootPath])
	}
	// ExposedPort normalized to 8080/tcp & bash auto-detected as Cmd
	var dmf []dockerManifestItem
	_ = json.Unmarshal(files["manifest.json"], &dmf)
	var ic ImageConfig
	_ = json.Unmarshal(files[dmf[0].Config], &ic)
	if len(ic.Config.Cmd) != 1 || ic.Config.Cmd[0] != "/bin/bash" {
		t.Errorf("expected Cmd [/bin/bash], got %v", ic.Config.Cmd)
	}
	if _, ok := ic.Config.ExposedPorts["8080/tcp"]; !ok {
		t.Errorf("expected ExposedPorts 8080/tcp, got %+v", ic.Config.ExposedPorts)
	}
}

func TestDistrolessEmptyCmdAndMultiArchIndexAndDockerArchiveRejected(t *testing.T) {
	ctx := context.Background()
	st := store.New(t.TempDir())
	mfX64 := makePkgManifest(t, st, "svc", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{"usr/bin/svc": {body: "x64", mode: 0o755}})
	mfArm64 := makePkgManifest(t, st, "svc", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{"usr/bin/svc": {body: "arm64", mode: 0o755}})

	// Reject multi-arch on docker-archive.
	if _, err := Build(ctx, BuildOptions{
		Store: st,
		Platforms: []PlatformInput{
			{Arch: "x86_64", Manifests: []*store.Manifest{mfX64}},
			{Arch: "aarch64", Manifests: []*store.Manifest{mfArm64}},
		},
		Format:     FormatDockerArchive,
		OutputPath: filepath.Join(t.TempDir(), "bad.tar"),
	}); err == nil || !strings.Contains(err.Error(), "single-platform") {
		t.Fatalf("expected docker-archive multi-arch rejection, got %v", err)
	}

	// Succeed on oci-dir with nested OCI Image Index.
	outDir := filepath.Join(t.TempDir(), "multi-oci")
	res, err := Build(ctx, BuildOptions{
		Store: st,
		Platforms: []PlatformInput{
			{Arch: "x86_64", Manifests: []*store.Manifest{mfX64}},
			{Arch: "aarch64", Manifests: []*store.Manifest{mfArm64}},
		},
		Tag:        "test/svc:multi",
		Format:     FormatOCIDir,
		OutputPath: outDir,
	})
	if err != nil {
		t.Fatalf("multi-arch Build: %v", err)
	}
	if res.IndexDigest == "" || res.IndexDigest != res.ImageDigest {
		t.Fatalf("expected IndexDigest == ImageDigest for multi-arch, got %+v", res)
	}
	idxBytes, err := os.ReadFile(filepath.Join(outDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var top Index
	if err := json.Unmarshal(idxBytes, &top); err != nil {
		t.Fatal(err)
	}
	if top.Manifests[0].MediaType != MediaTypeImageIndex {
		t.Fatalf("expected nested image index descriptor, got %s", top.Manifests[0].MediaType)
	}
	innerBytes, err := os.ReadFile(filepath.Join(outDir, "blobs", "sha256", store.TrimHashPrefix(top.Manifests[0].Digest)))
	if err != nil {
		t.Fatal(err)
	}
	var inner Index
	if err := json.Unmarshal(innerBytes, &inner); err != nil {
		t.Fatal(err)
	}
	if len(inner.Manifests) != 2 || inner.Manifests[0].Platform.Architecture != "amd64" || inner.Manifests[1].Platform.Architecture != "arm64" {
		t.Fatalf("unexpected inner index manifests: %+v", inner.Manifests)
	}

	// Distroless image (no bash/sh) should leave Cmd empty.
	mfBytes, _ := os.ReadFile(filepath.Join(outDir, "blobs", "sha256", store.TrimHashPrefix(inner.Manifests[0].Digest)))
	var om Manifest
	_ = json.Unmarshal(mfBytes, &om)
	cfgBytes, _ := os.ReadFile(filepath.Join(outDir, "blobs", "sha256", store.TrimHashPrefix(om.Config.Digest)))
	var ic ImageConfig
	_ = json.Unmarshal(cfgBytes, &ic)
	if len(ic.Config.Cmd) != 0 || len(ic.Config.Entrypoint) != 0 {
		t.Fatalf("expected empty Cmd/Entrypoint for distroless image, got cmd=%v ep=%v", ic.Config.Cmd, ic.Config.Entrypoint)
	}
}

func TestRoundTripWithFetchOCI(t *testing.T) {
	ctx := context.Background()
	srcStore := store.New(t.TempDir())
	mf := makePkgManifest(t, srcStore, "rt-app", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{
		"usr/bin/rt-app": {body: "roundtrip\n", mode: 0o755},
	})

	ociDir := filepath.Join(t.TempDir(), "oci")
	res, err := Build(ctx, BuildOptions{
		Store:       srcStore,
		Platforms:   []PlatformInput{{Arch: "x86_64", Manifests: []*store.Manifest{mf}}},
		Tag:         "test/rt:1",
		Format:      FormatOCIDir,
		Compression: CompressionGzip,
		OutputPath:  ociDir,
	})
	if err != nil {
		t.Fatalf("Build oci-dir: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/test/rt/manifests/"):
			dig := strings.TrimPrefix(r.URL.Path, "/v2/test/rt/manifests/")
			data, err := os.ReadFile(filepath.Join(ociDir, "blobs", "sha256", store.TrimHashPrefix(dig)))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", MediaTypeImageManifest)
			_, _ = w.Write(data)
		case strings.HasPrefix(r.URL.Path, "/v2/test/rt/blobs/"):
			dig := strings.TrimPrefix(r.URL.Path, "/v2/test/rt/blobs/")
			data, err := os.ReadFile(filepath.Join(ociDir, "blobs", "sha256", store.TrimHashPrefix(dig)))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Precompute expected tree hash by extracting layer via fetchOCI.
	layerData, _ := os.ReadFile(filepath.Join(ociDir, "blobs", "sha256", store.TrimHashPrefix(res.Platforms[0].LayerDigests[0])))
	expStore := store.New(t.TempDir())
	expDir := t.TempDir()
	gr, _ := gzip.NewReader(bytes.NewReader(layerData))
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(expDir, filepath.FromSlash(strings.TrimSuffix(hdr.Name, "/")))
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = os.MkdirAll(target, 0o755)
		case tar.TypeSymlink:
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.Symlink(hdr.Linkname, target)
		case tar.TypeReg:
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			f, _ := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777)
			_, _ = io.Copy(f, tr)
			_ = f.Close()
		}
	}
	_ = gr.Close()
	_, wantHash, err := expStore.IngestDir(expDir)
	if err != nil {
		t.Fatal(err)
	}

	dstStore := store.New(t.TempDir())
	fetched, err := fetch.FetchSource(ctx, dstStore, "rt-app", "1.0", "MIT", "", eval.SourceSpec{
		Handler: "oci",
		URL:     srv.URL + "/v2/test/rt/manifests/" + res.ImageDigest,
		Hash:    wantHash,
	})
	if err != nil {
		t.Fatalf("fetch.FetchSource(oci) round-trip failed: %v", err)
	}
	if fetched.OutputHash != wantHash {
		t.Fatalf("round-trip hash mismatch: got %s, want %s", fetched.OutputHash, wantHash)
	}
}

func TestMockLoadIntoDaemon(t *testing.T) {
	binDir := t.TempDir()
	captured := filepath.Join(binDir, "stdin.tar")
	mock := filepath.Join(binDir, "mock-docker")
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" != \"load\" ]; then exit 2; fi\ncat > %q\necho 'Loaded image: mock:1'\n", captured)
	if err := os.WriteFile(mock, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	out, rt, err := LoadIntoDaemon(context.Background(), mock, strings.NewReader("payload"), false)
	if err != nil || rt != mock || !strings.Contains(out, "Loaded image: mock:1") {
		t.Fatalf("LoadIntoDaemon unexpected result: out=%q rt=%q err=%v", out, rt, err)
	}
	got, _ := os.ReadFile(captured)
	if string(got) != "payload" {
		t.Fatalf("mock docker received %q, want %q", got, "payload")
	}

	// Failing mock with multi-arch should include hint.
	failMock := filepath.Join(binDir, "fail-docker")
	_ = os.WriteFile(failMock, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755)
	if _, _, err := LoadIntoDaemon(context.Background(), failMock, strings.NewReader("x"), true); err == nil || !strings.Contains(err.Error(), "multi-arch") {
		t.Fatalf("expected multi-arch hint in error, got %v", err)
	}
}

func TestLiveDockerLoadAndRun(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker daemon unavailable: %v", err)
	}

	// Build a tiny static Go binary so the container needs zero shared libraries.
	srcDir := t.TempDir()
	goSrc := `package main
import (
	"fmt"
	"os"
)
func main() {
	fac, _ := os.ReadFile("/etc/bomtree-test/factory.txt")
	ov, _ := os.ReadFile("/etc/bomtree-test/overlay.txt")
	fmt.Printf("OK factory=%s overlay=%s env=%s\n", string(fac), string(ov), os.Getenv("BT_GREET"))
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(srcDir, "probe")
	cmd := exec.Command("go", "build", "-o", binPath, filepath.Join(srcDir, "main.go"))
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building static probe binary: %v\n%s", err, out)
	}
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}

	st := store.New(t.TempDir())
	mf := makePkgManifest(t, st, "probe", "1.0", map[string]struct {
		body string
		mode uint32
		sym  string
	}{
		"usr/bin/probe":                            {body: string(binBytes), mode: 0o755},
		"usr/share/factory/etc/bomtree-test/factory.txt": {body: "FVAL", mode: 0o644},
		"usr/share/factory/etc/bomtree-test/overlay.txt": {body: "OLD", mode: 0o644},
	})
	overlay := t.TempDir()
	_ = os.MkdirAll(filepath.Join(overlay, "etc", "bomtree-test"), 0o755)
	_ = os.WriteFile(filepath.Join(overlay, "etc", "bomtree-test", "overlay.txt"), []byte("OVAL"), 0o644)

	tag := fmt.Sprintf("bomtree-oci-smoke:%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = exec.Command("docker", "rmi", "-f", tag).Run()
	})

	host := eval.HostPlatform()
	res, err := Build(context.Background(), BuildOptions{
		Store:       st,
		Platforms:   []PlatformInput{{Arch: host.Arch, Manifests: []*store.Manifest{mf}, Packages: []string{"probe:1.0"}}},
		Tag:         tag,
		Format:      FormatOCIArchive,
		Compression: CompressionGzip,
		OverlayDir:  overlay,
		Entrypoint:  []string{"/bin/probe"},
		Env:         map[string]string{"BT_GREET": "hello-oci"},
		Labels:      map[string]string{"org.example.smoke": "yes"},
		Load:        true,
	})
	if err != nil {
		t.Fatalf("live docker Build+Load failed: %v", err)
	}
	if !res.Loaded {
		t.Fatalf("expected res.Loaded=true, got %+v", res)
	}
	t.Logf("docker load output: %q", res.LoadOutput)
	if lsOut, err := exec.Command("docker", "image", "ls", "--no-trunc").CombinedOutput(); err == nil {
		t.Logf("docker image ls:\n%s", lsOut)
	}

	inspectOut, err := exec.Command("docker", "image", "inspect", "--format", "{{index .Config.Labels \"org.example.smoke\"}}|{{index .Config.Labels \"org.bomtree.packages\"}}", tag).CombinedOutput()
	if err != nil {
		t.Fatalf("docker image inspect %s failed: %v\n%s", tag, err, inspectOut)
	}
	if strings.TrimSpace(string(inspectOut)) != "yes|probe:1.0" {
		t.Fatalf("unexpected inspect labels: %q", string(inspectOut))
	}

	runOut, err := exec.Command("docker", "run", "--rm", tag).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run --rm %s failed: %v\n%s", tag, err, runOut)
	}
	want := "OK factory=FVAL overlay=OVAL env=hello-oci"
	if strings.TrimSpace(string(runOut)) != want {
		t.Fatalf("docker run output = %q, want %q", strings.TrimSpace(string(runOut)), want)
	}
}
