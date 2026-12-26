package cache

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/bomtree/bomtree-system/internal/store"
)

func seedStoreWithPkg(t *testing.T, st *store.Store, inputHash, pkg, ver string, body []byte) *store.Realisation {
	t.Helper()
	h, sz, err := st.PutBlob(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	m := &store.Manifest{
		Kind:       "binary",
		Package:    pkg,
		Version:    ver,
		Output:     "out",
		TargetArch: "x86_64",
		Entries: []store.Entry{
			{Path: "usr/bin/" + pkg, Type: "reg", Mode: 0o755, Size: sz, SHA256: h},
		},
	}
	outHash, err := m.ComputeOutputHash()
	if err != nil {
		t.Fatal(err)
	}
	m.OutputHash = outHash
	if _, err := st.WritePkgManifest(m); err != nil {
		t.Fatal(err)
	}
	r := &store.Realisation{
		InputHash:          inputHash,
		EffectiveInputHash: inputHash,
		Package:            pkg,
		Version:            ver,
		TargetArch:         "x86_64",
		Outputs:            map[string]string{"out": outHash},
	}
	if err := st.WriteRealisation(inputHash, r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEvalTrustPolicySource(t *testing.T) {
	pub1, _, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	src := []byte(`trust_policy(
    keys = {
        "ci-eu": "` + pub1.String() + `",
        "ci-us": "` + pub2.String() + `",
    },
    quorum = 2,
)
`)
	pol, err := EvalTrustPolicySource("keys.bt", src)
	if err != nil {
		t.Fatalf("EvalTrustPolicySource: %v", err)
	}
	if pol.Quorum != 2 || len(pol.Keys) != 2 {
		t.Fatalf("unexpected trust policy: %+v", pol)
	}
	if _, err := EvalTrustPolicySource("bad.bt", []byte(`trust_policy(keys = {"a": "bogus:123"}, quorum = 1)`)); err == nil {
		t.Fatal("expected error for invalid key prefix")
	}
}

func TestMultiBuilderQuorumPushPullAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	inputHash := "sha256:" + strings.Repeat("a", 64)

	stBuild1 := store.New(t.TempDir())
	stBuild2 := store.New(t.TempDir())
	r := seedStoreWithPkg(t, stBuild1, inputHash, "hello", "1.0.0", []byte("deterministic-binary"))
	seedStoreWithPkg(t, stBuild2, inputHash, "hello", "1.0.0", []byte("deterministic-binary"))

	pub1, priv1, _ := store.GenerateHybridKeyPair(nil)
	pub2, priv2, _ := store.GenerateHybridKeyPair(nil)

	// Serve in-memory HTTP cache supporting GET/HEAD/PUT.
	var mu sync.Mutex
	objs := make(map[string][]byte)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key := strings.TrimPrefix(req.URL.Path, "/")
		mu.Lock()
		defer mu.Unlock()
		switch req.Method {
		case http.MethodHead:
			if _, ok := objs[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := objs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		case http.MethodPut:
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(req.Body)
			objs[key] = buf.Bytes()
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Builder 1 pushes first signature.
	ps1, err := client.PushRealisation(ctx, stBuild1, inputHash, priv1, "ci-eu", "ci-eu")
	if err != nil {
		t.Fatalf("PushRealisation 1: %v", err)
	}
	if ps1.UploadedBlobs != 1 || ps1.UploadedManifests != 1 {
		t.Fatalf("unexpected push stats 1: %+v", ps1)
	}

	// Pull with quorum=2 returns ErrUntrustedSigner while only 1 builder signed.
	stConsumer := store.New(t.TempDir())
	pol2 := &TrustPolicy{
		Keys:   map[string]*store.Verifier{"ci-eu": pub1, "ci-us": pub2},
		Quorum: 2,
	}
	if _, _, err := client.PullRealisation(ctx, stConsumer, inputHash, pol2); !errors.Is(err, store.ErrUntrustedSigner) || !strings.Contains(err.Error(), "quorum") {
		t.Fatalf("expected ErrUntrustedSigner quorum error with 1/2 sigs, got: %v", err)
	}

	// Pull trusting only an unknown key ID returns ErrUntrustedSigner and stores nothing.
	stUnknown := store.New(t.TempDir())
	polUnknown := &TrustPolicy{
		Keys:   map[string]*store.Verifier{"other-builder": pub2},
		Quorum: 1,
	}
	if _, _, err := client.PullRealisation(ctx, stUnknown, inputHash, polUnknown); !errors.Is(err, store.ErrUntrustedSigner) {
		t.Fatalf("expected ErrUntrustedSigner for unknown signer, got: %v", err)
	}
	if _, err := stUnknown.ReadRealisation(inputHash); !os.IsNotExist(err) {
		t.Fatalf("expected nothing stored for unknown signer, got err=%v", err)
	}

	// Builder 2 pushes independently -> merges signature and skips already-uploaded blob/manifest.
	ps2, err := client.PushRealisation(ctx, stBuild2, inputHash, priv2, "ci-us", "ci-us")
	if err != nil {
		t.Fatalf("PushRealisation 2: %v", err)
	}
	if ps2.SkippedBlobs != 1 || ps2.SkippedManifests != 1 || ps2.MergedSignatures != 1 {
		t.Fatalf("unexpected push stats 2: %+v", ps2)
	}

	// Pull with quorum=2 into fresh empty store -> succeeds!
	pulled, pullStats, err := client.PullRealisation(ctx, stConsumer, inputHash, pol2)
	if err != nil {
		t.Fatalf("PullRealisation 2-of-2: %v", err)
	}
	if pullStats.DownloadedBlobs != 1 || pullStats.DownloadedManifests != 1 {
		t.Fatalf("unexpected pull stats: %+v", pullStats)
	}
	if pulled.Outputs["out"] != r.Outputs["out"] {
		t.Fatalf("output hash mismatch: %s vs %s", pulled.Outputs["out"], r.Outputs["out"])
	}

	// Second pull skips already-present blob.
	_, pullStats2, err := client.PullRealisation(ctx, stConsumer, inputHash, pol2)
	if err != nil {
		t.Fatalf("PullRealisation repeat: %v", err)
	}
	if pullStats2.SkippedBlobs != 1 || pullStats2.DownloadedBlobs != 0 {
		t.Fatalf("expected skipped blob on repeat pull, got %+v", pullStats2)
	}

	// Tamper a blob in the cache -> fresh store MUST reject before storing.
	enc, _ := zstd.NewWriter(nil)
	defer enc.Close()
	tampered := enc.EncodeAll([]byte("evil-binary"), nil)
	mu.Lock()
	for k := range objs {
		if strings.HasPrefix(k, "objects/") {
			objs[k] = tampered
		}
	}
	mu.Unlock()
	if _, _, err := client.PullRealisation(ctx, store.New(t.TempDir()), inputHash, pol2); err == nil || !strings.Contains(err.Error(), "tampered") {
		t.Fatalf("expected tampered blob error, got: %v", err)
	}

	// Tamper manifest in the cache -> MUST reject.
	tamperedManifest := enc.EncodeAll([]byte(`{"format_version":1,"entries":[]}`), nil)
	mu.Lock()
	for k := range objs {
		if strings.HasPrefix(k, "pkg/") {
			objs[k] = tamperedManifest
		}
	}
	mu.Unlock()
	if _, _, err := client.PullRealisation(ctx, store.New(t.TempDir()), inputHash, pol2); err == nil || !strings.Contains(err.Error(), "tampered") {
		t.Fatalf("expected tampered manifest error, got: %v", err)
	}
}

func TestS3SigV4AndDirBackend(t *testing.T) {
	ctx := context.Background()

	// DirBackend (file://) round-trip.
	dirClient, err := NewClient("file://" + t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := dirClient.Backend.Put(ctx, "hello/world.txt", []byte("hi"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if ok, err := dirClient.Backend.Head(ctx, "hello/world.txt"); err != nil || !ok {
		t.Fatalf("DirBackend Head = (%v, %v)", ok, err)
	}
	got, err := dirClient.Backend.Get(ctx, "hello/world.txt")
	if err != nil || string(got) != "hi" {
		t.Fatalf("DirBackend Get = (%q, %v)", got, err)
	}
	if _, err := dirClient.Backend.Get(ctx, "missing.txt"); err == nil || !os.IsNotExist(err) {
		t.Fatalf("expected ErrNotExist, got %v", err)
	}

	// S3Backend SigV4 header verification against mock server.
	var gotAuth, gotHash, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotAuth = req.Header.Get("Authorization")
		gotHash = req.Header.Get("X-Amz-Content-Sha256")
		gotPath = req.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s3b := &S3Backend{
		Bucket:    "bomtree-cache",
		Prefix:    "prod",
		Region:    "eu-central-1",
		Endpoint:  srv.URL,
		AccessKey: "AKIAEXAMPLE",
		SecretKey: "SECRETEXAMPLE",
		Client:    srv.Client(),
		Now:       func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) },
	}
	if err := s3b.Put(ctx, "cache-info.json", []byte("{}"), "application/json"); err != nil {
		t.Fatalf("S3 Put: %v", err)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261225/eu-central-1/s3/aws4_request, SignedHeaders=") {
		t.Fatalf("unexpected SigV4 Authorization header: %q", gotAuth)
	}
	if gotHash == "" || gotHash == emptySHA256 {
		t.Fatalf("unexpected X-Amz-Content-Sha256: %q", gotHash)
	}
	if gotPath != "/bomtree-cache/prod/cache-info.json" {
		t.Fatalf("unexpected S3 path: %q", gotPath)
	}
}

func TestPullRealisationSplitFiltering(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &TrustPolicy{
		Keys:   map[string]*store.Verifier{"b1": pub},
		Quorum: 1,
	}

	inputHash := "sha256:" + strings.Repeat("d", 64)
	stSrc := store.New(t.TempDir())
	if err := stSrc.EnsureDirs(); err != nil {
		t.Fatal(err)
	}

	splitBodies := map[string][]byte{
		"out":   []byte("runtime-bin"),
		"dev":   []byte("header-file"),
		"doc":   []byte("man-page"),
		"debug": []byte("dwarf-syms"),
	}
	outputs := make(map[string]string, len(splitBodies))
	for split, body := range splitBodies {
		digest, size, err := stSrc.PutBlob(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       "openssl",
			Version:       "3.4.0",
			Output:        split,
			TargetArch:    "x86_64",
			Entries: []store.Entry{
				{Path: "usr/share/" + split, Type: "reg", Mode: 0o644, Size: size, SHA256: digest},
			},
		}
		h, err := m.ComputeOutputHash()
		if err != nil {
			t.Fatal(err)
		}
		m.OutputHash = h
		if _, err := stSrc.WritePkgManifest(m); err != nil {
			t.Fatal(err)
		}
		outputs[split] = h
	}
	r := &store.Realisation{
		FormatVersion:      store.FormatVersion,
		InputHash:          inputHash,
		EffectiveInputHash: inputHash,
		Package:            "openssl",
		Version:            "3.4.0",
		TargetArch:         "x86_64",
		Outputs:            outputs,
	}
	if err := stSrc.WriteRealisation(inputHash, r); err != nil {
		t.Fatal(err)
	}

	client, err := NewClient("file://" + t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PushRealisation(ctx, stSrc, inputHash, priv, "ci-1", "b1"); err != nil {
		t.Fatalf("PushRealisation: %v", err)
	}

	// Pull only "out".
	stDst := store.New(t.TempDir())
	pulled, stats1, err := client.PullRealisation(ctx, stDst, inputHash, policy, "out")
	if err != nil {
		t.Fatalf("PullRealisation(out): %v", err)
	}
	if stats1.DownloadedManifests != 1 || stats1.DownloadedBlobs != 1 || stats1.SkippedManifests != 0 {
		t.Fatalf("unexpected stats1: %+v", stats1)
	}
	// Full realisation JSON (all 4 outputs) is preserved locally so signatures remain valid.
	if len(pulled.Outputs) != 4 {
		t.Fatalf("expected full 4-output map in realisation, got %v", pulled.Outputs)
	}
	if _, err := stDst.ReadPkgManifestByHash(outputs["out"], "out"); err != nil {
		t.Fatalf("expected out manifest locally: %v", err)
	}
	for _, s := range []string{"dev", "doc", "debug"} {
		if _, err := stDst.ReadPkgManifestByHash(outputs[s], s); !os.IsNotExist(err) {
			t.Fatalf("expected %s manifest NOT to be pulled, err=%v", s, err)
		}
	}

	// Pushing from a partial local store must fail clearly instead of referencing dangling manifests.
	if _, err := client.PushRealisation(ctx, stDst, inputHash, nil, "", ""); err == nil || !strings.Contains(err.Error(), "partial pull") {
		t.Fatalf("expected partial pull error on push, got: %v", err)
	}

	// Incremental pull for "out", "dev" skips "out" and downloads only "dev".
	_, stats2, err := client.PullRealisation(ctx, stDst, inputHash, policy, "out", "dev")
	if err != nil {
		t.Fatalf("PullRealisation(out, dev): %v", err)
	}
	if stats2.SkippedManifests != 1 || stats2.DownloadedManifests != 1 || stats2.SkippedBlobs != 1 || stats2.DownloadedBlobs != 1 {
		t.Fatalf("unexpected stats2: %+v", stats2)
	}
	if _, err := stDst.ReadPkgManifestByHash(outputs["dev"], "dev"); err != nil {
		t.Fatalf("expected dev manifest locally: %v", err)
	}
	for _, s := range []string{"doc", "debug"} {
		if _, err := stDst.ReadPkgManifestByHash(outputs[s], s); !os.IsNotExist(err) {
			t.Fatalf("expected %s manifest NOT to be pulled, err=%v", s, err)
		}
	}

	// Repeat pull verifies full signature and skips both already-present manifests/blobs.
	_, stats3, err := client.PullRealisation(ctx, stDst, inputHash, policy, "out", "dev")
	if err != nil {
		t.Fatalf("PullRealisation repeat: %v", err)
	}
	if stats3.SkippedManifests != 2 || stats3.DownloadedManifests != 0 || stats3.SkippedBlobs != 2 || stats3.DownloadedBlobs != 0 {
		t.Fatalf("unexpected stats3: %+v", stats3)
	}
}

