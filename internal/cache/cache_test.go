package cache

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

	// Helper to build a zstd-compressed tar bundle for tamper tests.
	makeBundle := func(entries []struct {
		name string
		body []byte
	}) []byte {
		var buf bytes.Buffer
		zw, err := zstd.NewWriter(&buf)
		if err != nil {
			t.Fatal(err)
		}
		tw := tar.NewWriter(zw)
		for _, e := range entries {
			if err := tw.WriteHeader(&tar.Header{
				Format:   tar.FormatPAX,
				Name:     e.name,
				Typeflag: tar.TypeReg,
				Mode:     0o644,
				Size:     int64(len(e.body)),
				ModTime:  time.Unix(0, 0).UTC(),
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	outHash := r.Outputs["out"]
	bundleKey := splitBundlePath(outHash, "out")
	localM, err := stBuild1.ReadPkgManifestByHash(outHash, "out")
	if err != nil {
		t.Fatal(err)
	}
	validManifestJSON, err := json.Marshal(localM)
	if err != nil {
		t.Fatal(err)
	}
	blobHex := store.TrimHashPrefix(localM.Entries[0].SHA256)

	// 1. Tampered blob inside bundle -> fresh store MUST reject before storing manifest or blob.
	tamperedBlobBundle := makeBundle([]struct {
		name string
		body []byte
	}{
		{name: "manifest.json", body: validManifestJSON},
		{name: "blobs/" + blobHex, body: []byte("evil-binary")},
	})
	mu.Lock()
	objs[bundleKey] = tamperedBlobBundle
	mu.Unlock()
	stTamperedBlob := store.New(t.TempDir())
	if _, _, err := client.PullRealisation(ctx, stTamperedBlob, inputHash, pol2); err == nil || !strings.Contains(err.Error(), "tampered") {
		t.Fatalf("expected tampered blob error, got: %v", err)
	}
	if _, err := stTamperedBlob.ReadPkgManifestByHash(outHash, "out"); !os.IsNotExist(err) {
		t.Fatalf("expected tampered bundle manifest NOT to be committed, err=%v", err)
	}
	if stTamperedBlob.HasBlob(blobHex) {
		t.Fatal("expected tampered blob NOT to be committed")
	}

	// 2. Tampered manifest inside bundle -> MUST reject.
	tamperedManifestBundle := makeBundle([]struct {
		name string
		body []byte
	}{
		{name: "manifest.json", body: []byte(`{"format_version":1,"entries":[]}`)},
	})
	mu.Lock()
	objs[bundleKey] = tamperedManifestBundle
	mu.Unlock()
	if _, _, err := client.PullRealisation(ctx, store.New(t.TempDir()), inputHash, pol2); err == nil || !strings.Contains(err.Error(), "tampered") {
		t.Fatalf("expected tampered manifest error, got: %v", err)
	}

	// 3. Valid manifest with required blob omitted from bundle -> MUST reject before committing manifest.
	missingBlobBundle := makeBundle([]struct {
		name string
		body []byte
	}{
		{name: "manifest.json", body: validManifestJSON},
	})
	mu.Lock()
	objs[bundleKey] = missingBlobBundle
	mu.Unlock()
	stMissingBlob := store.New(t.TempDir())
	if _, _, err := client.PullRealisation(ctx, stMissingBlob, inputHash, pol2); err == nil || !strings.Contains(err.Error(), "missing blob") {
		t.Fatalf("expected missing blob error, got: %v", err)
	}
	if _, err := stMissingBlob.ReadPkgManifestByHash(outHash, "out"); !os.IsNotExist(err) {
		t.Fatalf("expected incomplete bundle manifest NOT to be committed, err=%v", err)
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

func TestS3SigV4CanonicalPathAndSignature(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/bomtree-cache/realisations/abc.json", "/bomtree-cache/realisations/abc.json"},
		{"/", "/"},
		{"/bucket/a b/c+d.json", "/bucket/a%20b/c%2Bd.json"},
	}
	for _, tc := range cases {
		if got := awsEncodePath(tc.in); got != tc.want {
			t.Errorf("awsEncodePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	ctx := context.Background()
	fixedTime := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	amzDate := "20261226T100000Z"
	dateStamp := "20261226"
	region := "auto"
	accessKey := "TESTACCESSKEY"
	secretKey := "TESTSECRETKEY"

	expectedAuth := func(method, canonURI, host string, body []byte) string {
		payloadHash := emptySHA256
		if len(body) > 0 {
			sum := sha256.Sum256(body)
			payloadHash = hex.EncodeToString(sum[:])
		}
		canonReq := strings.Join([]string{
			method,
			canonURI,
			"",
			fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", strings.ToLower(host), payloadHash, amzDate),
			"host;x-amz-content-sha256;x-amz-date",
			payloadHash,
		}, "\n")
		crHash := sha256.Sum256([]byte(canonReq))
		scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
		sts := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, scope, hex.EncodeToString(crHash[:])}, "\n")
		mac := func(k []byte, d string) []byte {
			h := hmac.New(sha256.New, k)
			_, _ = h.Write([]byte(d))
			return h.Sum(nil)
		}
		kSigning := mac(mac(mac(mac([]byte("AWS4"+secretKey), dateStamp), region), "s3"), "aws4_request")
		sig := hex.EncodeToString(mac(kSigning, sts))
		return fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=%s",
			accessKey, scope, sig)
	}

	var gotMethod, gotPath, gotHost, gotAuth string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.EscapedPath()
		gotHost = r.Host
		gotAuth = r.Header.Get("Authorization")
		gotBody = nil
		if r.Body != nil {
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			gotBody = buf.Bytes()
		}
		if r.URL.Query().Get("fail") == "1" || strings.HasSuffix(r.URL.Path, "denied.json") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<Error><Code>SignatureDoesNotMatch</Code></Error>"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	s3b := &S3Backend{
		Bucket:    "bomtree-cache",
		Region:    region,
		Endpoint:  srv.URL,
		AccessKey: accessKey,
		SecretKey: secretKey,
		Client:    srv.Client(),
		Now:       func() time.Time { return fixedTime },
	}

	// Verify GET exact SigV4 signature includes leading slash.
	data, err := s3b.Get(ctx, "realisations/abc.json")
	if err != nil {
		t.Fatalf("S3 GET failed: %v", err)
	}
	if string(data) != "ok" {
		t.Fatalf("unexpected body: %q", string(data))
	}
	wantGet := expectedAuth(http.MethodGet, "/bomtree-cache/realisations/abc.json", gotHost, nil)
	if gotMethod != http.MethodGet || gotPath != "/bomtree-cache/realisations/abc.json" || gotAuth != wantGet {
		t.Fatalf("GET mismatch:\n gotMethod=%s gotPath=%s\n gotAuth=%s\nwantAuth=%s", gotMethod, gotPath, gotAuth, wantGet)
	}

	// Verify PUT exact SigV4 signature includes leading slash.
	payload := []byte(`{"hello":"r2"}`)
	if err := s3b.Put(ctx, "realisations/abc.json", payload, "application/json"); err != nil {
		t.Fatalf("S3 PUT failed: %v", err)
	}
	wantPut := expectedAuth(http.MethodPut, "/bomtree-cache/realisations/abc.json", gotHost, gotBody)
	if gotMethod != http.MethodPut || gotPath != "/bomtree-cache/realisations/abc.json" || gotAuth != wantPut {
		t.Fatalf("PUT mismatch:\n gotMethod=%s gotPath=%s\n gotAuth=%s\nwantAuth=%s", gotMethod, gotPath, gotAuth, wantPut)
	}

	// Verify 403 XML error body snippets are surfaced for both GET and PUT.
	if _, err := s3b.Get(ctx, "realisations/denied.json"); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("expected GET error to include SignatureDoesNotMatch snippet, got: %v", err)
	}
	if err := s3b.Put(ctx, "realisations/denied.json", payload, "application/json"); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("expected PUT error to include SignatureDoesNotMatch snippet, got: %v", err)
	}
}

func TestPerSplitBundleRequestCountAndDeduplication(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &TrustPolicy{
		Keys:   map[string]*store.Verifier{"b1": pub},
		Quorum: 1,
	}

	stSrc := store.New(t.TempDir())
	if err := stSrc.EnsureDirs(); err != nil {
		t.Fatal(err)
	}

	// Build "out" split with 10 unique blobs + 1 duplicate entry sharing blob 0.
	var outEntries []store.Entry
	var outBlobHashes []string
	for i := 0; i < 10; i++ {
		body := []byte(fmt.Sprintf("out-file-content-%02d", i))
		h, sz, err := stSrc.PutBlob(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		outBlobHashes = append(outBlobHashes, h)
		outEntries = append(outEntries, store.Entry{
			Path:   fmt.Sprintf("usr/bin/tool-%02d", i),
			Type:   "reg",
			Mode:   0o755,
			Size:   sz,
			SHA256: h,
		})
	}
	dupBody := []byte("out-file-content-00")
	dupHash, dupSz, err := stSrc.PutBlob(bytes.NewReader(dupBody))
	if err != nil {
		t.Fatal(err)
	}
	outEntries = append(outEntries, store.Entry{
		Path:   "usr/bin/tool-dup",
		Type:   "reg",
		Mode:   0o755,
		Size:   dupSz,
		SHA256: dupHash,
	})

	// Build "dev" split with 5 unique blobs.
	var devEntries []store.Entry
	for i := 0; i < 5; i++ {
		body := []byte(fmt.Sprintf("dev-header-content-%02d", i))
		h, sz, err := stSrc.PutBlob(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		devEntries = append(devEntries, store.Entry{
			Path:   fmt.Sprintf("usr/include/h-%02d.h", i),
			Type:   "reg",
			Mode:   0o644,
			Size:   sz,
			SHA256: h,
		})
	}

	outputs := make(map[string]string, 2)
	for split, entries := range map[string][]store.Entry{"out": outEntries, "dev": devEntries} {
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       "bundlepkg",
			Version:       "1.0.0",
			Output:        split,
			TargetArch:    "x86_64",
			Entries:       entries,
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

	inputHash := "sha256:" + strings.Repeat("e", 64)
	r := &store.Realisation{
		FormatVersion:      store.FormatVersion,
		InputHash:          inputHash,
		EffectiveInputHash: inputHash,
		Package:            "bundlepkg",
		Version:            "1.0.0",
		TargetArch:         "x86_64",
		Outputs:            outputs,
	}
	if err := stSrc.WriteRealisation(inputHash, r); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	objs := make(map[string][]byte)
	var getPaths []string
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
			getPaths = append(getPaths, key)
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

	ps, err := client.PushRealisation(ctx, stSrc, inputHash, priv, "ci", "b1")
	if err != nil {
		t.Fatalf("PushRealisation: %v", err)
	}
	if ps.UploadedManifests != 2 || ps.UploadedBlobs != 15 {
		t.Fatalf("expected 2 uploaded manifests and 15 unique blobs, got %+v", ps)
	}

	inHex := store.TrimHashPrefix(inputHash)
	wantKeys := map[string]bool{
		"cache-info.json":                      true,
		splitBundlePath(outputs["out"], "out"): true,
		splitBundlePath(outputs["dev"], "dev"): true,
		"realisations/" + inHex + ".json":      true,
	}
	mu.Lock()
	if len(objs) != len(wantKeys) {
		t.Fatalf("unexpected remote keys (%d): %v", len(objs), objs)
	}
	for k := range objs {
		if strings.HasPrefix(k, "objects/") {
			t.Fatalf("unexpected legacy objects/ key in remote cache: %q", k)
		}
		if !wantKeys[k] {
			t.Fatalf("unexpected remote key: %q", k)
		}
	}
	var info CacheInfo
	if err := json.Unmarshal(objs["cache-info.json"], &info); err != nil {
		t.Fatalf("unmarshaling cache-info.json: %v", err)
	}
	if info.FormatVersion != 1 {
		t.Fatalf("expected cache-info format_version=1, got %+v", info)
	}
	getPaths = nil
	mu.Unlock()

	// Pulling "out" into a fresh store must take exactly 2 GET requests (realisation + bundle).
	stDst := store.New(t.TempDir())
	_, stats1, err := client.PullRealisation(ctx, stDst, inputHash, policy, "out")
	if err != nil {
		t.Fatalf("PullRealisation(out): %v", err)
	}
	mu.Lock()
	got1 := append([]string(nil), getPaths...)
	getPaths = nil
	mu.Unlock()
	if len(got1) != 2 {
		t.Fatalf("expected exactly 2 GET requests for out split, got %d: %v", len(got1), got1)
	}
	if got1[0] != "realisations/"+inHex+".json" || got1[1] != splitBundlePath(outputs["out"], "out") {
		t.Fatalf("unexpected GET sequence: %v", got1)
	}
	if stats1.DownloadedManifests != 1 || stats1.DownloadedBlobs != 10 {
		t.Fatalf("unexpected pull stats1: %+v", stats1)
	}
	for _, h := range outBlobHashes {
		if !stDst.HasBlob(h) {
			t.Fatalf("expected blob %s in local store", h)
		}
	}
	if _, err := stDst.ReadPkgManifestByHash(outputs["dev"], "dev"); !os.IsNotExist(err) {
		t.Fatalf("expected dev manifest NOT to be pulled, err=%v", err)
	}

	// Repeating PullRealisation(out) must take only 1 GET (realisation only; bundle skipped).
	_, stats2, err := client.PullRealisation(ctx, stDst, inputHash, policy, "out")
	if err != nil {
		t.Fatalf("PullRealisation(out) repeat: %v", err)
	}
	mu.Lock()
	got2 := append([]string(nil), getPaths...)
	mu.Unlock()
	if len(got2) != 1 || got2[0] != "realisations/"+inHex+".json" {
		t.Fatalf("expected only 1 GET (realisation) on repeat pull, got %v", got2)
	}
	if stats2.SkippedManifests != 1 || stats2.SkippedBlobs != 10 || stats2.DownloadedManifests != 0 || stats2.DownloadedBlobs != 0 {
		t.Fatalf("unexpected pull stats2: %+v", stats2)
	}
}

func TestPullRealisationMatchingRejectsEffectiveHashMismatch(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &TrustPolicy{
		Keys:   map[string]*store.Verifier{"b1": pub},
		Quorum: 1,
	}

	stSeed := store.New(t.TempDir())
	digest, size, err := stSeed.PutBlob(bytes.NewReader([]byte("payload\n")))
	if err != nil {
		t.Fatal(err)
	}
	m := &store.Manifest{
		FormatVersion: store.FormatVersion,
		Kind:          "binary",
		Package:       "cmake",
		Version:       "4.5.2",
		Output:        "out",
		TargetArch:    "x86_64",
		Entries: []store.Entry{
			{Path: "usr/bin/cmake", Type: "reg", Mode: 0o755, Size: size, SHA256: digest},
		},
	}
	outHash, err := m.ComputeOutputHash()
	if err != nil {
		t.Fatal(err)
	}
	m.OutputHash = outHash
	if _, err := stSeed.WritePkgManifest(m); err != nil {
		t.Fatal(err)
	}

	inputHash := "sha256:" + strings.Repeat("a", 64)
	effOld := "sha256:" + strings.Repeat("b", 64)
	effNew := "sha256:" + strings.Repeat("c", 64)
	inHex := store.TrimHashPrefix(inputHash)

	r := &store.Realisation{
		FormatVersion:      store.FormatVersion,
		InputHash:          inputHash,
		EffectiveInputHash: effOld,
		Package:            "cmake",
		Version:            "4.5.2",
		TargetArch:         "x86_64",
		Outputs:            map[string]string{"out": outHash},
	}
	if err := stSeed.WriteRealisation(inputHash, r); err != nil {
		t.Fatal(err)
	}

	remoteDir := t.TempDir()
	seedClient, err := NewClient("file://" + remoteDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seedClient.PushRealisation(ctx, stSeed, inputHash, priv, "ci", "b1"); err != nil {
		t.Fatalf("PushRealisation: %v", err)
	}

	var mu sync.Mutex
	var getPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rel := strings.TrimPrefix(req.URL.Path, "/")
		mu.Lock()
		getPaths = append(getPaths, rel)
		mu.Unlock()
		data, readErr := os.ReadFile(filepath.Join(remoteDir, filepath.FromSlash(rel)))
		if readErr != nil {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Mismatched effective hash must fail before downloading any bundle or writing realisation.
	stDst := store.New(t.TempDir())
	if _, _, err := client.PullRealisationMatching(ctx, stDst, inputHash, effNew, policy, "out"); !errors.Is(err, ErrEffectiveHashMismatch) {
		t.Fatalf("expected ErrEffectiveHashMismatch, got %v", err)
	}
	mu.Lock()
	gotPaths := append([]string(nil), getPaths...)
	getPaths = nil
	mu.Unlock()
	if len(gotPaths) != 1 || gotPaths[0] != "realisations/"+inHex+".json" {
		t.Fatalf("expected only realisation GET on mismatch, got %v", gotPaths)
	}
	if _, err := stDst.ReadRealisation(inputHash); !os.IsNotExist(err) {
		t.Fatalf("expected mismatched realisation NOT stored locally, got err=%v", err)
	}

	// Matching effective hash must succeed and pull the bundle.
	pulled, stats, err := client.PullRealisationMatching(ctx, stDst, inputHash, effOld, policy, "out")
	if err != nil {
		t.Fatalf("PullRealisationMatching(matching): %v", err)
	}
	if pulled.EffectiveInputHash != effOld || stats.DownloadedManifests != 1 {
		t.Fatalf("unexpected result: pulled=%+v stats=%+v", pulled, stats)
	}
}

func TestHTTPBackendRetry5xx(t *testing.T) {
	origDelay := retryBaseDelay
	retryBaseDelay = 0
	t.Cleanup(func() { retryBaseDelay = origDelay })

	ctx := context.Background()

	// Helper to run a scripted response sequence per server.
	newScriptedServer := func(handler func(attempt int, w http.ResponseWriter, r *http.Request)) (*httptest.Server, *int, *sync.Mutex) {
		var mu sync.Mutex
		var count int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			count++
			n := count
			mu.Unlock()
			handler(n, w, r)
		}))
		t.Cleanup(srv.Close)
		return srv, &count, &mu
	}

	// 1. Recovery on 3rd retry (500, 502, 503, 200).
	srv, count, mu := newScriptedServer(func(n int, w http.ResponseWriter, _ *http.Request) {
		switch n {
		case 1:
			w.WriteHeader(http.StatusInternalServerError)
		case 2:
			w.WriteHeader(http.StatusBadGateway)
		case 3:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	})
	b := &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	got, err := b.Get(ctx, "realisations/recover.json")
	if err != nil || string(got) != "ok" {
		t.Fatalf("Get recovery = (%q, %v), want (\"ok\", nil)", got, err)
	}
	mu.Lock()
	gotCount := *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("Get recovery requests = %d, want 4", gotCount)
	}

	// 2. Persistent 500 -> treated as os.ErrNotExist after 4 attempts.
	srv, count, mu = newScriptedServer(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if _, err := b.Get(ctx, "realisations/always500.json"); !errors.Is(err, os.ErrNotExist) || !os.IsNotExist(err) {
		t.Fatalf("Get persistent 500 err = %v, want os.ErrNotExist", err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("Get persistent 500 requests = %d, want 4", gotCount)
	}

	// 3. Non-5xx errors (404, 403) are NOT retried.
	srv, count, mu = newScriptedServer(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if _, err := b.Get(ctx, "realisations/404.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Get 404 err = %v, want os.ErrNotExist", err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("Get 404 requests = %d, want 1", gotCount)
	}

	srv, count, mu = newScriptedServer(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if _, err := b.Get(ctx, "realisations/403.json"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Get 403 err = %v, want non-ErrNotExist error", err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("Get 403 requests = %d, want 1", gotCount)
	}

	// 4. Head retries 500 -> returns (false, nil) after 4 attempts, or (true, nil) on recovery.
	srv, count, mu = newScriptedServer(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if exists, err := b.Head(ctx, "pkg/always500.tar.zst"); err != nil || exists {
		t.Fatalf("Head persistent 500 = (%v, %v), want (false, nil)", exists, err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("Head persistent 500 requests = %d, want 4", gotCount)
	}

	srv, count, mu = newScriptedServer(func(n int, w http.ResponseWriter, _ *http.Request) {
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if exists, err := b.Head(ctx, "pkg/recover.tar.zst"); err != nil || !exists {
		t.Fatalf("Head recovery = (%v, %v), want (true, nil)", exists, err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 3 {
		t.Fatalf("Head recovery requests = %d, want 3", gotCount)
	}

	// 5. Put retries 500 and succeeds on 3rd retry; persistent 500 returns an error (never swallowed).
	srv, count, mu = newScriptedServer(func(n int, w http.ResponseWriter, _ *http.Request) {
		if n < 4 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if err := b.Put(ctx, "pkg/recover.tar.zst", []byte("data"), "application/zstd"); err != nil {
		t.Fatalf("Put recovery err = %v, want nil", err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("Put recovery requests = %d, want 4", gotCount)
	}

	srv, count, mu = newScriptedServer(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if err := b.Put(ctx, "pkg/fail.tar.zst", []byte("data"), "application/zstd"); err == nil {
		t.Fatal("Put persistent 500 err = nil, want error")
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("Put persistent 500 requests = %d, want 4", gotCount)
	}

	// 6. PullRealisation: persistent 500 on realisation returns os.ErrNotExist after 4 attempts.
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &TrustPolicy{Keys: map[string]*store.Verifier{"b1": pub}, Quorum: 1}
	inHash := "sha256:" + strings.Repeat("5", 64)
	inHex := store.TrimHashPrefix(inHash)

	srv, count, mu = newScriptedServer(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	c := &Client{Backend: &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}}
	if _, _, err := c.PullRealisation(ctx, store.New(t.TempDir()), inHash, policy, "out"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PullRealisation persistent 500 err = %v, want os.ErrNotExist", err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("PullRealisation persistent 500 requests = %d, want 4", gotCount)
	}

	// 7. PullRealisation: valid realisation + persistent 500 on bundle wraps os.ErrNotExist after 4 bundle attempts.
	stSeed := store.New(t.TempDir())
	seedStoreWithPkg(t, stSeed, inHash, "retry-pkg", "1.0", []byte("payload"))
	remoteDir := t.TempDir()
	seedClient, err := NewClient("file://" + remoteDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seedClient.PushRealisation(ctx, stSeed, inHash, priv, "ci", "b1"); err != nil {
		t.Fatalf("PushRealisation: %v", err)
	}
	realRaw, err := os.ReadFile(filepath.Join(remoteDir, "realisations", inHex+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var bundleAttempts int
	var bmu sync.Mutex
	srvBundle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/realisations/") {
			_, _ = w.Write(realRaw)
			return
		}
		bmu.Lock()
		bundleAttempts++
		bmu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srvBundle.Close)
	c = &Client{Backend: &HTTPBackend{BaseURL: srvBundle.URL, Client: srvBundle.Client()}}
	if _, _, err := c.PullRealisation(ctx, store.New(t.TempDir()), inHash, policy, "out"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PullRealisation bundle 500 err = %v, want wrapped os.ErrNotExist", err)
	}
	bmu.Lock()
	gotBundle := bundleAttempts
	bmu.Unlock()
	if gotBundle != 4 {
		t.Fatalf("PullRealisation bundle 500 attempts = %d, want 4", gotBundle)
	}

	// 8. Context cancellation during retry backoff returns context.Canceled (NOT os.ErrNotExist).
	retryBaseDelay = 200 * time.Millisecond
	srv, count, mu = newScriptedServer(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	b = &HTTPBackend{BaseURL: srv.URL, Client: srv.Client()}
	if _, err := b.Get(cancelCtx, "realisations/cancel.json"); !errors.Is(err, context.Canceled) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Get cancelled during backoff err = %v, want context.Canceled", err)
	}
}

func TestS3BackendRetry5xx(t *testing.T) {
	origDelay := retryBaseDelay
	retryBaseDelay = 0
	t.Cleanup(func() { retryBaseDelay = origDelay })

	ctx := context.Background()
	newS3 := func(handler func(attempt int, w http.ResponseWriter, r *http.Request)) (*S3Backend, *int, *sync.Mutex) {
		var mu sync.Mutex
		var count int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			count++
			n := count
			mu.Unlock()
			handler(n, w, r)
		}))
		t.Cleanup(srv.Close)
		return &S3Backend{
			Bucket:    "bomtree-cache",
			Region:    "auto",
			Endpoint:  srv.URL,
			AccessKey: "AKIAEXAMPLE",
			SecretKey: "SECRETEXAMPLE",
			Client:    srv.Client(),
			Now:       func() time.Time { return time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC) },
		}, &count, &mu
	}

	// Get recovers on retry.
	s3b, count, mu := newS3(func(n int, w http.ResponseWriter, _ *http.Request) {
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("s3-ok"))
	})
	got, err := s3b.Get(ctx, "realisations/recover.json")
	if err != nil || string(got) != "s3-ok" {
		t.Fatalf("S3 Get recovery = (%q, %v), want (\"s3-ok\", nil)", got, err)
	}
	mu.Lock()
	gotCount := *count
	mu.Unlock()
	if gotCount != 3 {
		t.Fatalf("S3 Get recovery requests = %d, want 3", gotCount)
	}

	// Get persistent 500 -> os.ErrNotExist after 4 attempts.
	s3b, count, mu = newS3(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	if _, err := s3b.Get(ctx, "realisations/fail.json"); !errors.Is(err, os.ErrNotExist) || !os.IsNotExist(err) {
		t.Fatalf("S3 Get persistent 500 err = %v, want os.ErrNotExist", err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("S3 Get persistent 500 requests = %d, want 4", gotCount)
	}

	// Head persistent 500 -> (false, nil) after 4 attempts.
	s3b, count, mu = newS3(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	if exists, err := s3b.Head(ctx, "pkg/fail.tar.zst"); err != nil || exists {
		t.Fatalf("S3 Head persistent 500 = (%v, %v), want (false, nil)", exists, err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("S3 Head persistent 500 requests = %d, want 4", gotCount)
	}

	// Put persistent 500 -> error after 4 attempts (never swallowed), preserving snippet.
	s3b, count, mu = newS3(func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<Error><Code>InternalError</Code></Error>"))
	})
	if err := s3b.Put(ctx, "pkg/fail.tar.zst", []byte("data"), "application/zstd"); err == nil || !strings.Contains(err.Error(), "InternalError") {
		t.Fatalf("S3 Put persistent 500 err = %v, want error containing InternalError", err)
	}
	mu.Lock()
	gotCount = *count
	mu.Unlock()
	if gotCount != 4 {
		t.Fatalf("S3 Put persistent 500 requests = %d, want 4", gotCount)
	}
}
