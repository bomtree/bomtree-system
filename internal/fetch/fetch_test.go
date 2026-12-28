package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
	"github.com/ulikunitz/xz/lzma"
)

func buildTarGz(t *testing.T, entries []struct {
	name string
	body string
	mode int64
}) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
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

func TestFetchHTTPSAndCacheHit(t *testing.T) {
	ctx := context.Background()
	payload := []byte("hello phase 1\n")
	sum := sha256.Sum256(payload)
	wantHash := "sha256:" + hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	spec := eval.SourceSpec{Handler: "https", URL: srv.URL + "/hello.txt", Hash: wantHash}

	st := store.New(t.TempDir())
	m, err := FetchSource(ctx, st, "hello", "1.0", "MIT", "", spec)
	if err != nil {
		t.Fatalf("FetchSource https: %v", err)
	}
	if len(m.Entries) != 1 || m.Entries[0].Path != "hello.txt" {
		t.Fatalf("unexpected entries: %+v", m.Entries)
	}

	// Shut down server — second fetch MUST succeed offline from cache.
	srv.Close()
	m2, err := FetchSource(ctx, st, "hello", "1.0", "MIT", "", spec)
	if err != nil {
		t.Fatalf("cached FetchSource https failed: %v", err)
	}
	if m2.OutputHash != m.OutputHash {
		t.Fatalf("output hash mismatch: %s vs %s", m2.OutputHash, m.OutputHash)
	}

	// Wrong hash must fail loudly.
	badSpec := spec
	badSpec.Hash = "sha256:" + strings.Repeat("0", 64)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv2.Close()
	badSpec.URL = srv2.URL + "/hello.txt"
	if _, err := FetchSource(ctx, st, "hello", "1.0", "MIT", "", badSpec); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected hash mismatch error, got: %v", err)
	}
}

func TestFetchHTTPSTarballStripAndTraversal(t *testing.T) {
	ctx := context.Background()
	archive, hash := buildTarGz(t, []struct {
		name string
		body string
		mode int64
	}{
		{name: "pkg-1.0/README.md", body: "hi\n"},
		{name: "pkg-1.0/build.sh", body: "#!/bin/sh\n", mode: 0o755},
	})
	badArchive, badHash := buildTarGz(t, []struct {
		name string
		body string
		mode int64
	}{
		{name: "../escape.txt", body: "evil"},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad.tar.gz" {
			_, _ = w.Write(badArchive)
			return
		}
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	st := store.New(t.TempDir())
	spec := eval.SourceSpec{
		Handler:     "https_tarball",
		URL:         srv.URL + "/pkg-1.0.tar.gz",
		Hash:        hash,
		StripPrefix: "pkg-1.0",
	}
	m, err := FetchSource(ctx, st, "pkg", "1.0", "MIT", "", spec)
	if err != nil {
		t.Fatalf("FetchSource tarball: %v", err)
	}
	if len(m.Entries) != 2 || m.Entries[0].Path != "README.md" || m.Entries[1].Path != "build.sh" {
		t.Fatalf("unexpected stripped entries: %+v", m.Entries)
	}
	if m.Entries[1].Mode != 0o755 {
		t.Fatalf("build.sh mode = %o, want 0755", m.Entries[1].Mode)
	}

	// Traversal must be rejected.
	badSpec := eval.SourceSpec{
		Handler: "https_tarball",
		URL:     srv.URL + "/bad.tar.gz",
		Hash:    badHash,
	}
	if _, err := FetchSource(ctx, st, "bad", "1.0", "MIT", "", badSpec); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("expected unsafe tar path error, got: %v", err)
	}
}

func TestFetchGitStripsDotGitAndVerifiesTreeHash(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/lib\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "init")
	run("tag", "-a", "v0.1.0", "-m", "release")

	spec := eval.SourceSpec{
		Handler: "git",
		URL:     "file://" + repoDir,
		Rev:     "v0.1.0",
	}
	treeHash, err := ComputeHash(ctx, spec)
	if err != nil {
		t.Fatalf("ComputeHash git: %v", err)
	}
	spec.Hash = treeHash

	st := store.New(t.TempDir())
	m, err := FetchSource(ctx, st, "go-mod/example.com/lib", "0.1.0", "BSD-3-Clause", "pkg:golang/example.com/lib@v0.1.0", spec)
	if err != nil {
		t.Fatalf("FetchSource git: %v", err)
	}
	for _, e := range m.Entries {
		if strings.HasPrefix(e.Path, ".git") {
			t.Fatalf("expected .git stripped, found %q", e.Path)
		}
	}
	if len(m.Entries) != 1 || m.Entries[0].Path != "go.mod" {
		t.Fatalf("unexpected git tree entries: %+v", m.Entries)
	}

	// Wrong hash must fail loudly.
	badSpec := spec
	badSpec.Hash = "sha256:" + strings.Repeat("f", 64)
	if _, err := FetchSource(ctx, st, "go-mod/example.com/lib", "0.1.1", "BSD-3-Clause", "", badSpec); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected git hash mismatch error, got: %v", err)
	}
}

func TestExtractTarHardlinks(t *testing.T) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	body := []byte("hardlink-target-body\n")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "pkg-1.0/a.txt",
		Mode:     0o644,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     "pkg-1.0/b.txt",
		Linkname: "pkg-1.0/a.txt",
		Typeflag: tar.TypeLink,
	}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gw.Close()

	dst := t.TempDir()
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	if err := extractTar(gz, dst, "pkg-1.0"); err != nil {
		t.Fatalf("extractTar hardlink: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "b.txt"))
	if err != nil || string(got) != string(body) {
		t.Fatalf("hardlink content mismatch: got=%q err=%v", string(got), err)
	}

	// Traversal hardlink must be rejected.
	var bad bytes.Buffer
	bgw := gzip.NewWriter(&bad)
	btw := tar.NewWriter(bgw)
	_ = btw.WriteHeader(&tar.Header{
		Name:     "pkg-1.0/evil.txt",
		Linkname: "../outside.txt",
		Typeflag: tar.TypeLink,
	})
	_ = btw.Close()
	_ = bgw.Close()
	bgz, _ := gzip.NewReader(&bad)
	defer bgz.Close()
	if err := extractTar(bgz, t.TempDir(), "pkg-1.0"); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("expected unsafe hardlink error, got %v", err)
	}
}

func writeLzipMember(t *testing.T, dst io.Writer, raw []byte) {
	t.Helper()
	var comp bytes.Buffer
	lw, err := lzma.WriterConfig{
		Properties: &lzma.Properties{LC: 3, LP: 0, PB: 2},
		DictCap:    1 << 16,
		EOSMarker:  true,
	}.NewWriter(&comp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := lw.Close(); err != nil {
		t.Fatal(err)
	}
	payload := comp.Bytes()[lzma.HeaderLen:]
	hdr := [lzipHeaderSize]byte{'L', 'Z', 'I', 'P', 1, 16} // dictSize = 1<<16
	if _, err := dst.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Write(payload); err != nil {
		t.Fatal(err)
	}
	var tr [lzipTrailerSize]byte
	binary.LittleEndian.PutUint32(tr[0:4], crc32.ChecksumIEEE(raw))
	binary.LittleEndian.PutUint64(tr[4:12], uint64(len(raw)))
	binary.LittleEndian.PutUint64(tr[12:20], uint64(lzipHeaderSize+len(payload)+lzipTrailerSize))
	if _, err := dst.Write(tr[:]); err != nil {
		t.Fatal(err)
	}
}

func buildTarLz(t *testing.T, entries []struct {
	name string
	body string
	mode int64
}) ([]byte, string) {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	writeLzipMember(t, &buf, raw.Bytes())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), "sha256:" + hex.EncodeToString(sum[:])
}

func TestFetchHTTPSTarballLzip(t *testing.T) {
	ctx := context.Background()
	archive, hash := buildTarLz(t, []struct {
		name string
		body string
		mode int64
	}{
		{name: "pkg-1.0/README.md", body: "hello lzip\n"},
		{name: "pkg-1.0/run.sh", body: "#!/bin/sh\necho ok\n", mode: 0o755},
	})
	badArchive, badHash := buildTarLz(t, []struct {
		name string
		body string
		mode int64
	}{
		{name: "../escape.txt", body: "evil"},
	})
	// Truncate the last 8 bytes to corrupt the lzip trailer (data size / member size / CRC).
	truncArchive := archive[:len(archive)-8]
	truncSum := sha256.Sum256(truncArchive)
	truncHash := "sha256:" + hex.EncodeToString(truncSum[:])

	// Also build a multi-member concatenated .tar.lz archive to ensure full decoding.
	// Concatenate two valid lzip streams that together form a valid tar stream with two entries.
	var member1Tar, member2Tar bytes.Buffer
	for _, m := range []struct {
		buf  *bytes.Buffer
		name string
		body string
	}{
		{&member1Tar, "pkg-2.0/a.txt", "first\n"},
		{&member2Tar, "pkg-2.0/b.txt", "second\n"},
	} {
		tw := tar.NewWriter(m.buf)
		if err := tw.WriteHeader(&tar.Header{
			Name:     m.name,
			Mode:     0o644,
			Size:     int64(len(m.body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
		if err := tw.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	// End-of-archive blocks belong only on the second member.
	member2Tar.Write(make([]byte, 1024))
	var multiBuf bytes.Buffer
	writeLzipMember(t, &multiBuf, member1Tar.Bytes())
	writeLzipMember(t, &multiBuf, member2Tar.Bytes())
	multiSum := sha256.Sum256(multiBuf.Bytes())
	multiHash := "sha256:" + hex.EncodeToString(multiSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad.tar.lz":
			_, _ = w.Write(badArchive)
		case "/trunc.tar.lz":
			_, _ = w.Write(truncArchive)
		case "/multi.tar.lz":
			_, _ = w.Write(multiBuf.Bytes())
		default:
			_, _ = w.Write(archive)
		}
	}))
	defer srv.Close()

	st := store.New(t.TempDir())

	// 1. Standard .tar.lz fetch with strip_prefix and executable bit.
	spec := eval.SourceSpec{
		Handler:     "https_tarball",
		URL:         srv.URL + "/pkg-1.0.tar.lz",
		Hash:        hash,
		StripPrefix: "pkg-1.0",
	}
	m, err := FetchSource(ctx, st, "pkg-lz", "1.0", "MIT", "", spec)
	if err != nil {
		t.Fatalf("FetchSource tar.lz: %v", err)
	}
	if len(m.Entries) != 2 || m.Entries[0].Path != "README.md" || m.Entries[1].Path != "run.sh" {
		t.Fatalf("unexpected stripped entries: %+v", m.Entries)
	}
	if m.Entries[1].Mode != 0o755 {
		t.Fatalf("run.sh mode = %o, want 0755", m.Entries[1].Mode)
	}

	// 2. Magic-byte detection without .tar.lz extension.
	magicSpec := eval.SourceSpec{
		Handler:     "https_tarball",
		URL:         srv.URL + "/pkg-1.0.archive",
		Hash:        hash,
		StripPrefix: "pkg-1.0",
	}
	if _, err := FetchSource(ctx, st, "pkg-lz-magic", "1.0", "MIT", "", magicSpec); err != nil {
		t.Fatalf("FetchSource lzip magic detection failed: %v", err)
	}

	// 3. Multi-member concatenated .tar.lz stream.
	multiSpec := eval.SourceSpec{
		Handler:     "https_tarball",
		URL:         srv.URL + "/multi.tar.lz",
		Hash:        multiHash,
		StripPrefix: "pkg-2.0",
	}
	mm, err := FetchSource(ctx, st, "pkg-lz-multi", "2.0", "MIT", "", multiSpec)
	if err != nil {
		t.Fatalf("FetchSource multi-member tar.lz failed: %v", err)
	}
	if len(mm.Entries) != 2 || mm.Entries[0].Path != "a.txt" || mm.Entries[1].Path != "b.txt" {
		t.Fatalf("unexpected multi-member entries: %+v", mm.Entries)
	}

	// 4. Truncated/corrupt trailer must fail loudly.
	truncSpec := eval.SourceSpec{
		Handler:     "https_tarball",
		URL:         srv.URL + "/trunc.tar.lz",
		Hash:        truncHash,
		StripPrefix: "pkg-1.0",
	}
	if _, err := FetchSource(ctx, st, "pkg-lz-trunc", "1.0", "MIT", "", truncSpec); err == nil {
		t.Fatalf("expected error for truncated lzip archive, got nil")
	}

	// 5. Path traversal must be rejected.
	badSpec := eval.SourceSpec{
		Handler: "https_tarball",
		URL:     srv.URL + "/bad.tar.lz",
		Hash:    badHash,
	}
	if _, err := FetchSource(ctx, st, "pkg-lz-bad", "1.0", "MIT", "", badSpec); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("expected unsafe tar path error, got: %v", err)
	}
}

func TestDownloadToTempRetries(t *testing.T) {
	origDelay := downloadRetryDelay
	origAttempts := downloadMaxAttempts
	downloadRetryDelay = time.Millisecond
	downloadMaxAttempts = 3
	t.Cleanup(func() {
		downloadRetryDelay = origDelay
		downloadMaxAttempts = origAttempts
	})

	payload := []byte("retry-ok\n")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	var flakyHits atomic.Int32
	var notFoundHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/flaky":
			n := flakyHits.Add(1)
			if n < 3 {
				http.Error(w, "temporary error", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write(payload)
		case "/missing":
			notFoundHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	p, gotHex, err := downloadToTemp(context.Background(), tmpDir, srv.URL+"/flaky")
	if err != nil {
		t.Fatalf("expected flaky download to succeed on retry, got: %v", err)
	}
	_ = os.Remove(p)
	if gotHex != wantHex {
		t.Fatalf("hash = %s, want %s", gotHex, wantHex)
	}
	if flakyHits.Load() != 3 {
		t.Fatalf("flaky hits = %d, want 3", flakyHits.Load())
	}

	if _, _, err := downloadToTemp(context.Background(), tmpDir, srv.URL+"/missing"); err == nil {
		t.Fatalf("expected 404 download to fail")
	}
	if notFoundHits.Load() != 1 {
		t.Fatalf("404 hits = %d, want 1 (must not retry 404)", notFoundHits.Load())
	}
}




func TestExtractTarSkipUnsafeSymlinks(t *testing.T) {
	build := func() []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, h := range []*tar.Header{
			{Name: "pkg/abs", Typeflag: tar.TypeSymlink, Linkname: "/prj/abs/target", Mode: 0o777},
			{Name: "pkg/esc", Typeflag: tar.TypeSymlink, Linkname: "../../outside", Mode: 0o777},
			{Name: "pkg/ok", Typeflag: tar.TypeSymlink, Linkname: "file.txt", Mode: 0o777},
		} {
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.WriteHeader(&tar.Header{Name: "pkg/file.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte("hi"))
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	// Default: unsafe symlinks are a hard error.
	if err := extractTarOpts(bytes.NewReader(build()), t.TempDir(), "pkg", false); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("expected unsafe symlink error, got: %v", err)
	}

	// Opt-in: unsafe symlinks are skipped, safe ones are kept.
	dst := t.TempDir()
	if err := extractTarOpts(bytes.NewReader(build()), dst, "pkg", true); err != nil {
		t.Fatalf("extract with skipUnsafeSymlinks: %v", err)
	}
	for _, name := range []string{"abs", "esc"} {
		if _, err := os.Lstat(filepath.Join(dst, name)); !os.IsNotExist(err) {
			t.Fatalf("%s should have been skipped, lstat err = %v", name, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(dst, "ok")); err != nil || target != "file.txt" {
		t.Fatalf("safe symlink missing: target=%q err=%v", target, err)
	}
}
