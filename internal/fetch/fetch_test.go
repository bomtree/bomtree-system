package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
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

