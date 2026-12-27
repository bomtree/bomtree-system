//go:build linux

package builder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestApplyUnifiedDiffModifyMultiHunkAndP0(t *testing.T) {
	dir := t.TempDir()
	orig := "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n"
	target := filepath.Join(dir, "src", "app.c")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	diffP1 := strings.Join([]string{
		"diff --git a/src/app.c b/src/app.c",
		"--- a/src/app.c",
		"+++ b/src/app.c",
		"@@ -1,3 +1,4 @@",
		" line1",
		"-line2",
		"+line2-patched",
		"+line2-extra",
		" line3",
		"@@ -8,3 +9,3 @@",
		" line8",
		"-line9",
		"+line9-patched",
		" line10",
		"",
	}, "\n")
	if err := ApplyUnifiedDiff(dir, "multi.patch", diffP1); err != nil {
		t.Fatalf("ApplyUnifiedDiff(p1): %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	want := "line1\nline2-patched\nline2-extra\nline3\nline4\nline5\nline6\nline7\nline8\nline9-patched\nline10\n"
	if string(got) != want {
		t.Fatalf("after p1:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// Direct -p0 path without a/ or b/ prefix.
	diffP0 := strings.Join([]string{
		"--- src/app.c\t2026-01-01 00:00:00Z",
		"+++ src/app.c\t2026-01-01 00:00:01Z",
		"@@ -1,2 +1,2 @@",
		"-line1",
		"+LINE1",
		" line2-patched",
		"",
	}, "\n")
	if err := ApplyUnifiedDiff(dir, "p0.patch", diffP0); err != nil {
		t.Fatalf("ApplyUnifiedDiff(p0): %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(got), "LINE1\nline2-patched\n") {
		t.Fatalf("unexpected after p0: %q", string(got))
	}
}

func TestApplyUnifiedDiffOffsetSearch(t *testing.T) {
	dir := t.TempDir()
	orig := "hdr1\nhdr2\nalpha\nbeta\ngamma\n"
	target := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(target, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	// Hunk claims line 1, actual match is shifted down by 2 lines.
	diff := "--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n alpha\n-beta\n+BETA\n gamma\n"
	if err := ApplyUnifiedDiff(dir, "offset.patch", diff); err != nil {
		t.Fatalf("ApplyUnifiedDiff(offset): %v", err)
	}
	got, _ := os.ReadFile(target)
	want := "hdr1\nhdr2\nalpha\nBETA\ngamma\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestApplyUnifiedDiffCreateAndDelete(t *testing.T) {
	dir := t.TempDir()

	createDiff := strings.Join([]string{
		"diff --git a/newdir/script.sh b/newdir/script.sh",
		"new file mode 100755",
		"--- /dev/null",
		"+++ b/newdir/script.sh",
		"@@ -0,0 +1,2 @@",
		"+#!/bin/sh",
		"+echo ok",
		"",
	}, "\n")
	if err := ApplyUnifiedDiff(dir, "create.patch", createDiff); err != nil {
		t.Fatalf("create patch failed: %v", err)
	}
	scriptPath := filepath.Join(dir, "newdir", "script.sh")
	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected created script to be executable, got mode %o", info.Mode().Perm())
	}
	got, _ := os.ReadFile(scriptPath)
	if string(got) != "#!/bin/sh\necho ok\n" {
		t.Fatalf("unexpected created file content: %q", string(got))
	}

	deleteDiff := strings.Join([]string{
		"diff --git a/newdir/script.sh b/newdir/script.sh",
		"deleted file mode 100755",
		"--- a/newdir/script.sh",
		"+++ /dev/null",
		"@@ -1,2 +0,0 @@",
		"-#!/bin/sh",
		"-echo ok",
		"",
	}, "\n")
	if err := ApplyUnifiedDiff(dir, "delete.patch", deleteDiff); err != nil {
		t.Fatalf("delete patch failed: %v", err)
	}
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Fatalf("expected deleted file to be gone, stat err=%v", err)
	}
}

func TestApplyUnifiedDiffNoTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "noline.txt")
	if err := os.WriteFile(target, []byte("hello\nworld"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Add trailing newline.
	addNL := strings.Join([]string{
		"--- a/noline.txt",
		"+++ b/noline.txt",
		"@@ -1,2 +1,2 @@",
		" hello",
		"-world",
		`\ No newline at end of file`,
		"+WORLD",
		"",
	}, "\n")
	if err := ApplyUnifiedDiff(dir, "add-nl.patch", addNL); err != nil {
		t.Fatalf("addNL failed: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "hello\nWORLD\n" {
		t.Fatalf("got %q, want %q", string(got), "hello\nWORLD\n")
	}

	// Remove trailing newline again.
	removeNL := strings.Join([]string{
		"--- a/noline.txt",
		"+++ b/noline.txt",
		"@@ -1,2 +1,2 @@",
		" hello",
		"-WORLD",
		"+world-end",
		`\ No newline at end of file`,
		"",
	}, "\n")
	if err := ApplyUnifiedDiff(dir, "rm-nl.patch", removeNL); err != nil {
		t.Fatalf("removeNL failed: %v", err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "hello\nworld-end" {
		t.Fatalf("got %q, want %q", string(got), "hello\nworld-end")
	}
}

func TestApplyPatchesSequential(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "seq.txt")
	if err := os.WriteFile(target, []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	patches := []eval.PatchSpec{
		{Name: "01.patch", Content: "--- a/seq.txt\n+++ b/seq.txt\n@@ -1 +1 @@\n-v1\n+v2\n"},
		{Name: "02.patch", Content: "--- a/seq.txt\n+++ b/seq.txt\n@@ -1 +1 @@\n-v2\n+v3\n"},
	}
	if err := ApplyPatches(dir, patches); err != nil {
		t.Fatalf("ApplyPatches: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "v3\n" {
		t.Fatalf("got %q, want %q", string(got), "v3\n")
	}
}

func TestApplyUnifiedDiffErrorsAndSafety(t *testing.T) {
	t.Run("mismatch", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("actual\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := ApplyUnifiedDiff(dir, "bad.patch", "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-expected\n+new\n")
		if err == nil || !strings.Contains(err.Error(), "bad.patch") || !strings.Contains(err.Error(), "a.txt") {
			t.Fatalf("expected error naming patch and file, got: %v", err)
		}
	})

	t.Run("empty_or_invalid", func(t *testing.T) {
		dir := t.TempDir()
		if err := ApplyUnifiedDiff(dir, "empty.patch", "just a comment\n"); err == nil {
			t.Fatal("expected error for patch without hunks")
		}
	})

	t.Run("symlink_file_and_dir_refused", func(t *testing.T) {
		outside := t.TempDir()
		secret := filepath.Join(outside, "secret.txt")
		if err := os.WriteFile(secret, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		dir := t.TempDir()
		if err := os.Symlink(secret, filepath.Join(dir, "link.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "linkeddir")); err != nil {
			t.Fatal(err)
		}

		err := ApplyUnifiedDiff(dir, "symfile.patch", "--- a/link.txt\n+++ b/link.txt\n@@ -1 +1 @@\n-original\n+pwned\n")
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal for file, got: %v", err)
		}
		err = ApplyUnifiedDiff(dir, "symdir.patch", "--- a/linkeddir/secret.txt\n+++ b/linkeddir/secret.txt\n@@ -1 +1 @@\n-original\n+pwned\n")
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal for parent dir, got: %v", err)
		}
		if got, _ := os.ReadFile(secret); string(got) != "original\n" {
			t.Fatalf("outside file was mutated: %q", string(got))
		}
	})

	t.Run("hardlinked_blob_preserved", func(t *testing.T) {
		blobDir := t.TempDir()
		blobPath := filepath.Join(blobDir, "blob")
		if err := os.WriteFile(blobPath, []byte("immutable\n"), 0o444); err != nil {
			t.Fatal(err)
		}

		srcDir := t.TempDir()
		target := filepath.Join(srcDir, "file.txt")
		if err := os.Link(blobPath, target); err != nil {
			t.Fatal(err)
		}

		diff := "--- a/file.txt\n+++ b/file.txt\n@@ -1 +1 @@\n-immutable\n+patched\n"
		if err := ApplyUnifiedDiff(srcDir, "cow.patch", diff); err != nil {
			t.Fatalf("ApplyUnifiedDiff on hardlink: %v", err)
		}
		if got, _ := os.ReadFile(target); string(got) != "patched\n" {
			t.Fatalf("target got %q, want patched", string(got))
		}
		if got, _ := os.ReadFile(blobPath); string(got) != "immutable\n" {
			t.Fatalf("hardlinked blob was mutated! got %q", string(got))
		}
	})
}

func TestBuildGraphAppliesPatchesAndRebuildsOnChange(t *testing.T) {
	ctx := context.Background()

	srcTar, srcHash := makeTarGz(t, map[string]string{
		"greeting.txt": "hello-unpatched\n",
	})
	depData := []byte("dep-v1\n")
	depSum := sha256.Sum256(depData)
	depHash := "sha256:" + hex.EncodeToString(depSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.tar.gz":
			_, _ = w.Write(srcTar)
		case "/dep.txt":
			_, _ = w.Write(depData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	patchV1 := "--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1 @@\n-hello-unpatched\n+hello-patched-v1\n"
	patchV2 := "--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1 @@\n-hello-unpatched\n+hello-patched-v2\n"
	depPatch := "--- a/dep.txt\n+++ b/dep.txt\n@@ -1 +1 @@\n-dep-v1\n+dep-patched\n"

	makeFiles := func(appPatch string) map[string]string {
		return map[string]string{
			"sources/data/dep.patch": depPatch,
			"sources/data/dep.bt": `package(
    name = "data/dep",
    version = "1.0.0",
    kind = "source",
    license = "MIT",
    src = source_spec(handler = "https", url = "` + srv.URL + `/dep.txt", hash = "` + depHash + `"),
    patches = ["dep.patch"],
)
`,
			"pkgs/a/app/fix.patch": appPatch,
			"pkgs/a/app/BUILD.bt": `package(
    name = "app",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/app.tar.gz", hash = "` + srcHash + `"),
    patches = ["fix.patch"],
    source_deps = ["//sources/data/dep:1.0.0"],
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/share/app"
cp greeting.txt "$OUT/out/usr/share/app/greeting.txt"
cp /src/deps/data/dep@1.0.0/dep.txt "$OUT/out/usr/share/app/dep.txt"
""",
)
`,
		}
	}

	st := store.New(t.TempDir())
	host, _ := eval.ParseArch("x86_64")
	b := &Builder{
		Store: st,
		Opts: Options{
			AllowHostUsr: true,
		},
	}

	buildAndRead := func(patchBody, tag string) (*NodeResult, string, string) {
		t.Helper()
		repoDir := commitFiles(t, makeFiles(patchBody), tag)
		mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": "file://" + filepath.ToSlash(repoDir)})
		ev := eval.NewEvaluator(mgr, host, host, nil, nil)
		g, err := ev.EvalRefs(ctx, []string{"bomtree@" + tag + "#app"})
		if err != nil {
			t.Fatalf("eval %s: %v", tag, err)
		}
		res, err := b.BuildGraph(ctx, g)
		if err != nil {
			t.Fatalf("build %s: %v", tag, err)
		}
		nr := res.Nodes[g.Roots[0]]
		m, err := st.ReadPkgManifestByHash(nr.Outputs["out"], "out")
		if err != nil {
			t.Fatalf("read manifest %s: %v", tag, err)
		}
		outDir := t.TempDir()
		if err := st.MaterializeManifest(m, outDir); err != nil {
			t.Fatalf("materialize %s: %v", tag, err)
		}
		greeting, err := os.ReadFile(filepath.Join(outDir, "usr/share/app/greeting.txt"))
		if err != nil {
			t.Fatal(err)
		}
		depOut, err := os.ReadFile(filepath.Join(outDir, "usr/share/app/dep.txt"))
		if err != nil {
			t.Fatal(err)
		}
		return nr, string(greeting), string(depOut)
	}

	r1, g1, d1 := buildAndRead(patchV1, "v1")
	if r1.Status != StatusBuilt {
		t.Fatalf("expected v1 StatusBuilt, got %s", r1.Status)
	}
	if g1 != "hello-patched-v1\n" {
		t.Fatalf("v1 greeting = %q, want %q", g1, "hello-patched-v1\n")
	}
	if d1 != "dep-patched\n" {
		t.Fatalf("v1 dep = %q, want %q", d1, "dep-patched\n")
	}

	// Updating the patch must trigger a rebuild (not cache-hit / early-cutoff).
	r2, g2, _ := buildAndRead(patchV2, "v2")
	if r2.Status != StatusBuilt {
		t.Fatalf("expected v2 StatusBuilt after patch change, got %s", r2.Status)
	}
	if r2.InputHash == r1.InputHash || r2.EffectiveInputHash == r1.EffectiveInputHash {
		t.Fatalf("patch change must alter both InputHash and EffectiveInputHash")
	}
	if g2 != "hello-patched-v2\n" {
		t.Fatalf("v2 greeting = %q, want %q", g2, "hello-patched-v2\n")
	}
}
