package importer

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/store"
)

func buildTestGoModZip(t *testing.T, modPath, ver string, files map[string]string) (zipBytes []byte, sha256Hash, zipH1, modH1 string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := modPath + "@" + ver + "/"
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		w, err := zw.Create(prefix + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zipBytes = buf.Bytes()
	sum := sha256.Sum256(zipBytes)
	sha256Hash = "sha256:" + hex.EncodeToString(sum[:])

	outer := sha256.New()
	for _, name := range names {
		fh := sha256.Sum256([]byte(files[name]))
		fmt.Fprintf(outer, "%x  %s%s\n", fh, prefix, name)
	}
	zipH1 = "h1:" + base64.StdEncoding.EncodeToString(outer.Sum(nil))

	modOuter := sha256.New()
	modFH := sha256.Sum256([]byte(files["go.mod"]))
	fmt.Fprintf(modOuter, "%x  go.mod\n", modFH)
	modH1 = "h1:" + base64.StdEncoding.EncodeToString(modOuter.Sum(nil))
	return zipBytes, sha256Hash, zipH1, modH1
}

func buildTestTarGz(t *testing.T, stripPrefix string, files map[string]string) (data []byte, hash string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		body := []byte(files[name])
		hdr := &tar.Header{
			Name: stripPrefix + "/" + name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	data = buf.Bytes()
	sum := sha256.Sum256(data)
	return data, "sha256:" + hex.EncodeToString(sum[:])
}

func TestBumpDepGoEndToEnd(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}

	repoDir := seedHelperRepo(t)
	ctx := context.Background()

	// Prepare Go modules:
	//   example.com/dep v1.0.0 (no extra deps)
	//   example.com/dep v1.1.0 (requires example.com/newtrans v0.2.0)
	//   example.com/newtrans v0.2.0 (new transitive dep!)
	transMod := "module example.com/newtrans\n\ngo 1.22\n"
	transZip, _, _, _ := buildTestGoModZip(t, "example.com/newtrans", "v0.2.0", map[string]string{
		"go.mod":   transMod,
		"trans.go": "package newtrans\n\nfunc Tag() string { return \"trans-0.2.0\" }\n",
	})

	dep10Mod := "module example.com/dep\n\ngo 1.22\n"
	dep10Zip, dep10Hash, dep10ZipH1, dep10ModH1 := buildTestGoModZip(t, "example.com/dep", "v1.0.0", map[string]string{
		"go.mod": "module example.com/dep\n\ngo 1.22\n",
		"dep.go": "package dep\n\nfunc Info() string { return \"dep-1.0.0\" }\n",
	})

	dep11Mod := "module example.com/dep\n\ngo 1.22\n\nrequire example.com/newtrans v0.2.0\n"
	dep11Zip, _, _, _ := buildTestGoModZip(t, "example.com/dep", "v1.1.0", map[string]string{
		"go.mod": dep11Mod,
		"dep.go": "package dep\n\nimport \"example.com/newtrans\"\n\nfunc Info() string { return \"dep-1.1.0+\" + newtrans.Tag() }\n",
	})

	appTar, appHash := buildTestTarGz(t, "myapp-1.0.0", map[string]string{
		"go.mod":  "module example.com/myapp\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n",
		"go.sum":  fmt.Sprintf("example.com/dep v1.0.0 %s\nexample.com/dep v1.0.0/go.mod %s\n", dep10ZipH1, dep10ModH1),
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\t\"example.com/dep\"\n)\n\nfunc main() { fmt.Println(dep.Info()) }\n",
	})

	infoJSON := func(ver string) []byte {
		b, _ := json.Marshal(map[string]string{"Version": ver, "Time": "2026-01-01T00:00:00Z"})
		return b
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/myapp-1.0.0.tar.gz":
			_, _ = w.Write(appTar)
		case "/example.com/dep/@v/list":
			_, _ = io.WriteString(w, "v1.0.0\nv1.1.0\n")
		case "/example.com/dep/@v/v1.0.0.info":
			_, _ = w.Write(infoJSON("v1.0.0"))
		case "/example.com/dep/@v/v1.0.0.mod":
			_, _ = io.WriteString(w, dep10Mod)
		case "/example.com/dep/@v/v1.0.0.zip":
			_, _ = w.Write(dep10Zip)
		case "/example.com/dep/@v/v1.1.0.info":
			_, _ = w.Write(infoJSON("v1.1.0"))
		case "/example.com/dep/@v/v1.1.0.mod":
			_, _ = io.WriteString(w, dep11Mod)
		case "/example.com/dep/@v/v1.1.0.zip":
			_, _ = w.Write(dep11Zip)
		case "/example.com/newtrans/@v/list":
			_, _ = io.WriteString(w, "v0.2.0\n")
		case "/example.com/newtrans/@v/v0.2.0.info":
			_, _ = w.Write(infoJSON("v0.2.0"))
		case "/example.com/newtrans/@v/v0.2.0.mod":
			_, _ = io.WriteString(w, transMod)
		case "/example.com/newtrans/@v/v0.2.0.zip":
			_, _ = w.Write(transZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Seed existing source file for example.com/dep:1.0.0 (should be preserved when 1.1.0 is added).
	depStarPath := filepath.Join(repoDir, "sources", "go-mod", "example.com", "dep.bt")
	_ = os.MkdirAll(filepath.Dir(depStarPath), 0o755)
	_ = os.WriteFile(depStarPath, []byte(fmt.Sprintf(`load("//lib/fetch.bt", "https")
load("//lib/go.bt", "go_module_versions")

go_module_versions(
    name = "go-mod/example.com/dep",
    license = "BSD-3-Clause",
    versions = {
        "1.0.0": https(
            url = "%s/example.com/dep/@v/v1.0.0.zip",
            hash = "%s",
        ),
    },
)
`, srv.URL, dep10Hash)), 0o644)

	// Seed pkgs/m/myapp/BUILD.bt with a comment and go_deps.
	appDir := filepath.Join(repoDir, "pkgs", "m", "myapp")
	_ = os.MkdirAll(appDir, 0o755)
	appBuild := fmt.Sprintf(`load("//lib/fetch.bt", "https_tarball")
load("//lib/go.bt", "go_binary")

# Keep this comment intact.
go_binary(
    name = "myapp",
    version = "1.0.0",
    license = "MIT",
    src = https_tarball(
        url = "%s/myapp-1.0.0.tar.gz",
        hash = "%s",
        strip_prefix = "myapp-1.0.0",
    ),
    go = "//pkgs/g/go",
    go_deps = [
        "//sources/go-mod/example.com/dep:1.0.0",
    ],
    build_cmd = "mkdir -p $OUT/out/usr/bin && go build -mod=readonly -o $OUT/out/usr/bin/myapp .",
)
`, srv.URL, appHash)
	_ = os.WriteFile(filepath.Join(appDir, "BUILD.bt"), []byte(appBuild), 0o644)

	// Also provide a minimal stub pkgs/g/go/BUILD.bt so eval succeeds without network.
	goPkgDir := filepath.Join(repoDir, "pkgs", "g", "go")
	_ = os.MkdirAll(goPkgDir, 0o755)
	_ = os.WriteFile(filepath.Join(goPkgDir, "BUILD.bt"), []byte(`load("//lib/fetch.bt", "https_tarball")
package(
    name = "go",
    version = "1.25.0",
    kind = "binary",
    license = "BSD-3-Clause",
    src = https_tarball(
        url = "https://example.invalid/go.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
)
`), 0o644)

	st := store.New(t.TempDir())
	rep, err := BumpDep(ctx, BumpDepOptions{
		RepoDir:    repoDir,
		Package:    "myapp",
		Dep:        "example.com/dep",
		NewVersion: "1.1.0",
		Fixes:      []string{"CVE-2026-1234"},
		GoProxyURL: srv.URL,
		Store:      st,
		GoBin:      goBin,
	})
	if err != nil {
		t.Fatalf("BumpDep failed: %v", err)
	}
	if rep.Ecosystem != "go" || rep.OldVersion != "1.0.0" || rep.NewVersion != "1.1.0" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.PatchFile != "pkgs/m/myapp/bump-dep-1.1.0.patch" {
		t.Fatalf("unexpected patch file: %q", rep.PatchFile)
	}
	if rep.SourcesUpdated != 2 || rep.VersionsAdded != 2 {
		t.Fatalf("expected 2 sources updated / 2 versions added (dep + newtrans), got %+v", rep)
	}

	// Verify BUILD.bt preserved comment, updated go_deps, and added patch(..., fixes = [...]).
	updatedBuild, err := os.ReadFile(filepath.Join(appDir, "BUILD.bt"))
	if err != nil {
		t.Fatal(err)
	}
	buildStr := string(updatedBuild)
	for _, want := range []string{
		"# Keep this comment intact.",
		`"//sources/go-mod/example.com/dep:1.1.0"`,
		`"//sources/go-mod/example.com/newtrans:0.2.0"`,
		`patch("bump-dep-1.1.0.patch", fixes = ["CVE-2026-1234"])`,
	} {
		if !strings.Contains(buildStr, want) {
			t.Fatalf("expected %s in updated BUILD.bt:\n%s", want, buildStr)
		}
	}
	if strings.Contains(buildStr, `"//sources/go-mod/example.com/dep:1.0.0"`) {
		t.Fatalf("expected old dep 1.0.0 removed from BUILD.bt:\n%s", buildStr)
	}

	// Verify dep.bt preserved 1.0.0 and license while adding 1.1.0.
	depStarBytes, err := os.ReadFile(depStarPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(depStarBytes), `"BSD-3-Clause"`) ||
		!strings.Contains(string(depStarBytes), `"1.0.0":`) ||
		!strings.Contains(string(depStarBytes), `"1.1.0":`) {
		t.Fatalf("unexpected merged dep.bt:\n%s", string(depStarBytes))
	}

	// Commit and evaluate the updated repo with Bomtree's Starlark evaluator.
	g := commitAndEval(t, repoDir, []string{"r@v1#myapp"})
	appNode := g.Nodes[g.Roots[0]]
	if len(appNode.Patches) != 1 || appNode.Patches[0].Name != "bump-dep-1.1.0.patch" || appNode.Patches[0].Fixes[0] != "CVE-2026-1234" {
		t.Fatalf("unexpected evaluated patches on myapp: %+v", appNode.Patches)
	}
	if len(appNode.SourceDeps) != 2 {
		t.Fatalf("expected 2 source_deps on myapp, got %+v", appNode.SourceDeps)
	}

	// Verify the generated patch applies cleanly against original app source via builder.ApplyUnifiedDiff.
	verifyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(verifyDir, "go.mod"), []byte("module example.com/myapp\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(verifyDir, "go.sum"), []byte(fmt.Sprintf("example.com/dep v1.0.0 %s\nexample.com/dep v1.0.0/go.mod %s\n", dep10ZipH1, dep10ModH1)), 0o644)
	patchBytes, err := os.ReadFile(filepath.Join(appDir, "bump-dep-1.1.0.patch"))
	if err != nil {
		t.Fatal(err)
	}
	if err := builder.ApplyUnifiedDiff(verifyDir, "bump-dep-1.1.0.patch", string(patchBytes)); err != nil {
		t.Fatalf("ApplyUnifiedDiff failed on generated patch: %v\n%s", err, string(patchBytes))
	}
	patchedMod, _ := os.ReadFile(filepath.Join(verifyDir, "go.mod"))
	if !strings.Contains(string(patchedMod), "example.com/dep v1.1.0") {
		t.Fatalf("expected patched go.mod to require dep v1.1.0, got:\n%s", string(patchedMod))
	}
}

func TestRewriteBuildFileCargoAndNoPatch(t *testing.T) {
	dir := t.TempDir()
	buildPath := filepath.Join(dir, "BUILD.bt")
	orig := `load("//lib/fetch.bt", "https_tarball")
load("//lib/rust.bt", "cargo_binary")

cargo_binary(
    name = "demo-rs",
    version = "0.1.0",
    license = "MIT",
    src = https_tarball(
        url = "https://example.invalid/demo-rs.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    rustc = "//pkgs/r/rust",
    crate_deps = [
        "//sources/cargo/alpha:1.0.0",
        "//sources/cargo/beta:2.0.0",
    ],
    test_cmd = "demo-rs --version",
)
`
	if err := os.WriteFile(buildPath, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	target, err := parseTargetBinaryCall(buildPath, []byte(orig), "")
	if err != nil {
		t.Fatalf("parseTargetBinaryCall: %v", err)
	}
	if err := rewriteBuildFileDepsAndPatches(
		buildPath,
		[]byte(orig),
		target,
		[]string{"//sources/cargo/alpha:1.0.1", "//sources/cargo/gamma:0.5.0"},
		[]string{"//sources/cargo/alpha:1.0.0"},
		&PatchDecl{Name: "bump-alpha-1.0.1.patch", Fixes: []string{"CVE-2026-4242"}},
	); err != nil {
		t.Fatalf("rewriteBuildFileDepsAndPatches: %v", err)
	}
	gotBytes, err := os.ReadFile(buildPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	for _, want := range []string{
		`"//sources/cargo/alpha:1.0.1"`,
		`"//sources/cargo/beta:2.0.0"`,
		`"//sources/cargo/gamma:0.5.0"`,
		`patches = [`,
		`patch("bump-alpha-1.0.1.patch", fixes = ["CVE-2026-4242"])`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %s in rewritten BUILD.bt:\n%s", want, got)
		}
	}
	if strings.Contains(got, `"//sources/cargo/alpha:1.0.0"`) {
		t.Fatalf("expected old alpha:1.0.0 removed:\n%s", got)
	}

	// Re-parse and run with patchToAdd = nil (--no-patch) + append second dep cleanly.
	target2, err := parseTargetBinaryCall(buildPath, gotBytes, "")
	if err != nil {
		t.Fatalf("parseTargetBinaryCall 2: %v", err)
	}
	if err := rewriteBuildFileDepsAndPatches(
		buildPath,
		gotBytes,
		target2,
		[]string{"//sources/cargo/delta:0.1.0"},
		nil,
		nil,
	); err != nil {
		t.Fatalf("rewriteBuildFileDepsAndPatches 2: %v", err)
	}
	got2Bytes, _ := os.ReadFile(buildPath)
	if !strings.Contains(string(got2Bytes), `"//sources/cargo/delta:0.1.0"`) ||
		strings.Count(string(got2Bytes), `bump-alpha-1.0.1.patch`) != 1 {
		t.Fatalf("unexpected second rewrite:\n%s", string(got2Bytes))
	}
}
