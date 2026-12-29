package importer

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
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/store"
)

func seedHelperRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	copyFile := func(src, rel string) {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(dir, rel)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pkgsDir := os.Getenv("BOMTREE_PACKAGES_DIR")
	if pkgsDir == "" {
		var err error
		pkgsDir, err = filepath.Abs(filepath.Join("..", "..", "..", "bomtree"))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(pkgsDir, "lib", "fetch.bt")); err != nil {
		t.Skipf("bomtree packages repo not found at %s (set BOMTREE_PACKAGES_DIR): %v", pkgsDir, err)
	}
	copyFile(filepath.Join(pkgsDir, "lib", "fetch.bt"), "lib/fetch.bt")
	copyFile(filepath.Join(pkgsDir, "lib", "go.bt"), "lib/go.bt")
	copyFile(filepath.Join(pkgsDir, "lib", "rust.bt"), "lib/rust.bt")
	return dir
}

func commitAndEval(t *testing.T, repoDir string, refs []string) *eval.Graph {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	run("add", ".")
	run("commit", "-m", "import")
	run("tag", "-fa", "v1", "-m", "v1")

	mgr := repo.NewManager(t.TempDir(), map[string]string{"r": repoDir})
	host, _ := eval.ParseArch("x86_64")
	ev := eval.NewEvaluator(mgr, host, host, nil, nil)
	g, err := ev.EvalRefs(context.Background(), refs)
	if err != nil {
		t.Fatalf("EvalRefs %v: %v", refs, err)
	}
	return g
}

func TestImportGoSumASTMergeAndEval(t *testing.T) {
	ctx := context.Background()
	repoDir := seedHelperRepo(t)

	// Mock GOPROXY handling uppercase escape ("github.com/!azure/demo").
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/github.com/!azure/demo/@v/v1.0.0.zip":
			_, _ = w.Write([]byte("zip-v1"))
		case "/github.com/!azure/demo/@v/v1.1.0.zip":
			_, _ = w.Write([]byte("zip-v2"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sum1 := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(sum1, []byte(`
github.com/Azure/demo v1.0.0 h1:abc=
github.com/Azure/demo v1.0.0/go.mod h1:def=
`), 0o644); err != nil {
		t.Fatal(err)
	}

	rep1, err := ImportGoSum(ctx, sum1, GoSumOptions{RepoDir: repoDir, GoProxyURL: srv.URL})
	if err != nil {
		t.Fatalf("ImportGoSum 1: %v", err)
	}
	if rep1.FilesUpdated != 1 || rep1.VersionsAdded != 1 {
		t.Fatalf("unexpected report 1: %+v", rep1)
	}

	// Curate license manually in the generated .bt file.
	starPath := filepath.Join(repoDir, "sources/go-mod/github.com/Azure/demo.bt")
	raw, err := os.ReadFile(starPath)
	if err != nil {
		t.Fatal(err)
	}
	curated := strings.Replace(string(raw), `"NOASSERTION"`, `"BSD-3-Clause"`, 1)
	if err := os.WriteFile(starPath, []byte(curated), 0o644); err != nil {
		t.Fatal(err)
	}

	// Import v1.1.0 -> MUST preserve v1.0.0 and "BSD-3-Clause"!
	sum2 := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(sum2, []byte("github.com/Azure/demo v1.1.0 h1:xyz=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep2, err := ImportGoSum(ctx, sum2, GoSumOptions{RepoDir: repoDir, GoProxyURL: srv.URL})
	if err != nil {
		t.Fatalf("ImportGoSum 2: %v", err)
	}
	if rep2.VersionsAdded != 1 || rep2.Preserved != 1 {
		t.Fatalf("unexpected report 2: %+v", rep2)
	}

	g := commitAndEval(t, repoDir, []string{
		"r@v1#go-mod/github.com/Azure/demo:1.0.0",
		"r@v1#go-mod/github.com/Azure/demo:1.1.0",
	})
	for _, rid := range g.Roots {
		n := g.Nodes[rid]
		if n.License != "BSD-3-Clause" || n.Kind != "source" {
			t.Fatalf("unexpected node after AST merge: %+v", n)
		}
	}
}

func TestImportCargoLockMultiVersionAndEval(t *testing.T) {
	ctx := context.Background()
	repoDir := seedHelperRepo(t)

	cargoLock := filepath.Join(t.TempDir(), "Cargo.lock")
	content := `
version = 3

[[package]]
name = "my-local-app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"

[[package]]
name = "serde"
version = "1.0.215"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
`
	if err := os.WriteFile(cargoLock, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := ImportCargoLock(ctx, cargoLock, CargoLockOptions{RepoDir: repoDir})
	if err != nil {
		t.Fatalf("ImportCargoLock: %v", err)
	}
	if rep.FilesUpdated != 1 || rep.VersionsAdded != 2 || rep.Skipped != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Re-importing same Cargo.lock adds 0 new versions and preserves both.
	rep2, err := ImportCargoLock(ctx, cargoLock, CargoLockOptions{RepoDir: repoDir})
	if err != nil {
		t.Fatalf("ImportCargoLock repeat: %v", err)
	}
	if rep2.VersionsAdded != 0 || rep2.Preserved != 2 {
		t.Fatalf("unexpected repeat report: %+v", rep2)
	}

	serdePath := filepath.Join(repoDir, "sources", "cargo", "s", "se", "serde.bt")
	serdeContent, err := os.ReadFile(serdePath)
	if err != nil {
		t.Fatalf("expected sharded crate file at %s: %v", serdePath, err)
	}
	if !strings.Contains(string(serdeContent), `strip_prefix = "serde-1.0.210"`) {
		t.Fatalf("expected strip_prefix in %s, got:\n%s", serdePath, string(serdeContent))
	}

	g := commitAndEval(t, repoDir, []string{
		"r@v1#cargo/serde:1.0.210",
		"r@v1#cargo/serde:1.0.215",
	})
	if g.Nodes[g.Roots[0]].PURL != "pkg:cargo/serde@1.0.210" || g.Nodes[g.Roots[1]].PURL != "pkg:cargo/serde@1.0.215" {
		t.Fatalf("unexpected cargo PURLs: %+v", g.Nodes)
	}
}

func seedPatchAwareHelperRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		dst := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("lib/fetch.bt", `def https(url, hash):
    return source_spec(handler = "https", url = url, hash = hash)

def https_tarball(url, hash, strip_prefix = ""):
    return source_spec(handler = "https_tarball", url = url, hash = hash, strip_prefix = strip_prefix)
`)
	write("lib/go.bt", `def go_module_versions(name, license, versions, homepage = "", maintainer = "", description = "", patches = None):
    mod = name.removeprefix("go-mod/")
    extra = {}
    if homepage:
        extra["homepage"] = homepage
    if maintainer:
        extra["maintainer"] = maintainer
    if description:
        extra["description"] = description
    for ver, src in versions.items():
        ver_extra = dict(extra)
        if patches != None and ver in patches:
            ver_extra["patches"] = patches[ver]
        package(
            name = name,
            version = ver,
            kind = "source",
            license = license,
            purl = "pkg:golang/{m}@v{v}".format(m = mod, v = ver),
            src = src,
            **ver_extra
        )
`)
	write("lib/rust.bt", `def crate_versions(name, license, versions, homepage = "", maintainer = "", description = "", patches = None, ignored_cves = None):
    crate = name.removeprefix("cargo/")
    extra = {}
    if homepage:
        extra["homepage"] = homepage
    if maintainer:
        extra["maintainer"] = maintainer
    if description:
        extra["description"] = description
    if ignored_cves != None:
        extra["ignored_cves"] = ignored_cves
    for ver, src in versions.items():
        ver_extra = dict(extra)
        if patches != None and ver in patches:
            ver_extra["patches"] = patches[ver]
        package(
            name = name,
            version = ver,
            kind = "source",
            license = license,
            purl = "pkg:cargo/{c}@{v}".format(c = crate, v = ver),
            src = src,
            **ver_extra
        )
`)
	return dir
}

func TestMergePreservesMetadataAndPatches(t *testing.T) {
	ctx := context.Background()
	repoDir := seedPatchAwareHelperRepo(t)

	// Go module with curated homepage, description, and per-version patches.
	goStar := filepath.Join(repoDir, "sources", "go-mod", "example.com", "secmod.bt")
	if err := os.MkdirAll(filepath.Dir(goStar), 0o755); err != nil {
		t.Fatal(err)
	}
	initialGo := `load("//lib/fetch.bt", "https")
load("//lib/go.bt", "go_module_versions")

go_module_versions(
    name = "go-mod/example.com/secmod",
    license = "BSD-3-Clause",
    homepage = "https://example.com/secmod",
    description = "Security demo module",
    versions = {
        "1.0.0": https(
            url = "https://example.invalid/secmod/@v/v1.0.0.zip",
            hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        ),
    },
    patches = {
        "1.0.0": [
            patch("secmod-cve-2026-1234.patch", fixes = ["CVE-2026-1234"]),
            "secmod-compat.patch",
        ],
    },
)
`
	if err := os.WriteFile(goStar, []byte(initialGo), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(goStar), "secmod-cve-2026-1234.patch"), []byte("--- a/x.go\n+++ b/x.go\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(goStar), "secmod-compat.patch"), []byte("--- a/y.go\n+++ b/y.go\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/example.com/secmod/@v/v1.1.0.zip" {
			_, _ = w.Write([]byte("zip-v1.1"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	sumFile := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(sumFile, []byte("example.com/secmod v1.1.0 h1:abc=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportGoSum(ctx, sumFile, GoSumOptions{RepoDir: repoDir, GoProxyURL: srv.URL}); err != nil {
		t.Fatalf("ImportGoSum: %v", err)
	}
	mergedGo, err := os.ReadFile(goStar)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`homepage = "https://example.com/secmod"`,
		`description = "Security demo module"`,
		`patch("secmod-cve-2026-1234.patch", fixes = ["CVE-2026-1234"])`,
		`"secmod-compat.patch"`,
	} {
		if !strings.Contains(string(mergedGo), want) {
			t.Fatalf("expected %s to be preserved in:\n%s", want, string(mergedGo))
		}
	}

	// Rust crate with per-version patches.
	crateStar := filepath.Join(repoDir, "sources", "cargo", "s", "se", "secrate.bt")
	if err := os.MkdirAll(filepath.Dir(crateStar), 0o755); err != nil {
		t.Fatal(err)
	}
	initialCrate := `load("//lib/fetch.bt", "https_tarball")
load("//lib/rust.bt", "crate_versions")

crate_versions(
    name = "cargo/secrate",
    license = "MIT",
    homepage = "https://crates.io/crates/secrate",
    versions = {
        "0.1.0": https_tarball(
            url = "https://static.crates.io/crates/secrate/secrate-0.1.0.crate",
            hash = "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            strip_prefix = "secrate-0.1.0",
        ),
    },
    patches = {
        "0.1.0": [
            patch("secrate-cve-2026-9999.patch", fixes = ["CVE-2026-9999"]),
        ],
    },
)
`
	if err := os.WriteFile(crateStar, []byte(initialCrate), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(crateStar), "secrate-cve-2026-9999.patch"), []byte("--- a/lib.rs\n+++ b/lib.rs\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cargoLock := filepath.Join(t.TempDir(), "Cargo.lock")
	if err := os.WriteFile(cargoLock, []byte(`
version = 3

[[package]]
name = "secrate"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportCargoLock(ctx, cargoLock, CargoLockOptions{RepoDir: repoDir}); err != nil {
		t.Fatalf("ImportCargoLock: %v", err)
	}

	g := commitAndEval(t, repoDir, []string{
		"r@v1#go-mod/example.com/secmod:1.0.0",
		"r@v1#go-mod/example.com/secmod:1.1.0",
		"r@v1#cargo/secrate:0.1.0",
		"r@v1#cargo/secrate:0.2.0",
	})
	byKey := make(map[string]*eval.Node)
	for _, rid := range g.Roots {
		n := g.Nodes[rid]
		byKey[n.Package+":"+n.Version] = n
	}
	if go10 := byKey["go-mod/example.com/secmod:1.0.0"]; len(go10.Patches) != 2 || len(go10.Patches[0].Fixes) != 1 || go10.Patches[0].Fixes[0] != "CVE-2026-1234" {
		t.Fatalf("unexpected patches on secmod:1.0.0: %+v", go10.Patches)
	}
	if go11 := byKey["go-mod/example.com/secmod:1.1.0"]; len(go11.Patches) != 0 {
		t.Fatalf("expected no patches on secmod:1.1.0, got %+v", go11.Patches)
	}
	if c01 := byKey["cargo/secrate:0.1.0"]; len(c01.Patches) != 1 || c01.Patches[0].Fixes[0] != "CVE-2026-9999" {
		t.Fatalf("unexpected patches on secrate:0.1.0: %+v", c01.Patches)
	}
	if c02 := byKey["cargo/secrate:0.2.0"]; len(c02.Patches) != 0 {
		t.Fatalf("expected no patches on secrate:0.2.0, got %+v", c02.Patches)
	}
}

func TestImportCargoLockPreservesIgnoredCVEs(t *testing.T) {
	ctx := context.Background()
	repoDir := seedPatchAwareHelperRepo(t)

	nixStar := filepath.Join(repoDir, "sources", "cargo", "n", "ni", "nix.bt")
	if err := os.MkdirAll(filepath.Dir(nixStar), 0o755); err != nil {
		t.Fatal(err)
	}
	initialNix := `load("//lib/fetch.bt", "https_tarball")
load("//lib/rust.bt", "crate_versions")

crate_versions(
    name = "cargo/nix",
    license = "MIT",
    versions = {
        "0.30.1": https_tarball(
            url = "https://static.crates.io/crates/nix/nix-0.30.1.crate",
            hash = "sha256:74523f3a35e05aba87a1d978330aef40f67b0304ac79c1c00b294c9830543db6",
            strip_prefix = "nix-0.30.1",
        ),
    },
    ignored_cves = {
        "CVE-2026-110449": "Not Rust *nix bindings crate nix; affects NixOS Nix/Lix package manager",
        "CVE-2025-52991": "Not Rust *nix bindings crate nix; affects NixOS Nix/Lix/Guix package managers",
    },
)
`
	if err := os.WriteFile(nixStar, []byte(initialNix), 0o644); err != nil {
		t.Fatal(err)
	}

	cargoLock := filepath.Join(t.TempDir(), "Cargo.lock")
	if err := os.WriteFile(cargoLock, []byte(`
version = 3

[[package]]
name = "nix"
version = "0.27.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2eb04e9c688eff1c89d72b407f168cf79bb9e867a9d3323ed6c01519eb9cc053"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := ImportCargoLock(ctx, cargoLock, CargoLockOptions{RepoDir: repoDir})
	if err != nil {
		t.Fatalf("ImportCargoLock: %v", err)
	}
	if rep.VersionsAdded != 1 || rep.Preserved != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	merged, err := os.ReadFile(nixStar)
	if err != nil {
		t.Fatal(err)
	}
	text := string(merged)
	for _, want := range []string{
		`"0.27.1": https_tarball(`,
		`"0.30.1": https_tarball(`,
		`"CVE-2025-52991": "Not Rust *nix bindings crate nix; affects NixOS Nix/Lix/Guix package managers"`,
		`"CVE-2026-110449": "Not Rust *nix bindings crate nix; affects NixOS Nix/Lix package manager"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %s to be preserved in:\n%s", want, text)
		}
	}

	g := commitAndEval(t, repoDir, []string{
		"r@v1#cargo/nix:0.27.1",
		"r@v1#cargo/nix:0.30.1",
	})
	if len(g.Roots) != 2 {
		t.Fatalf("expected 2 evaluated roots, got %d", len(g.Roots))
	}
}

func TestImportCargoLockVerifyStripsPrefix(t *testing.T) {
	ctx := context.Background()
	repoDir := seedPatchAwareHelperRepo(t)

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	files := map[string]string{
		"demo-1.0.0/Cargo.toml": "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
		"demo-1.0.0/src/lib.rs": "pub fn ok() -> bool { true }\n",
	}
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	crateBytes := buf.Bytes()
	sum := sha256.Sum256(crateBytes)
	hashHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/demo/demo-1.0.0.crate" {
			_, _ = w.Write(crateBytes)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cargoLock := filepath.Join(t.TempDir(), "Cargo.lock")
	if err := os.WriteFile(cargoLock, []byte(`
version = 3

[[package]]
name = "demo"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "`+hashHex+`"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	st := store.New(t.TempDir())
	if _, err := ImportCargoLock(ctx, cargoLock, CargoLockOptions{
		RepoDir:       repoDir,
		CratesBaseURL: srv.URL,
		Verify:        true,
		Store:         st,
	}); err != nil {
		t.Fatalf("ImportCargoLock with Verify: %v", err)
	}

	sm, err := st.FindSrcManifest("sha256:"+hashHex, "cargo/demo", "1.0.0")
	if err != nil {
		t.Fatalf("FindSrcManifest: %v", err)
	}
	got := make(map[string]bool, len(sm.Entries))
	for _, e := range sm.Entries {
		got[e.Path] = true
		if strings.HasPrefix(e.Path, "demo-1.0.0/") {
			t.Fatalf("expected stripped manifest path, got %q", e.Path)
		}
	}
	for _, want := range []string{"Cargo.toml", "src/lib.rs"} {
		if !got[want] {
			t.Fatalf("expected manifest entry %q, got %v", want, got)
		}
	}
}
