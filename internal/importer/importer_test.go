package importer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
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
