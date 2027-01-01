package main

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/bomtree/bomtree-system/internal/store"
)

func TestDefaultWorkspaceFile(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origDir)
	})

	t.Run("explicit wins", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.Chdir(tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("bomtree.bt", []byte("repos = {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := defaultWorkspaceFile("custom.bt"); got != "custom.bt" {
			t.Fatalf("expected custom.bt, got %q", got)
		}
	})

	t.Run("auto-detects bomtree.bt", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.Chdir(tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("bomtree.bt", []byte("repos = {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := defaultWorkspaceFile(""); got != "bomtree.bt" {
			t.Fatalf("expected bomtree.bt, got %q", got)
		}
	})

	t.Run("returns empty when absent", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.Chdir(tmp); err != nil {
			t.Fatal(err)
		}
		if got := defaultWorkspaceFile(""); got != "" {
			t.Fatalf("expected empty string, got %q", got)
		}
	})

	t.Run("ignores bomtree.bt directory", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.Chdir(tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir("bomtree.bt", 0o755); err != nil {
			t.Fatal(err)
		}
		if got := defaultWorkspaceFile(""); got != "" {
			t.Fatalf("expected empty string for directory, got %q", got)
		}
	})
}

func TestEvalGraphHelperAutoDetectsWorkspace(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origDir)
	})

	pkgsDir := os.Getenv("BOMTREE_PACKAGES_DIR")
	if pkgsDir == "" {
		var absErr error
		pkgsDir, absErr = filepath.Abs(filepath.Join("..", "..", "..", "bomtree"))
		if absErr != nil {
			t.Fatal(absErr)
		}
	}
	if _, err := os.Stat(pkgsDir); err != nil {
		t.Skipf("bomtree packages repo not found at %s (set BOMTREE_PACKAGES_DIR): %v", pkgsDir, err)
	}

	tmp := t.TempDir()
	storeDir := filepath.Join(t.TempDir(), "store")
	ws := `repos = {
    "bomtree": repo(
        url = "file://` + filepath.ToSlash(pkgsDir) + `",
        rev = "main",
    ),
}
`
	if err := os.WriteFile(filepath.Join(tmp, "bomtree.bt"), []byte(ws), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	wsFile := defaultWorkspaceFile("")
	if wsFile != "bomtree.bt" {
		t.Fatalf("expected bomtree.bt, got %q", wsFile)
	}

	g, err := evalGraphHelper(ctx, storeDir, "x86_64", wsFile, []string{"bomtree#curl"})
	if err != nil {
		t.Fatalf("evalGraphHelper(bomtree#curl) failed: %v", err)
	}
	if len(g.Roots) != 1 {
		t.Fatalf("expected 1 root, got %d", len(g.Roots))
	}
	root := g.Nodes[g.Roots[0]]
	if root == nil || root.Package != "curl" {
		t.Fatalf("expected root package curl, got %+v", root)
	}

	// Explicit @rev on the CLI should still work when ./bomtree.bt is present.
	g2, err := evalGraphHelper(ctx, storeDir, "x86_64", wsFile, []string{"bomtree@main#curl"})
	if err != nil {
		t.Fatalf("evalGraphHelper(bomtree@main#curl) failed: %v", err)
	}
	if len(g2.Roots) != 1 {
		t.Fatalf("expected 1 root, got %d", len(g2.Roots))
	}
	root2 := g2.Nodes[g2.Roots[0]]
	if root2 == nil || root2.Package != "curl" {
		t.Fatalf("expected root package curl for explicit @main, got %+v", root2)
	}
}

func TestDefaultImplicitRevs(t *testing.T) {
	revs := defaultImplicitRevs("")
	if len(revs) != 1 || revs["bomtree"] != "daily" {
		t.Fatalf("expected {\"bomtree\": \"daily\"} when no workspace, got %+v", revs)
	}
	if got := defaultImplicitRevs("bomtree.bt"); got != nil {
		t.Fatalf("expected nil when workspace is present, got %+v", got)
	}
}

func TestAppendInteractiveShellFallback(t *testing.T) {
	st := store.New(t.TempDir())
	if err := st.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	writeManifest := func(pkg string, entries []store.Entry) string {
		t.Helper()
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       pkg,
			Version:       "1.0",
			Output:        "out",
			TargetArch:    "x86_64",
			Entries:       entries,
		}
		if _, err := st.WritePkgManifest(m); err != nil {
			t.Fatal(err)
		}
		return m.OutputHash
	}

	bashH := writeManifest("bash", []store.Entry{
		{Path: "usr/bin/bash", Type: "reg", Mode: 0o755, Size: 1, SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	})
	ncursesH := writeManifest("ncurses", []store.Entry{
		{Path: "usr/lib/bomtree/ncurses-test/libncursesw.so.6", Type: "reg", Mode: 0o755, Size: 1, SHA256: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},
		{Path: "usr/share/terminfo/x/xterm-256color", Type: "reg", Mode: 0o644, Size: 1, SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	})
	glibcH := writeManifest("glibc", []store.Entry{
		{Path: "usr/lib/libc.so.6", Type: "reg", Mode: 0o755, Size: 1, SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	})
	busyboxH := writeManifest("busybox", []store.Entry{
		{Path: "usr/bin/ls", Type: "symlink", Mode: 0o777, Target: "busybox"},
	})
	curlH := writeManifest("curl", []store.Entry{
		{Path: "usr/bin/curl", Type: "reg", Mode: 0o755, Size: 1, SHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
	})
	coreutilsH := writeManifest("coreutils", []store.Entry{
		{Path: "usr/bin/ls", Type: "reg", Mode: 0o755, Size: 2, SHA256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
	})

	if err := st.WriteBootstrapBase("x86_64", &store.BootstrapBaseMeta{
		Arch:          "x86_64",
		Stage:         1,
		ShellPackages: []string{bashH, ncursesH, glibcH, busyboxH},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. curl alone gets bash + ncurses + glibc + busybox.
	curlM, err := st.ReadPkgManifestByHash(curlH, "out")
	if err != nil {
		t.Fatal(err)
	}
	gotM, gotH := appendInteractiveShellFallback(st, "x86_64", []*store.Manifest{curlM}, []string{curlH})
	if len(gotM) != 5 || len(gotH) != 5 || gotH[1] != bashH || gotH[2] != ncursesH || gotH[3] != glibcH || gotH[4] != busyboxH {
		t.Fatalf("curl fallback hashes = %v, want [curl bash ncurses glibc busybox]", gotH)
	}

	// 2. coreutils + curl gets bash + ncurses + glibc and skips conflicting busybox.
	coreM, err := st.ReadPkgManifestByHash(coreutilsH, "out")
	if err != nil {
		t.Fatal(err)
	}
	gotM, gotH = appendInteractiveShellFallback(st, "x86_64", []*store.Manifest{coreM, curlM}, []string{coreutilsH, curlH})
	if len(gotM) != 5 || len(gotH) != 5 || gotH[2] != bashH || gotH[3] != ncursesH || gotH[4] != glibcH {
		t.Fatalf("coreutils+curl fallback hashes = %v, want [coreutils curl bash ncurses glibc]", gotH)
	}

	// 3. When bash is already present, nothing is appended.
	bashM, err := st.ReadPkgManifestByHash(bashH, "out")
	if err != nil {
		t.Fatal(err)
	}
	gotM, gotH = appendInteractiveShellFallback(st, "x86_64", []*store.Manifest{bashM, curlM}, []string{bashH, curlH})
	if len(gotM) != 2 || len(gotH) != 2 {
		t.Fatalf("expected no-op when bash already present, got %v", gotH)
	}
}

func TestResolveCacheArgs(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	cfgDir := filepath.Join(cfgHome, "bomtree")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "cache.bt"), []byte(`cache(url = "https://cfg.example", keys = "/cfg/keys.bt")`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	parse := func(args ...string) (*flag.FlagSet, string, string) {
		t.Helper()
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		c := fs.String("cache", "", "")
		k := fs.String("keys", "", "")
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return fs, *c, *k
	}

	// 1. Neither flag nor env -> falls back to cache.bt.
	t.Setenv("BOMTREE_CACHE", "")
	t.Setenv("BOMTREE_KEYS", "")
	fs, c, k := parse()
	gotC, gotK, err := resolveCacheArgs(fs, c, k)
	if err != nil || gotC != "https://cfg.example" || gotK != "/cfg/keys.bt" {
		t.Fatalf("from cache.bt = (%q, %q, %v)", gotC, gotK, err)
	}

	// 2. Explicit --cache "" disables both env and cache.bt.
	t.Setenv("BOMTREE_CACHE", "https://env.example")
	t.Setenv("BOMTREE_KEYS", "/env/keys.bt")
	fs, c, k = parse("--cache", "")
	gotC, gotK, err = resolveCacheArgs(fs, c, k)
	if err != nil || gotC != "" {
		t.Fatalf("explicit --cache \"\" = (%q, %q, %v), want empty url", gotC, gotK, err)
	}

	// 3. BOMTREE_CACHE env overrides cache.bt.
	fs, c, k = parse()
	gotC, gotK, err = resolveCacheArgs(fs, c, k)
	if err != nil || gotC != "https://env.example" || gotK != "/env/keys.bt" {
		t.Fatalf("from env = (%q, %q, %v)", gotC, gotK, err)
	}

	// 4. Explicit CLI flags override env and cache.bt.
	fs, c, k = parse("--cache", "https://cli.example", "--keys", "/cli/keys.bt")
	gotC, gotK, err = resolveCacheArgs(fs, c, k)
	if err != nil || gotC != "https://cli.example" || gotK != "/cli/keys.bt" {
		t.Fatalf("from cli = (%q, %q, %v)", gotC, gotK, err)
	}
}
