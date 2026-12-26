package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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

	tmp := t.TempDir()
	storeDir := filepath.Join(t.TempDir(), "store")
	ws := `repos = {
    "bomtree": repo(
        url = "file:///home/antigravity/bomtree/bomtree",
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
	if len(revs) != 1 || revs["bomtree"] != "main" {
		t.Fatalf("expected {\"bomtree\": \"main\"} when no workspace, got %+v", revs)
	}
	if got := defaultImplicitRevs("bomtree.bt"); got != nil {
		t.Fatalf("expected nil when workspace is present, got %+v", got)
	}
}
