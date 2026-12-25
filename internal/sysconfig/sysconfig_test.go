package sysconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
)

func TestAddAndRemovePackagesPreservesConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system.star")
	orig := `repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "v0.1.0@abcdef0"),
    "acme": repo(url = "https://git.acme.internal/pkgs", rev = "1234567"),
}

overrides = [
    override(target = "bomtree#openssl:3", replacement = "acme#openssl-fips:3"),
]

system(
    profile = "server",
    packages = [
        "bomtree#nginx:1.27[http3]",
    ],
)
`
	if err := os.WriteFile(path, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	added, updated, err := AddPackages(path, []string{
		"bomtree#nginx:1.27[http3]", // duplicate, skipped
		"bomtree#caddy",
		"acme#internal-cli:1.0",
	})
	if err != nil {
		t.Fatalf("AddPackages: %v", err)
	}
	if len(added) != 2 || added[0] != "bomtree#caddy" || added[1] != "acme#internal-cli:1.0" {
		t.Fatalf("unexpected added: %v", added)
	}
	if !strings.Contains(string(updated), `"acme"`) || !strings.Contains(string(updated), `openssl-fips`) || !strings.Contains(string(updated), `profile = "server"`) {
		t.Fatalf("expected repos, overrides, and profile preserved:\n%s", string(updated))
	}
	if err := WriteAtomic(path, updated); err != nil {
		t.Fatal(err)
	}

	ws, err := eval.EvalWorkspace(path)
	if err != nil {
		t.Fatalf("EvalWorkspace after add: %v", err)
	}
	if ws.System.Profile != "server" || len(ws.System.Packages) != 3 || len(ws.Overrides) != 1 || len(ws.Repos) != 2 {
		t.Fatalf("unexpected workspace: %+v", ws)
	}

	// Remove nginx by bare package name and internal-cli by pkg:ver.
	removed, afterRm, err := RemovePackages(path, []string{"nginx", "internal-cli:1.0"})
	if err != nil {
		t.Fatalf("RemovePackages: %v", err)
	}
	if len(removed) != 2 {
		t.Fatalf("expected 2 removed, got %v", removed)
	}
	if err := WriteAtomic(path, afterRm); err != nil {
		t.Fatal(err)
	}
	ws2, err := eval.EvalWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws2.System.Packages) != 1 || ws2.System.Packages[0] != "bomtree#caddy" {
		t.Fatalf("unexpected packages after remove: %v", ws2.System.Packages)
	}
}

func TestAddPackagesInitializesMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "bomtree", "system.star")
	added, updated, err := AddPackages(path, []string{"bomtree#go:1.23"})
	if err != nil {
		t.Fatalf("AddPackages on missing file: %v", err)
	}
	if len(added) != 1 {
		t.Fatalf("expected 1 added, got %v", added)
	}
	if err := WriteAtomic(path, updated); err != nil {
		t.Fatal(err)
	}
	ws, err := eval.EvalWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws.System.Packages) != 1 || ws.System.Packages[0] != "bomtree#go:1.23" {
		t.Fatalf("unexpected packages: %v", ws.System.Packages)
	}
}
