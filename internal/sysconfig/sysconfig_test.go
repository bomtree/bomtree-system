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
	path := filepath.Join(dir, "system.bt")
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
	path := filepath.Join(t.TempDir(), "etc", "bomtree", "system.bt")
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

func TestSetAddRemoveDesktopPreservesConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "system.bt")
	orig := `# Header comment
repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "main"),
}

overrides = [
    override(target = "bomtree#mesa", replacement = "bomtree#mesa[-llvm]"),
]

system(
    profile = "workstation",
    # keep packages comment
    packages = [
        "bomtree#git",
    ],
)
`
	if err := os.WriteFile(path, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	// Set single desktop + dm.
	u1, err := SetDesktop(path, []string{"labwc"}, "greetd")
	if err != nil {
		t.Fatalf("SetDesktop: %v", err)
	}
	for _, want := range []string{"# Header comment", "# keep packages comment", `mesa[-llvm]`, `desktop = "labwc"`, `display_manager = "greetd"`} {
		if !strings.Contains(string(u1), want) {
			t.Fatalf("missing %q in updated system.bt:\n%s", want, string(u1))
		}
	}
	if err := WriteAtomic(path, u1); err != nil {
		t.Fatal(err)
	}

	// Add second desktop -> becomes list.
	added, u2, err := AddDesktop(path, []string{"labwc", "sway"}, "")
	if err != nil {
		t.Fatalf("AddDesktop: %v", err)
	}
	if len(added) != 1 || added[0] != "sway" {
		t.Fatalf("unexpected added: %v", added)
	}
	if err := WriteAtomic(path, u2); err != nil {
		t.Fatal(err)
	}
	ws2, err := eval.EvalWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws2.System.Desktop) != 2 || ws2.System.Desktop[0] != "labwc" || ws2.System.Desktop[1] != "sway" {
		t.Fatalf("unexpected desktops: %+v", ws2.System)
	}

	// Remove one desktop -> shrinks back to string.
	removed, rem, u3, err := RemoveDesktop(path, []string{"desktop-labwc"})
	if err != nil {
		t.Fatalf("RemoveDesktop one: %v", err)
	}
	if len(removed) != 1 || removed[0] != "labwc" || len(rem) != 1 || rem[0] != "sway" {
		t.Fatalf("unexpected remove result: removed=%v rem=%v", removed, rem)
	}
	if !strings.Contains(string(u3), `desktop = "sway"`) {
		t.Fatalf("expected single string desktop:\n%s", string(u3))
	}
	if err := WriteAtomic(path, u3); err != nil {
		t.Fatal(err)
	}

	// Remove all -> desktop = None.
	removedAll, remAll, u4, err := RemoveDesktop(path, nil)
	if err != nil {
		t.Fatalf("RemoveDesktop all: %v", err)
	}
	if len(removedAll) != 1 || len(remAll) != 0 || !strings.Contains(string(u4), "desktop = None") {
		t.Fatalf("unexpected remove-all: removed=%v rem=%v\n%s", removedAll, remAll, string(u4))
	}
}

