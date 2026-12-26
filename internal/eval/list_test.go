package eval

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestListDirPackages(t *testing.T) {
	root := t.TempDir()

	writeTestFile(t, filepath.Join(root, "lib", "helper.bt"), `
def multi_pkg(name, version, default = False):
    package(
        name = name,
        version = version,
        kind = "binary",
        license = "BSD-3-Clause",
        purl = "pkg:bomtree/" + name + "@" + version,
        default = default,
        src = source_spec(
            handler = "https_tarball",
            url = "https://example.com/" + name + "-" + version + ".tar.gz",
            hash = "sha256:0123456789abcdef0123456789abcdef",
        ),
        build_cmd = "true",
    )
`)

	writeTestFile(t, filepath.Join(root, "pkgs", "c", "curl", "BUILD.bt"), `
package(
    name = "curl",
    version = "8.24.0",
    kind = "binary",
    license = "MIT",
    purl = "pkg:bomtree/curl@8.24.0",
    homepage = "https://curl.se/",
    src = source_spec(
            handler = "https_tarball",
        url = "https://curl.se/download/curl-8.24.0.tar.xz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
    build_cmd = "true",
)
`)

	writeTestFile(t, filepath.Join(root, "pkgs", "g", "go", "BUILD.bt"), `
load("//lib/helper.bt", "multi_pkg")
multi_pkg("go", "1.23.2")
multi_pkg("go", "1.24.3", default = True)
`)

	writeTestFile(t, filepath.Join(root, "sources", "c", "gmp.bt"), `
package(
    name = "c/gmp",
    version = "6.3.0",
    kind = "source",
    license = "LGPL-3.0-or-later",
    purl = "pkg:gnu/gmp@6.3.0",
    src = source_spec(
            handler = "https_tarball",
        url = "https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
)
`)

	writeTestFile(t, filepath.Join(root, "sources", "go-mod", "example.com", "mod.bt"), `
package(
    name = "go-mod/example.com/mod",
    version = "1.2.3",
    kind = "source",
    license = "Apache-2.0",
    purl = "pkg:golang/example.com/mod@v1.2.3",
    src = source_spec(
            handler = "https_tarball",
        url = "https://proxy.golang.org/example.com/mod/@v/v1.2.3.zip",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
)
`)

	binOnly, err := ListDirPackages(root, ListOptions{IncludeSources: false})
	if err != nil {
		t.Fatalf("ListDirPackages(IncludeSources=false): %v", err)
	}
	if len(binOnly) != 3 {
		t.Fatalf("expected 3 binary packages, got %d: %+v", len(binOnly), binOnly)
	}
	if binOnly[0].Name != "curl" || binOnly[0].Version != "8.24.0" || binOnly[0].Homepage != "https://curl.se/" {
		t.Errorf("unexpected first package: %+v", binOnly[0])
	}
	if binOnly[1].Name != "go" || binOnly[1].Version != "1.23.2" || binOnly[1].Default {
		t.Errorf("unexpected second package: %+v", binOnly[1])
	}
	if binOnly[2].Name != "go" || binOnly[2].Version != "1.24.3" || !binOnly[2].Default {
		t.Errorf("unexpected third package: %+v", binOnly[2])
	}

	allPkgs, err := ListDirPackages(root, ListOptions{IncludeSources: true})
	if err != nil {
		t.Fatalf("ListDirPackages(IncludeSources=true): %v", err)
	}
	if len(allPkgs) != 5 {
		t.Fatalf("expected 5 total packages, got %d: %+v", len(allPkgs), allPkgs)
	}
	if allPkgs[0].Name != "c/gmp" || allPkgs[0].Kind != "source" || allPkgs[0].FilePath != "sources/c/gmp.bt" {
		t.Errorf("unexpected c/gmp entry: %+v", allPkgs[0])
	}
	if allPkgs[4].Name != "go-mod/example.com/mod" || allPkgs[4].PURL != "pkg:golang/example.com/mod@v1.2.3" {
		t.Errorf("unexpected go-mod entry: %+v", allPkgs[4])
	}
}
