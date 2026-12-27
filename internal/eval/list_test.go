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
    maintainer = "Alice <alice@example.com>",
    description = "Command line tool and library for transferring data with URLs",
    aliases = {"8": "8.24.0"},
    outputs = ["out", "dev", "doc"],
    patches = [patch("cve-2026-1234.patch", fixes = ["CVE-2026-1234", "CVE-2026-1235"]), "openssl4-compat.patch"],
    features = {
        "http3": feature(default = False, doc = "HTTP/3 support"),
        "brotli": feature(default = True, doc = "Brotli compression"),
    },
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
	c := binOnly[0]
	if c.Name != "curl" || c.Version != "8.24.0" || c.Homepage != "https://curl.se/" || c.Maintainer != "Alice <alice@example.com>" || c.Description != "Command line tool and library for transferring data with URLs" {
		t.Errorf("unexpected first package: %+v", c)
	}
	if c.Source == nil || c.Source.Handler != "https_tarball" ||
		c.Source.URL != "https://curl.se/download/curl-8.24.0.tar.xz" ||
		c.Source.Hash != "sha256:0123456789abcdef0123456789abcdef" {
		t.Errorf("unexpected curl source: %+v", c.Source)
	}
	if len(c.Aliases) != 1 || c.Aliases["8"] != "8.24.0" {
		t.Errorf("unexpected curl aliases: %+v", c.Aliases)
	}
	if len(c.Outputs) != 3 || c.Outputs[0] != "out" || c.Outputs[1] != "dev" || c.Outputs[2] != "doc" {
		t.Errorf("unexpected curl outputs: %+v", c.Outputs)
	}
	if len(c.Patches) != 2 || c.Patches[0] != "cve-2026-1234.patch" || c.Patches[1] != "openssl4-compat.patch" {
		t.Errorf("unexpected curl patches: %+v", c.Patches)
	}
	if len(c.PatchedCVEs) != 2 || c.PatchedCVEs[0] != "CVE-2026-1234" || c.PatchedCVEs[1] != "CVE-2026-1235" {
		t.Errorf("unexpected curl patched_cves: %+v", c.PatchedCVEs)
	}
	if len(c.Features) != 2 || c.Features[0] != "brotli" || c.Features[1] != "http3" {
		t.Errorf("unexpected curl features (expected sorted): %+v", c.Features)
	}
	if binOnly[1].Name != "go" || binOnly[1].Version != "1.23.2" || binOnly[1].Default || len(binOnly[1].Patches) != 0 || len(binOnly[1].PatchedCVEs) != 0 {
		t.Errorf("unexpected second package: %+v", binOnly[1])
	}
	if binOnly[2].Name != "go" || binOnly[2].Version != "1.24.3" || !binOnly[2].Default || len(binOnly[2].Patches) != 0 || len(binOnly[2].PatchedCVEs) != 0 {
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

func TestIgnoredCVEsValidation(t *testing.T) {
	validRoot := t.TempDir()
	writeTestFile(t, filepath.Join(validRoot, "pkgs", "l", "lighttpd", "BUILD.bt"), `
package(
    name = "lighttpd",
    version = "1.4.85",
    kind = "binary",
    license = "BSD-3-Clause",
    ignored_cves = {
        "cve-2026-152877": "  mod_webdav_lock() is disabled at build time  ",
    },
    src = source_spec(
        handler = "https_tarball",
        url = "https://download.lighttpd.net/lighttpd/releases-1.4.x/lighttpd-1.4.85.tar.xz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
    build_cmd = "true",
)
`)
	pkgs, err := ListDirPackages(validRoot, ListOptions{})
	if err != nil {
		t.Fatalf("expected valid ignored_cves to succeed: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("expected 1 package, got %d", len(pkgs))
	}
	got := pkgs[0].IgnoredCVEs["CVE-2026-152877"]
	if got != "mod_webdav_lock() is disabled at build time" {
		t.Fatalf("unexpected ignored_cves entry: %+v", pkgs[0].IgnoredCVEs)
	}

	// Invalid CVE ID should fail.
	badIDRoot := t.TempDir()
	writeTestFile(t, filepath.Join(badIDRoot, "pkgs", "l", "lighttpd", "BUILD.bt"), `
package(
    name = "lighttpd",
    version = "1.4.85",
    kind = "binary",
    license = "BSD-3-Clause",
    ignored_cves = {
        "NOT-A-CVE": "some reason",
    },
    src = source_spec(
        handler = "https_tarball",
        url = "https://download.lighttpd.net/lighttpd/releases-1.4.x/lighttpd-1.4.85.tar.xz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
    build_cmd = "true",
)
`)
	if _, err := ListDirPackages(badIDRoot, ListOptions{}); err == nil {
		t.Fatalf("expected invalid CVE ID key to fail")
	}

	// Empty justification should fail.
	emptyReasonRoot := t.TempDir()
	writeTestFile(t, filepath.Join(emptyReasonRoot, "pkgs", "l", "lighttpd", "BUILD.bt"), `
package(
    name = "lighttpd",
    version = "1.4.85",
    kind = "binary",
    license = "BSD-3-Clause",
    ignored_cves = {
        "CVE-2026-152877": "   ",
    },
    src = source_spec(
        handler = "https_tarball",
        url = "https://download.lighttpd.net/lighttpd/releases-1.4.x/lighttpd-1.4.85.tar.xz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
    build_cmd = "true",
)
`)
	if _, err := ListDirPackages(emptyReasonRoot, ListOptions{}); err == nil {
		t.Fatalf("expected empty ignored_cves justification to fail")
	}
}
