package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/store"
)

func evalLocalCaddy(t *testing.T) *eval.Graph {
	t.Helper()
	pkgsDir := os.Getenv("BOMTREE_PACKAGES_DIR")
	if pkgsDir == "" {
		var err error
		pkgsDir, err = filepath.Abs(filepath.Join("..", "..", "..", "bomtree"))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(pkgsDir); err != nil {
		t.Skipf("bomtree packages repo not found at %s (set BOMTREE_PACKAGES_DIR): %v", pkgsDir, err)
	}
	ctx := context.Background()
	mgr := repo.NewManager(t.TempDir(), map[string]string{
		"bomtree": "file://" + filepath.ToSlash(pkgsDir),
	})
	host, _ := eval.ParseArch("x86_64")
	ev := eval.NewEvaluator(mgr, host, host, nil, nil)
	g, err := ev.EvalRefs(ctx, []string{"bomtree@main#caddy"})
	if err != nil {
		t.Fatalf("EvalRefs caddy: %v", err)
	}
	return g
}

func findNodePURL(t *testing.T, g *eval.Graph, pkgName string) string {
	t.Helper()
	for _, n := range g.Nodes {
		if n.Package == pkgName {
			if n.PURL == "" {
				t.Fatalf("node %s has empty PURL", pkgName)
			}
			return n.PURL
		}
	}
	t.Fatalf("node %s not found in evaluated graph", pkgName)
	return ""
}

func TestExportSPDX3AndDeterminism(t *testing.T) {
	g := evalLocalCaddy(t)
	st := store.New(t.TempDir())

	b1, err := ExportSPDX3(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportSPDX3 1: %v", err)
	}
	b2, err := ExportSPDX3(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportSPDX3 2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("SPDX 3.0 export is not byte-for-byte deterministic")
	}

	var doc struct {
		Context string           `json:"@context"`
		Graph   []map[string]any `json:"@graph"`
	}
	if err := json.Unmarshal(b1, &doc); err != nil {
		t.Fatalf("invalid SPDX JSON: %v", err)
	}
	if doc.Context != "https://spdx.org/rdf/3.0.1/spdx-context.jsonld" {
		t.Fatalf("unexpected @context: %q", doc.Context)
	}

	cryptoPURL := findNodePURL(t, g, "go-mod/golang.org/x/crypto")
	quicPURL := findNodePURL(t, g, "go-mod/github.com/quic-go/quic-go")

	raw := string(b1)
	for _, want := range []string{
		`"type": "software_Package"`,
		`"software_packageUrl": "` + cryptoPURL + `"`,
		`"software_packageUrl": "` + quicPURL + `"`,
		`"software_declaredLicense": "Apache-2.0"`,
		`"relationshipType": "staticallyLinks"`,
		`"relationshipType": "buildTool"`,
		`"relationshipType": "dependsOn"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("SPDX 3.0 missing %s", want)
		}
	}
}

func TestExportCycloneDXAndDeterminism(t *testing.T) {
	g := evalLocalCaddy(t)
	st := store.New(t.TempDir())

	b1, err := ExportCycloneDX(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportCycloneDX 1: %v", err)
	}
	b2, err := ExportCycloneDX(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportCycloneDX 2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("CycloneDX export is not byte-for-byte deterministic")
	}

	var doc struct {
		BOMFormat    string           `json:"bomFormat"`
		SpecVersion  string           `json:"specVersion"`
		Components   []map[string]any `json:"components"`
		Dependencies []map[string]any `json:"dependencies"`
	}
	if err := json.Unmarshal(b1, &doc); err != nil {
		t.Fatalf("invalid CycloneDX JSON: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Fatalf("unexpected format/spec: %s %s", doc.BOMFormat, doc.SpecVersion)
	}
	if len(doc.Components) != len(g.Nodes) || len(doc.Dependencies) != len(g.Nodes) {
		t.Fatalf("expected %d components/deps, got %d/%d", len(g.Nodes), len(doc.Components), len(doc.Dependencies))
	}
	cryptoPURL := findNodePURL(t, g, "go-mod/golang.org/x/crypto")
	raw := string(b1)
	for _, want := range []string{
		`"purl": "` + cryptoPURL + `"`,
		`"expression": "BSD-3-Clause"`,
		`"name": "bomtree:input_hash"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("CycloneDX missing %s", want)
		}
	}
}

func TestExportHomepageInSBOM(t *testing.T) {
	nodeID := "https://github.com/bomtree/bomtree.git@abc1234#curl:8.24.0@linux-x86_64"
	g := &eval.Graph{
		Roots: []string{nodeID},
		Nodes: map[string]*eval.Node{
			nodeID: {
				ID:          nodeID,
				Kind:        "binary",
				RepoURL:     "https://github.com/bomtree/bomtree.git",
				CommitSHA:   "abc1234",
				Package:     "curl",
				Version:     "8.24.0",
				License:     "curl",
				PURL:        "pkg:bomtree/curl@8.24.0",
				Homepage:    "https://curl.se/",
				Description: "Command line tool and library for transferring data with URLs",
				HostOS:      "linux",
				HostArch:    "x86_64",
				TargetOS:    "linux",
				TargetArch:  "x86_64",
				Source: eval.SourceSpec{
					Handler: "https_tarball",
					URL:     "https://curl.se/download/curl-8.24.0.tar.xz",
					Hash:    "sha256:0000000000000000",
				},
				InputHash: "sha256:" + strings.Repeat("a", 64),
			},
		},
	}
	st := store.New(t.TempDir())

	spdxBytes, err := ExportSPDX3(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportSPDX3: %v", err)
	}
	for _, want := range []string{
		`"software_homePage": "https://curl.se/"`,
		`"summary": "Command line tool and library for transferring data with URLs"`,
	} {
		if !strings.Contains(string(spdxBytes), want) {
			t.Fatalf("SPDX 3.0 missing %s:\n%s", want, string(spdxBytes))
		}
	}

	cdxBytes, err := ExportCycloneDX(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportCycloneDX: %v", err)
	}
	cdxRaw := string(cdxBytes)
	for _, want := range []string{
		`"description": "Command line tool and library for transferring data with URLs"`,
		`"type": "distribution"`,
		`"type": "website"`,
		`"url": "https://curl.se/"`,
	} {
		if !strings.Contains(cdxRaw, want) {
			t.Fatalf("CycloneDX missing %s:\n%s", want, cdxRaw)
		}
	}
}

func TestSBOMExtraSources(t *testing.T) {
	g := &eval.Graph{
		Roots: []string{"go-id"},
		Nodes: map[string]*eval.Node{
			"go-id": {
				ID:         "go-id",
				Kind:       "binary",
				RepoURL:    "https://github.com/bomtree/bomtree.git",
				CommitSHA:  "abc1234",
				Package:    "go",
				Version:    "1.27.5",
				License:    "BSD-3-Clause",
				PURL:       "pkg:bomtree/go@1.27.5",
				Homepage:   "https://go.dev/",
				HostOS:     "linux",
				HostArch:   "x86_64",
				TargetOS:   "linux",
				TargetArch: "x86_64",
				Source: eval.SourceSpec{
					Handler: "https_tarball",
					URL:     "https://go.dev/dl/go1.27.5.src.tar.gz",
					Hash:    "sha256:1111111111111111",
				},
				ExtraSources: map[string]eval.SourceSpec{
					"bootstrap": {
						Handler: "https_tarball",
						URL:     "https://go.dev/dl/go1.24.6.linux-amd64.tar.gz",
						Hash:    "sha256:2222222222222222",
					},
				},
				InputHash: "sha256:" + strings.Repeat("b", 64),
			},
		},
	}
	st := store.New(t.TempDir())

	spdxBytes, err := ExportSPDX3(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportSPDX3: %v", err)
	}
	spdxRaw := string(spdxBytes)
	for _, want := range []string{
		`"hashValue": "2222222222222222"`,
		`"comment": "extra_source:bootstrap"`,
	} {
		if !strings.Contains(spdxRaw, want) {
			t.Fatalf("SPDX 3.0 missing %s:\n%s", want, spdxRaw)
		}
	}
	if strings.Contains(spdxRaw, "staticallyLinks") {
		t.Fatalf("SPDX 3.0 must not emit staticallyLinks for extra_srcs:\n%s", spdxRaw)
	}

	cdxBytes, err := ExportCycloneDX(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportCycloneDX: %v", err)
	}
	cdxRaw := string(cdxBytes)
	for _, want := range []string{
		`"name": "bomtree:extra_source:bootstrap"`,
		`"value": "sha256:2222222222222222"`,
		`"url": "https://go.dev/dl/go1.24.6.linux-amd64.tar.gz"`,
		`"comment": "extra_source:bootstrap"`,
	} {
		if !strings.Contains(cdxRaw, want) {
			t.Fatalf("CycloneDX missing %s:\n%s", want, cdxRaw)
		}
	}
}

func TestSBOMPatches(t *testing.T) {
	patchHash := "sha256:" + strings.Repeat("c", 64)
	compatHash := "sha256:" + strings.Repeat("e", 64)
	g := &eval.Graph{
		Roots: []string{"openssl-id"},
		Nodes: map[string]*eval.Node{
			"openssl-id": {
				ID:         "openssl-id",
				Kind:       "binary",
				RepoURL:    "https://github.com/bomtree/bomtree.git",
				CommitSHA:  "abc1234",
				Package:    "openssl",
				Version:    "3.5.0",
				License:    "Apache-2.0",
				PURL:       "pkg:bomtree/openssl@3.5.0",
				HostOS:     "linux",
				HostArch:   "x86_64",
				TargetOS:   "linux",
				TargetArch: "x86_64",
				Source: eval.SourceSpec{
					Handler: "https_tarball",
					URL:     "https://example.invalid/openssl-3.5.0.tar.gz",
					Hash:    "sha256:" + strings.Repeat("1", 64),
				},
				Patches: []eval.PatchSpec{
					{
						Name:   "cve-2026-1234.patch",
						Path:   "pkgs/o/openssl/cve-2026-1234.patch",
						SHA256: patchHash,
						Fixes:  []string{"CVE-2026-1234", "CVE-2026-1235"},
					},
					{
						Name:   "compat.patch",
						Path:   "pkgs/o/openssl/compat.patch",
						SHA256: compatHash,
					},
				},
				InputHash: "sha256:" + strings.Repeat("d", 64),
			},
		},
	}
	st := store.New(t.TempDir())

	spdxBytes, err := ExportSPDX3(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportSPDX3: %v", err)
	}
	spdxRaw := string(spdxBytes)
	for _, want := range []string{
		`"hashValue": "` + strings.Repeat("c", 64) + `"`,
		`"comment": "bomtree:patch:cve-2026-1234.patch (fixes: CVE-2026-1234, CVE-2026-1235)"`,
		`"hashValue": "` + strings.Repeat("e", 64) + `"`,
		`"comment": "bomtree:patch:compat.patch"`,
	} {
		if !strings.Contains(spdxRaw, want) {
			t.Fatalf("SPDX 3.0 missing %s:\n%s", want, spdxRaw)
		}
	}

	cdxBytes, err := ExportCycloneDX(g, st, Options{})
	if err != nil {
		t.Fatalf("ExportCycloneDX: %v", err)
	}
	cdxRaw := string(cdxBytes)
	for _, want := range []string{
		`"name": "bomtree:patch:cve-2026-1234.patch"`,
		`"value": "` + patchHash + `"`,
		`"name": "bomtree:patch_fixes:cve-2026-1234.patch"`,
		`"value": "CVE-2026-1234,CVE-2026-1235"`,
		`"name": "bomtree:patch:compat.patch"`,
		`"value": "` + compatHash + `"`,
	} {
		if !strings.Contains(cdxRaw, want) {
			t.Fatalf("CycloneDX missing %s:\n%s", want, cdxRaw)
		}
	}
	if strings.Contains(cdxRaw, "bomtree:patch_fixes:compat.patch") {
		t.Fatalf("CycloneDX must not emit bomtree:patch_fixes for compat.patch:\n%s", cdxRaw)
	}
}

