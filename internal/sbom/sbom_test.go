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

	raw := string(b1)
	for _, want := range []string{
		`"type": "software_Package"`,
		`"software_packageUrl": "pkg:golang/golang.org/x/crypto@v0.28.0"`,
		`"software_packageUrl": "pkg:golang/github.com/quic-go/quic-go@v0.47.0"`,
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
	raw := string(b1)
	for _, want := range []string{
		`"purl": "pkg:golang/golang.org/x/crypto@v0.28.0"`,
		`"expression": "BSD-3-Clause"`,
		`"name": "bomtree:input_hash"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("CycloneDX missing %s", want)
		}
	}
}
