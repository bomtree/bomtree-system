package lockfile

import (
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
)

func TestAuditAndToGraph(t *testing.T) {
	lf := &Lockfile{
		Version: CurrentVersion,
		Repos: map[string]LockedRepo{
			"bomtree": {Alias: "bomtree", URL: "https://github.com/bomtree/bomtree", CommitSHA: "1111111111111111111111111111111111111111"},
		},
		System: []string{"caddy-id"},
		Shells: map[string][]string{
			"dev": {"cli-id"},
		},
		Packages: map[string]*eval.Node{
			"crypto-id": {
				ID:      "crypto-id",
				Kind:    "source",
				Package: "go-mod/golang.org/x/crypto",
				Version: "0.28.0",
			},
			"caddy-id": {
				ID:         "caddy-id",
				Kind:       "binary",
				Package:    "caddy",
				Version:    "2.8.4",
				SourceDeps: []string{"crypto-id"},
			},
			"cli-id": {
				ID:          "cli-id",
				Kind:        "binary",
				Package:     "acme-cli",
				Version:     "1.0.0",
				RuntimeDeps: []string{"caddy-id"},
			},
		},
	}

	g := ToGraph(lf)
	if len(g.Roots) != 1 || g.Roots[0] != "caddy-id" || len(g.Nodes) != 3 {
		t.Fatalf("unexpected graph from lockfile: %+v", g)
	}

	findings := Audit(lf, []Advisory{
		{
			ID:               "CVE-2026-0001",
			Package:          "go-mod/golang.org/x/crypto",
			Severity:         "HIGH",
			Summary:          "Test advisory",
			AffectedVersions: []string{"0.28.0"},
		},
		{
			ID:               "CVE-2026-0002",
			Package:          "go-mod/golang.org/x/crypto",
			AffectedVersions: []string{"0.99.0"}, // not present
		},
	})
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.AdvisoryID != "CVE-2026-0001" || len(f.DirectDependents) != 1 || len(f.AffectedRoots) != 2 {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.AffectedRoots[0] != "acme-cli:1.0.0" || f.AffectedRoots[1] != "caddy:2.8.4" {
		t.Fatalf("unexpected affected roots: %v", f.AffectedRoots)
	}

	qf := AuditQueries(lf, []string{"bomtree#go-mod/golang.org/x/crypto:0.28.0"})
	if len(qf) != 1 || qf[0].TargetPackage != "go-mod/golang.org/x/crypto" {
		t.Fatalf("unexpected query findings: %+v", qf)
	}
}
