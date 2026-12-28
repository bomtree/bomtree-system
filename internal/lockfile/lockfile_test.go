package lockfile

import (
	"path/filepath"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
)

func TestWriteReadAndWhy(t *testing.T) {
	crypto := &eval.Node{
		ID:         "https://example.com/bomtree.git@abc#go-mod/golang.org/x/crypto:0.28.0@any",
		Kind:       "source",
		Package:    "go-mod/golang.org/x/crypto",
		Version:    "0.28.0",
		TargetArch: "any",
		InputHash:  "sha256:1111",
	}
	goNode := &eval.Node{
		ID:         "https://example.com/bomtree.git@abc#go:1.23.2@x86_64",
		Kind:       "binary",
		Package:    "go",
		Version:    "1.23.2",
		TargetArch: "x86_64",
		InputHash:  "sha256:2222",
	}
	caddy := &eval.Node{
		ID:         "https://example.com/bomtree.git@abc#caddy:2.8.4@x86_64",
		Kind:       "binary",
		Package:    "caddy",
		Version:    "2.8.4",
		TargetArch: "x86_64",
		BuildDeps:  []string{goNode.ID},
		SourceDeps: []string{crypto.ID},
		InputHash:  "sha256:3333",
	}

	g := &eval.Graph{
		Roots: []string{caddy.ID},
		Nodes: map[string]*eval.Node{
			crypto.ID: crypto,
			goNode.ID: goNode,
			caddy.ID:  caddy,
		},
		Repos: map[string]repo.ResolvedRepo{
			"https://example.com/bomtree.git@abcdef": {
				Alias:        "bomtree",
				URL:          "https://example.com/bomtree.git",
				Rev:          "v0.1.0",
				CommitPrefix: "abcdef0",
				CommitSHA:    "abcdef0123456789abcdef0123456789abcdef01",
			},
		},
	}

	lf := FromGraph(nil, nil, map[string][]string{"dev": {caddy.ID}}, nil, g)
	path := filepath.Join(t.TempDir(), "bomtree.lock")
	if err := Write(path, lf); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if got.Version != CurrentVersion || len(got.Packages) != 3 {
		t.Fatalf("unexpected lockfile: %+v", got)
	}

	edges := Why(got, "go-mod/golang.org/x/crypto:0.28.0")
	if len(edges) != 1 || edges[0].FromPackage != "caddy" || edges[0].Kind != "source" {
		t.Fatalf("unexpected Why edges for crypto: %+v", edges)
	}
	edgesBuild := Why(got, "go")
	if len(edgesBuild) != 1 || edgesBuild[0].FromPackage != "caddy" || edgesBuild[0].Kind != "build" {
		t.Fatalf("unexpected Why edges for go: %+v", edgesBuild)
	}
	edgesPrefixed := Why(got, "bomtree#go")
	if len(edgesPrefixed) != 1 || edgesPrefixed[0].FromPackage != "caddy" || edgesPrefixed[0].Kind != "build" {
		t.Fatalf("unexpected Why edges for bomtree#go: %+v", edgesPrefixed)
	}
	edgesPrefixedVer := Why(got, "bomtree#go-mod/golang.org/x/crypto:0.28.0")
	if len(edgesPrefixedVer) != 1 || edgesPrefixedVer[0].FromPackage != "caddy" || edgesPrefixedVer[0].Kind != "source" {
		t.Fatalf("unexpected Why edges for bomtree#crypto:0.28.0: %+v", edgesPrefixedVer)
	}
	if miss := Why(got, "go-mod/golang.org/x/crypto:9.9.9"); len(miss) != 0 {
		t.Fatalf("expected no edges for missing version, got %+v", miss)
	}
}
