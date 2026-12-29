//go:build linux

package builder

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/sbom"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestMetaPackageBuildClosureMergeAndSBOM(t *testing.T) {
	ctx := context.Background()
	st := store.New(t.TempDir())
	if err := st.EnsureDirs(); err != nil {
		t.Fatal(err)
	}

	// Build a meta package with build_cmd + test_cmd (emitting a wayland session and factory config),
	// and a pure meta package with no build_cmd that depends on it.
	g := &eval.Graph{
		Roots: []string{"pure-bundle"},
		Nodes: map[string]*eval.Node{
			"desktop-labwc": {
				ID:          "desktop-labwc",
				Kind:        "meta",
				RepoURL:     "file:///test",
				CommitSHA:   "0123456789abcdef0123456789abcdef01234567",
				Package:     "desktop-labwc",
				Version:     "1.0.0",
				License:     "MIT",
				Description: "Labwc Wayland session meta-package",
				HostOS:      "linux",
				HostArch:    "x86_64",
				TargetOS:    "linux",
				TargetArch:  "x86_64",
				Outputs:     []string{"out"},
				BuildCmd: `
mkdir -p "$OUT/out/usr/share/wayland-sessions" "$OUT/out/usr/share/factory/etc/labwc"
cat > "$OUT/out/usr/share/wayland-sessions/labwc.desktop" <<'EOF'
[Desktop Entry]
Name=Labwc
Exec=labwc
EOF
cat > "$OUT/out/usr/share/factory/etc/labwc/rc.xml" <<'EOF'
<labwc_config/>
EOF
`,
				TestCmd:   `test -f /usr/share/wayland-sessions/labwc.desktop && test -f /usr/share/factory/etc/labwc/rc.xml`,
				InputHash: "sha256:" + strings.Repeat("a", 64),
			},
			"pure-bundle": {
				ID:          "pure-bundle",
				Kind:        "meta",
				RepoURL:     "file:///test",
				CommitSHA:   "0123456789abcdef0123456789abcdef01234567",
				Package:     "pure-bundle",
				Version:     "1.0.0",
				License:     "MIT",
				HostOS:      "linux",
				HostArch:    "x86_64",
				TargetOS:    "linux",
				TargetArch:  "x86_64",
				Outputs:     []string{"out"},
				RuntimeDeps: []string{"desktop-labwc"},
				InputHash:   "sha256:" + strings.Repeat("b", 64),
			},
		},
	}

	b := New(st, Options{AllowHostUsr: true})
	bres, err := b.BuildGraph(ctx, g)
	if err != nil {
		t.Fatalf("BuildGraph(meta): %v", err)
	}
	if bres.Nodes["desktop-labwc"].Status != StatusBuilt || bres.Nodes["pure-bundle"].Status != StatusBuilt {
		t.Fatalf("expected both meta nodes built, got %+v %+v", bres.Nodes["desktop-labwc"], bres.Nodes["pure-bundle"])
	}

	// Rebuilding should hit the local realisation cache.
	bres2, err := b.BuildGraph(ctx, g)
	if err != nil {
		t.Fatalf("rebuild BuildGraph(meta): %v", err)
	}
	if bres2.Nodes["desktop-labwc"].Status != StatusCacheHit || bres2.Nodes["pure-bundle"].Status != StatusCacheHit {
		t.Fatalf("expected cache hits on rebuild, got %s, %s", bres2.Nodes["desktop-labwc"].Status, bres2.Nodes["pure-bundle"].Status)
	}

	rc, err := CollectRuntimeClosure(g, bres, st, RuntimeClosureOptions{Outputs: []string{"out"}})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure: %v", err)
	}
	if len(rc.Manifests) != 2 {
		t.Fatalf("expected 2 manifests in closure, got %d", len(rc.Manifests))
	}
	tree, err := composefs.MergeManifests(rc.Manifests)
	if err != nil {
		t.Fatalf("MergeManifests: %v", err)
	}
	foundSession := false
	foundFactory := false
	for _, e := range tree.Entries {
		if e.Path == "usr/share/wayland-sessions/labwc.desktop" {
			foundSession = true
		}
		if e.Path == "usr/share/factory/etc/labwc/rc.xml" {
			foundFactory = true
		}
	}
	if !foundSession || !foundFactory {
		t.Fatalf("missing expected meta outputs in merged tree: session=%v factory=%v", foundSession, foundFactory)
	}

	// Verify SPDX and CycloneDX SBOMs emit cleanly with meta nodes.
	spdxJSON, err := sbom.ExportSPDX3(g, st, sbom.Options{})
	if err != nil || !strings.Contains(string(spdxJSON), "desktop-labwc") {
		t.Fatalf("ExportSPDX3 failed: err=%v len=%d", err, len(spdxJSON))
	}
	cdxJSON, err := sbom.ExportCycloneDX(g, st, sbom.Options{})
	if err != nil || !strings.Contains(string(cdxJSON), `"name": "bomtree:kind"`) || !strings.Contains(string(cdxJSON), `"value": "meta"`) {
		t.Fatalf("ExportCycloneDX failed: err=%v body=%s", err, string(cdxJSON))
	}
	_ = os.Stderr
}
