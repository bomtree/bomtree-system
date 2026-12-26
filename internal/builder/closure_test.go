package builder

import (
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestCollectRuntimeClosure(t *testing.T) {
	st := store.New(t.TempDir())
	if err := st.EnsureDirs(); err != nil {
		t.Fatal(err)
	}

	writeManifest := func(pkg, ver, split string, filePath string) string {
		t.Helper()
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       pkg,
			Version:       ver,
			Output:        split,
			Entries: []store.Entry{
				{Path: filePath, Type: "reg", Mode: 0o644, Size: 1, SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			},
		}
		if _, err := st.WritePkgManifest(m); err != nil {
			t.Fatal(err)
		}
		return m.OutputHash
	}

	appOut := writeManifest("app", "1.0", "out", "usr/bin/app")
	libOut := writeManifest("libfoo", "2.0", "out", "usr/lib/libfoo.so.2")
	libDev := writeManifest("libfoo", "2.0", "dev", "usr/include/foo.h")
	gccOut := writeManifest("gcc", "14.2", "out", "usr/bin/gcc")

	g := &eval.Graph{
		Roots: []string{"app"},
		Nodes: map[string]*eval.Node{
			"src":    {ID: "src", Kind: "source", Package: "app-src", Version: "1.0"},
			"gcc":    {ID: "gcc", Kind: "binary", Package: "gcc", Version: "14.2"},
			"libfoo": {ID: "libfoo", Kind: "binary", Package: "libfoo", Version: "2.0"},
			"app": {
				ID:          "app",
				Kind:        "binary",
				Package:     "app",
				Version:     "1.0",
				BuildDeps:   []string{"gcc"},
				RuntimeDeps: []string{"libfoo"},
				SourceDeps:  []string{"src"},
			},
		},
	}

	bres := &BuildResult{
		Order: []string{"src", "gcc", "libfoo", "app"},
		Nodes: map[string]*NodeResult{
			"src":    {NodeID: "src", Kind: "source", Status: StatusFetched, Outputs: map[string]string{"src": "sha256:src"}},
			"gcc":    {NodeID: "gcc", Kind: "binary", Package: "gcc", Version: "14.2", Status: StatusBuilt, Outputs: map[string]string{"out": gccOut}},
			"libfoo": {NodeID: "libfoo", Kind: "binary", Package: "libfoo", Version: "2.0", Status: StatusBuilt, Outputs: map[string]string{"out": libOut, "dev": libDev}},
			"app":    {NodeID: "app", Kind: "binary", Package: "app", Version: "1.0", Status: StatusBuilt, Outputs: map[string]string{"out": appOut}},
		},
	}

	// Default: only runtime_deps + out split (excludes gcc build_dep, src source_dep, and dev split).
	rc, err := CollectRuntimeClosure(g, bres, st, RuntimeClosureOptions{})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure default error: %v", err)
	}
	if len(rc.Manifests) != 2 {
		t.Fatalf("expected 2 manifests (libfoo out + app out), got %d", len(rc.Manifests))
	}
	if len(rc.Packages) != 2 || rc.Packages[0] != "app:1.0" || rc.Packages[1] != "libfoo:2.0" {
		t.Fatalf("unexpected Packages: %v", rc.Packages)
	}
	for _, m := range rc.Manifests {
		if m.Package == "gcc" || m.Output == "dev" {
			t.Fatalf("unexpected manifest in default runtime closure: %+v", m)
		}
	}

	// With out,dev splits: includes libfoo dev split too.
	rcDev, err := CollectRuntimeClosure(g, bres, st, RuntimeClosureOptions{Outputs: []string{"out", "dev"}})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure out,dev error: %v", err)
	}
	if len(rcDev.Manifests) != 3 {
		t.Fatalf("expected 3 manifests with out,dev, got %d", len(rcDev.Manifests))
	}

	// Host-provided runtime dep must fail unless AllowIncompleteClosure is true.
	bresHost := &BuildResult{
		Order: bres.Order,
		Nodes: map[string]*NodeResult{
			"src":    bres.Nodes["src"],
			"gcc":    bres.Nodes["gcc"],
			"libfoo": {NodeID: "libfoo", Kind: "binary", Package: "libfoo", Version: "2.0", Status: StatusHostProvided, Outputs: map[string]string{}},
			"app":    bres.Nodes["app"],
		},
	}
	if _, err := CollectRuntimeClosure(g, bresHost, st, RuntimeClosureOptions{}); err == nil || !strings.Contains(err.Error(), "host /usr") {
		t.Fatalf("expected host_provided error, got %v", err)
	}
	rcInc, err := CollectRuntimeClosure(g, bresHost, st, RuntimeClosureOptions{AllowIncompleteClosure: true})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure with AllowIncompleteClosure failed: %v", err)
	}
	if len(rcInc.Manifests) != 1 || rcInc.Manifests[0].Package != "app" {
		t.Fatalf("expected only app manifest when incomplete allowed, got %+v", rcInc.Manifests)
	}
}
