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

func TestCollectRuntimeClosureOutputDeps(t *testing.T) {
	st := store.New(t.TempDir())
	if err := st.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	writeManifest := func(pkg, ver, split, filePath string) string {
		t.Helper()
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       pkg,
			Version:       ver,
			Output:        split,
			Entries: []store.Entry{
				{Path: filePath, Type: "reg", Mode: 0o644, Size: 1, SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			},
		}
		if _, err := st.WritePkgManifest(m); err != nil {
			t.Fatal(err)
		}
		return m.OutputHash
	}

	extraOut := writeManifest("extra", "1.0", "out", "usr/bin/extra")
	sysLibs := writeManifest("systemd", "263", "libs", "usr/lib/libudev.so.1")
	sysOut := writeManifest("systemd", "263", "out", "usr/lib/systemd/systemd")
	mesaOut := writeManifest("mesa", "26.3", "out", "usr/lib/libEGL.so.1")

	nodes := map[string]*eval.Node{
		"extra": {ID: "extra", Kind: "binary", Package: "extra", Version: "1.0"},
		"systemd": {
			ID:      "systemd",
			Kind:    "binary",
			Package: "systemd",
			Version: "263",
			Outputs: []string{"out", "libs", "dev"},
			OutputDeps: map[string][]eval.DepRef{
				"libs": {},
				"out": {
					{NodeID: "", Output: "libs"},
					{NodeID: "extra", Output: "out"},
				},
			},
		},
		"mesa": {
			ID:                "mesa",
			Kind:              "binary",
			Package:           "mesa",
			Version:           "26.3",
			RuntimeDeps:       []string{"systemd"},
			RuntimeDepOutputs: map[string][]string{"systemd": {"libs"}},
		},
	}
	bres := &BuildResult{
		Order: []string{"extra", "systemd", "mesa"},
		Nodes: map[string]*NodeResult{
			"extra":   {NodeID: "extra", Kind: "binary", Package: "extra", Version: "1.0", Status: StatusBuilt, Outputs: map[string]string{"out": extraOut}},
			"systemd": {NodeID: "systemd", Kind: "binary", Package: "systemd", Version: "263", Status: StatusBuilt, Outputs: map[string]string{"out": sysOut, "libs": sysLibs}},
			"mesa":    {NodeID: "mesa", Kind: "binary", Package: "mesa", Version: "26.3", Status: StatusBuilt, Outputs: map[string]string{"out": mesaOut}},
		},
	}

	// mesa depends on systemd^libs -> must get systemd:libs + mesa:out ONLY (no systemd:out, no extra:out).
	rcMesa, err := CollectRuntimeClosure(&eval.Graph{Roots: []string{"mesa"}, Nodes: nodes}, bres, st, RuntimeClosureOptions{})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure(mesa): %v", err)
	}
	if len(rcMesa.Manifests) != 2 {
		t.Fatalf("expected 2 manifests for mesa, got %d: %+v", len(rcMesa.Manifests), rcMesa.Manifests)
	}
	for _, m := range rcMesa.Manifests {
		if m.Package == "extra" || (m.Package == "systemd" && m.Output != "libs") {
			t.Fatalf("unexpected manifest in mesa closure: %s:%s", m.Package, m.Output)
		}
	}

	// systemd (default "out") depends on ^libs + extra:out -> must get extra:out, systemd:out, systemd:libs.
	rcSys, err := CollectRuntimeClosure(&eval.Graph{Roots: []string{"systemd"}, Nodes: nodes}, bres, st, RuntimeClosureOptions{})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure(systemd): %v", err)
	}
	if len(rcSys.Manifests) != 3 {
		t.Fatalf("expected 3 manifests for systemd:out, got %d: %+v", len(rcSys.Manifests), rcSys.Manifests)
	}
	if len(rcSys.NodeIDs) != 2 {
		t.Fatalf("expected deduplicated NodeIDs [extra systemd], got %v", rcSys.NodeIDs)
	}

	// systemd^libs root -> must get ONLY systemd:libs.
	rcLibs, err := CollectRuntimeClosure(&eval.Graph{Roots: []string{"systemd"}, RootOutputs: []string{"libs"}, Nodes: nodes}, bres, st, RuntimeClosureOptions{})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure(systemd^libs): %v", err)
	}
	if len(rcLibs.Manifests) != 1 || rcLibs.Manifests[0].Package != "systemd" || rcLibs.Manifests[0].Output != "libs" {
		t.Fatalf("expected only systemd:libs, got %+v", rcLibs.Manifests)
	}
}
