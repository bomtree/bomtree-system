package builder

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestComputeRequiredSplits(t *testing.T) {
	g := &eval.Graph{
		Roots: []string{"app"},
		Nodes: map[string]*eval.Node{
			"app":   {ID: "app", Kind: "binary", RuntimeDeps: []string{"lib"}, BuildDeps: []string{"cc"}},
			"lib":   {ID: "lib", Kind: "binary"},
			"cc":    {ID: "cc", Kind: "binary", RuntimeDeps: []string{"libcc"}},
			"libcc": {ID: "libcc", Kind: "binary"},
		},
	}

	got := computeRequiredSplits(g, nil)
	want := map[string][]string{
		"app":   {"out"},
		"lib":   {"out"},
		"cc":    {"dev", "out"},
		"libcc": {"dev", "out"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("computeRequiredSplits = %v, want %v", got, want)
	}

	// If app also has lib as a build dep, lib must get both dev and out.
	g.Nodes["app"].BuildDeps = append(g.Nodes["app"].BuildDeps, "lib")
	got2 := computeRequiredSplits(g, []string{"out", "doc"})
	want2 := map[string][]string{
		"app":   {"doc", "out"},
		"lib":   {"dev", "doc", "out"},
		"cc":    {"dev", "out"},
		"libcc": {"dev", "out"},
	}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("computeRequiredSplits(union) = %v, want %v", got2, want2)
	}
}

func TestBuildGraphPullsOnlyRequiredSplits(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &cache.TrustPolicy{
		Keys:   map[string]*store.Verifier{"b1": pub},
		Quorum: 1,
	}

	remoteClient, err := cache.NewClient("file://" + t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	seedNode := func(st *store.Store, id, pkg, ver string, inputHash string, splits []string) map[string]string {
		outs := make(map[string]string, len(splits))
		for _, s := range splits {
			digest, size, err := st.PutBlob(bytes.NewReader([]byte(pkg + "-" + s)))
			if err != nil {
				t.Fatal(err)
			}
			m := &store.Manifest{
				FormatVersion: store.FormatVersion,
				Kind:          "binary",
				Package:       pkg,
				Version:       ver,
				Output:        s,
				TargetArch:    "x86_64",
				Entries: []store.Entry{
					{Path: "usr/share/" + pkg + "-" + s, Type: "reg", Mode: 0o644, Size: size, SHA256: digest},
				},
			}
			h, err := m.ComputeOutputHash()
			if err != nil {
				t.Fatal(err)
			}
			m.OutputHash = h
			if _, err := st.WritePkgManifest(m); err != nil {
				t.Fatal(err)
			}
			outs[s] = h
		}
		r := &store.Realisation{
			FormatVersion:      store.FormatVersion,
			InputHash:          inputHash,
			EffectiveInputHash: inputHash,
			Package:            pkg,
			Version:            ver,
			TargetArch:         "x86_64",
			Outputs:            outs,
		}
		if err := st.WriteRealisation(inputHash, r); err != nil {
			t.Fatal(err)
		}
		if _, err := remoteClient.PushRealisation(ctx, st, inputHash, priv, "ci", "b1"); err != nil {
			t.Fatalf("PushRealisation(%s): %v", id, err)
		}
		return outs
	}

	stSeed := store.New(t.TempDir())
	ccHash := "sha256:" + strings.Repeat("1", 64)
	appHash := "sha256:" + strings.Repeat("2", 64)
	allSplits := []string{"out", "dev", "doc", "debug"}
	ccOuts := seedNode(stSeed, "cc", "cc", "1.0", ccHash, allSplits)
	appOuts := seedNode(stSeed, "app", "app", "1.0", appHash, allSplits)

	g := &eval.Graph{
		Roots: []string{"app"},
		Nodes: map[string]*eval.Node{
			"cc":  {ID: "cc", Kind: "binary", Package: "cc", Version: "1.0", InputHash: ccHash, Outputs: allSplits},
			"app": {ID: "app", Kind: "binary", Package: "app", Version: "1.0", InputHash: appHash, BuildDeps: []string{"cc"}, Outputs: allSplits},
		},
	}

	stDst := store.New(t.TempDir())
	b := New(stDst, Options{
		RemoteCache: remoteClient,
		TrustPolicy: policy,
	})
	res, err := b.BuildGraph(ctx, g)
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}
	if res.Nodes["cc"].Status != StatusSubstituted || res.Nodes["app"].Status != StatusSubstituted {
		t.Fatalf("expected substituted statuses, got cc=%s app=%s", res.Nodes["cc"].Status, res.Nodes["app"].Status)
	}

	// Build dep cc pulled out + dev, NOT doc or debug.
	for _, s := range []string{"out", "dev"} {
		if _, err := stDst.ReadPkgManifestByHash(ccOuts[s], s); err != nil {
			t.Fatalf("expected cc:%s locally: %v", s, err)
		}
	}
	for _, s := range []string{"doc", "debug"} {
		if _, err := stDst.ReadPkgManifestByHash(ccOuts[s], s); !os.IsNotExist(err) {
			t.Fatalf("expected cc:%s NOT locally, err=%v", s, err)
		}
	}

	// Root app pulled only out, NOT dev, doc, or debug.
	if _, err := stDst.ReadPkgManifestByHash(appOuts["out"], "out"); err != nil {
		t.Fatalf("expected app:out locally: %v", err)
	}
	for _, s := range []string{"dev", "doc", "debug"} {
		if _, err := stDst.ReadPkgManifestByHash(appOuts[s], s); !os.IsNotExist(err) {
			t.Fatalf("expected app:%s NOT locally, err=%v", s, err)
		}
	}

	// Second BuildGraph must be a local cache hit without touching the remote cache.
	bOffline := New(stDst, Options{})
	res2, err := bOffline.BuildGraph(ctx, g)
	if err != nil {
		t.Fatalf("offline BuildGraph: %v", err)
	}
	if res2.Nodes["cc"].Status != StatusCacheHit || res2.Nodes["app"].Status != StatusCacheHit {
		t.Fatalf("expected cache_hit on partial local store, got cc=%s app=%s", res2.Nodes["cc"].Status, res2.Nodes["app"].Status)
	}
}

func TestComputeRequiredSplitsOutputDeps(t *testing.T) {
	nodes := map[string]*eval.Node{
		"extra": {ID: "extra", Kind: "binary"},
		"systemd": {
			ID:      "systemd",
			Kind:    "binary",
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
			RuntimeDeps:       []string{"systemd"},
			RuntimeDepOutputs: map[string][]string{"systemd": {"libs"}},
		},
		"init": {
			ID:          "init",
			Kind:        "binary",
			RuntimeDeps: []string{"systemd"},
		},
	}

	gotMesa := computeRequiredSplits(&eval.Graph{Roots: []string{"mesa"}, Nodes: nodes}, nil)
	wantMesa := map[string][]string{
		"mesa":    {"out"},
		"systemd": {"libs"},
	}
	if !reflect.DeepEqual(gotMesa, wantMesa) {
		t.Fatalf("mesa required splits = %v, want %v", gotMesa, wantMesa)
	}

	gotInit := computeRequiredSplits(&eval.Graph{Roots: []string{"init"}, Nodes: nodes}, nil)
	wantInit := map[string][]string{
		"init":    {"out"},
		"systemd": {"libs", "out"},
		"extra":   {"out"},
	}
	if !reflect.DeepEqual(gotInit, wantInit) {
		t.Fatalf("init required splits = %v, want %v", gotInit, wantInit)
	}
}
