//go:build linux

package builder

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestBuildGraphPullsMissingRuntimeDepDevSplitOnDemand(t *testing.T) {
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

	// Seed a signed runtime dependency with both "out" and "dev" splits in remote cache.
	stSeed := store.New(t.TempDir())
	depHash := "sha256:" + strings.Repeat("d", 64)
	depOuts := make(map[string]string)
	for _, spec := range []struct {
		split string
		path  string
		body  string
	}{
		{"out", "usr/share/dep/data.txt", "out-data\n"},
		{"dev", "usr/include/dep.h", "#define DEP_OK 1\n"},
	} {
		digest, size, err := stSeed.PutBlob(bytes.NewReader([]byte(spec.body)))
		if err != nil {
			t.Fatal(err)
		}
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       "dep",
			Version:       "1.0",
			Output:        spec.split,
			TargetArch:    "x86_64",
			Entries: []store.Entry{
				{Path: spec.path, Type: "reg", Mode: 0o644, Size: size, SHA256: digest},
			},
		}
		h, err := m.ComputeOutputHash()
		if err != nil {
			t.Fatal(err)
		}
		m.OutputHash = h
		if _, err := stSeed.WritePkgManifest(m); err != nil {
			t.Fatal(err)
		}
		depOuts[spec.split] = h
	}
	depReal := &store.Realisation{
		FormatVersion:      store.FormatVersion,
		InputHash:          depHash,
		EffectiveInputHash: depHash,
		Package:            "dep",
		Version:            "1.0",
		TargetArch:         "x86_64",
		Outputs:            depOuts,
	}
	if err := stSeed.WriteRealisation(depHash, depReal); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteClient.PushRealisation(ctx, stSeed, depHash, priv, "ci", "b1"); err != nil {
		t.Fatalf("PushRealisation(dep): %v", err)
	}

	// Build a root app from source that has "dep" strictly as a runtime_dep.
	// computeRequiredSplits requests only "out" for "dep", so stageDep must pull "dev" on demand.
	appTar, appSrcHash := makeTarGz(t, map[string]string{
		"hello.txt": "hi\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(appTar)
	}))
	defer srv.Close()

	appHash := "sha256:" + strings.Repeat("e", 64)
	g := &eval.Graph{
		Roots: []string{"app"},
		Nodes: map[string]*eval.Node{
			"dep": {
				ID:         "dep",
				Kind:       "binary",
				Package:    "dep",
				Version:    "1.0",
				TargetOS:   "linux",
				TargetArch: "x86_64",
				InputHash:  depHash,
				Outputs:    []string{"out", "dev"},
			},
			"app": {
				ID:          "app",
				Kind:        "binary",
				Package:     "app",
				Version:     "1.0",
				TargetOS:    "linux",
				TargetArch:  "x86_64",
				InputHash:   appHash,
				RuntimeDeps: []string{"dep"},
				Outputs:     []string{"out"},
				Source: eval.SourceSpec{
					Handler: "https_tarball",
					URL:     srv.URL + "/app.tar.gz",
					Hash:    appSrcHash,
				},
				BuildCmd: `test -f /usr/include/dep.h && mkdir -p "$OUT/out/usr/bin" && echo ok > "$OUT/out/usr/bin/app"`,
			},
		},
	}

	stDst := store.New(t.TempDir())
	b := New(stDst, Options{
		AllowHostUsr: true,
		RemoteCache:  remoteClient,
		TrustPolicy:  policy,
		PullSplits:   []string{"out"},
	})
	res, err := b.BuildGraph(ctx, g)
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}
	if res.Nodes["dep"].Status != StatusSubstituted {
		t.Fatalf("expected dep substituted, got %s", res.Nodes["dep"].Status)
	}
	if res.Nodes["app"].Status != StatusBuilt {
		t.Fatalf("expected app built, got %s", res.Nodes["app"].Status)
	}
	if _, err := stDst.ReadPkgManifestByHash(depOuts["dev"], "dev"); err != nil {
		t.Fatalf("expected dep:dev pulled on demand into local store: %v", err)
	}
}
