//go:build linux

package builder

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestBuildGraphRebuildsOnStaleEffectiveInputHash(t *testing.T) {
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

	depTarV1, depSrcHashV1 := makeTarGz(t, map[string]string{"ver.txt": "v1\n"})
	depTarV2, depSrcHashV2 := makeTarGz(t, map[string]string{"ver.txt": "v2\n"})
	appTar, appSrcHash := makeTarGz(t, map[string]string{"app.txt": "app\n"})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dep-v1.tar.gz":
			_, _ = w.Write(depTarV1)
		case "/dep-v2.tar.gz":
			_, _ = w.Write(depTarV2)
		case "/app.tar.gz":
			_, _ = w.Write(appTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	depHash := "sha256:" + strings.Repeat("1", 64)
	appHash := "sha256:" + strings.Repeat("2", 64)

	makeGraph := func(depURL, depSrcHash string) *eval.Graph {
		return &eval.Graph{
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
					Outputs:    []string{"out"},
					Source: eval.SourceSpec{
						Handler: "https_tarball",
						URL:     depURL,
						Hash:    depSrcHash,
					},
					BuildCmd: `mkdir -p "$OUT/out/usr/share/dep" && cp ver.txt "$OUT/out/usr/share/dep/ver.txt"`,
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
					BuildCmd: `mkdir -p "$OUT/out/usr/share/app" && cp /usr/share/dep/ver.txt "$OUT/out/usr/share/app/ver.txt"`,
				},
			},
		}
	}

	// Build with dep v1 and push ONLY app's realisation (with dep v1 effective_input_hash).
	stSeed := store.New(t.TempDir())
	bSeed := New(stSeed, Options{AllowHostUsr: true})
	resSeed, err := bSeed.BuildGraph(ctx, makeGraph(srv.URL+"/dep-v1.tar.gz", depSrcHashV1))
	if err != nil {
		t.Fatalf("seed BuildGraph: %v", err)
	}
	if _, err := remoteClient.PushRealisation(ctx, stSeed, appHash, priv, "ci", "b1"); err != nil {
		t.Fatalf("PushRealisation(app): %v", err)
	}
	oldEffHash := resSeed.Nodes["app"].EffectiveInputHash

	// Consumer builds dep v2 locally (same InputHash, different output hash) and sees
	// the stale app realisation in remote cache. app must rebuild instead of substituting.
	stConsumer := store.New(t.TempDir())
	bConsumer := New(stConsumer, Options{
		AllowHostUsr: true,
		RemoteCache:  remoteClient,
		TrustPolicy:  policy,
		PullSplits:   []string{"out"},
	})
	resConsumer, err := bConsumer.BuildGraph(ctx, makeGraph(srv.URL+"/dep-v2.tar.gz", depSrcHashV2))
	if err != nil {
		t.Fatalf("consumer BuildGraph: %v", err)
	}
	appRes := resConsumer.Nodes["app"]
	if appRes.Status != StatusBuilt {
		t.Fatalf("expected app rebuilt (%s) due to stale effective_input_hash, got %s", StatusBuilt, appRes.Status)
	}
	if appRes.EffectiveInputHash == oldEffHash {
		t.Fatalf("expected updated EffectiveInputHash after rebuild, still %s", oldEffHash)
	}
}
