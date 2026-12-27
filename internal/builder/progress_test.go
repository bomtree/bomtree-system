//go:build linux

package builder

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestBuildGraphEmitsProgressEvents(t *testing.T) {
	ctx := context.Background()
	tarBytes, srcHash := makeTarGz(t, map[string]string{"hello.txt": "hi\n"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarBytes)
	}))
	defer srv.Close()

	srcNode := &eval.Node{
		ID:        "src-1",
		Kind:      "source",
		Package:   "data/hello",
		Version:   "1.0",
		InputHash: "sha256:" + strings.Repeat("1", 64),
		Source:    eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/a.tar.gz", Hash: srcHash},
	}
	libNode := &eval.Node{
		ID:         "lib-1",
		Kind:       "binary",
		Package:    "liba",
		Version:    "1.0",
		TargetOS:   "linux",
		TargetArch: "x86_64",
		InputHash:  "sha256:" + strings.Repeat("2", 64),
		Outputs:    []string{"out"},
		Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/a.tar.gz", Hash: srcHash},
		BuildCmd:   `mkdir -p "$OUT/out/usr/bin" && echo ok > "$OUT/out/usr/bin/liba"`,
	}
	appNode := &eval.Node{
		ID:          "app-1",
		Kind:        "binary",
		Package:     "app",
		Version:     "1.0",
		TargetOS:    "linux",
		TargetArch:  "x86_64",
		InputHash:   "sha256:" + strings.Repeat("3", 64),
		RuntimeDeps: []string{"lib-1"},
		SourceDeps:  []string{"src-1"},
		Outputs:     []string{"out"},
		Source:      eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/a.tar.gz", Hash: srcHash},
		BuildCmd:    `mkdir -p "$OUT/out/usr/bin" && echo ok > "$OUT/out/usr/bin/app"`,
		TestCmd:     "true",
	}

	g := &eval.Graph{
		Roots: []string{"app-1"},
		Nodes: map[string]*eval.Node{
			"src-1": srcNode,
			"lib-1": libNode,
			"app-1": appNode,
		},
	}

	var events []ProgressEvent
	st := store.New(t.TempDir())
	b := New(st, Options{
		AllowHostUsr: true,
		OnProgress: func(ev ProgressEvent) {
			events = append(events, ev)
		},
	})
	if _, err := b.BuildGraph(ctx, g); err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}

	// BinaryTotal counts only binary nodes (liba, app), not source node data/hello.
	sawLibBuilding := false
	sawAppTesting := false
	sawAppBuilt := false
	for _, ev := range events {
		if ev.BinaryTotal != 2 {
			t.Fatalf("expected BinaryTotal=2, got %d in %+v", ev.BinaryTotal, ev)
		}
		if ev.Package == "liba" && ev.Phase == PhaseBuilding {
			sawLibBuilding = true
			if ev.BinaryIndex != 1 || ev.Remaining() != 1 {
				t.Fatalf("unexpected liba building counts: %+v", ev)
			}
		}
		if ev.Package == "app" && ev.Phase == PhaseTesting {
			sawAppTesting = true
			if ev.BinaryIndex != 2 || ev.Remaining() != 0 {
				t.Fatalf("unexpected app testing counts: %+v", ev)
			}
		}
		if ev.Package == "app" && ev.Phase == PhaseDone && ev.Status == StatusBuilt {
			sawAppBuilt = true
		}
	}
	if !sawLibBuilding || !sawAppTesting || !sawAppBuilt {
		t.Fatalf("missing expected progress events: libBuilding=%v appTesting=%v appBuilt=%v events=%+v",
			sawLibBuilding, sawAppTesting, sawAppBuilt, events)
	}

	// Second run: binary nodes hit local cache without emitting fetching/building/testing.
	events = nil
	if _, err := b.BuildGraph(ctx, g); err != nil {
		t.Fatalf("cached BuildGraph: %v", err)
	}
	for _, ev := range events {
		if ev.Kind == "binary" && ev.Phase != PhaseDone {
			t.Fatalf("expected no active phase on cached rebuild, got %+v", ev)
		}
		if ev.Kind == "binary" && ev.Status != StatusCacheHit {
			t.Fatalf("expected cache_hit on cached rebuild, got %+v", ev)
		}
	}
}
