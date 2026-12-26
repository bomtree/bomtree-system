package builder

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

// RuntimeClosureOptions configures CollectRuntimeClosure.
type RuntimeClosureOptions struct {
	// Outputs lists which package output splits to include (defaults to ["out"]).
	Outputs []string
	// AllowIncompleteClosure permits skipping runtime nodes satisfied by host /usr
	// (--host-toolchain) instead of returning an error.
	AllowIncompleteClosure bool
}

// RuntimeClosure holds the runtime-only manifests and provenance metadata
// extracted from a built eval.Graph (excluding BuildDeps and SourceDeps).
type RuntimeClosure struct {
	Manifests []*store.Manifest
	PkgHashes []string
	NodeIDs   []string
	Packages  []string // sorted unique pkg:version strings
}

// CollectRuntimeClosure walks g.Roots following only Node.RuntimeDeps, skips source
// nodes, rejects host_provided runtime nodes unless AllowIncompleteClosure is true,
// and loads the requested split manifests in deterministic topological order.
func CollectRuntimeClosure(
	g *eval.Graph,
	bres *BuildResult,
	st *store.Store,
	opts RuntimeClosureOptions,
) (*RuntimeClosure, error) {
	if g == nil || bres == nil || st == nil {
		return nil, fmt.Errorf("CollectRuntimeClosure: graph, build result, and store are required")
	}

	outputs := normalizeOutputs(opts.Outputs)
	if len(outputs) == 0 {
		outputs = []string{"out"}
	}

	reachable := make(map[string]bool)
	queue := append([]string(nil), g.Roots...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if reachable[id] {
			continue
		}
		node, ok := g.Nodes[id]
		if !ok {
			return nil, fmt.Errorf("missing node %q in graph", id)
		}
		if node.Kind == "source" {
			continue
		}
		reachable[id] = true
		for _, depID := range node.RuntimeDeps {
			if !reachable[depID] {
				queue = append(queue, depID)
			}
		}
	}

	rc := &RuntimeClosure{}
	seenManifest := make(map[string]bool)
	seenPkgVer := make(map[string]bool)

	for _, id := range bres.Order {
		if !reachable[id] {
			continue
		}
		node := g.Nodes[id]
		nr, ok := bres.Nodes[id]
		if !ok {
			return nil, fmt.Errorf("missing build result for runtime node %q", id)
		}
		if nr.Status == StatusHostProvided {
			if !opts.AllowIncompleteClosure {
				return nil, fmt.Errorf(
					"runtime dependency %s:%s was satisfied by host /usr (--host-toolchain) and is missing from the store; build hermetically, pull from --cache, or pass --allow-incomplete-closure",
					node.Package, node.Version,
				)
			}
			continue
		}

		rc.NodeIDs = append(rc.NodeIDs, id)
		pv := node.Package + ":" + node.Version
		if !seenPkgVer[pv] {
			seenPkgVer[pv] = true
			rc.Packages = append(rc.Packages, pv)
		}

		for _, split := range outputs {
			outHash, has := nr.Outputs[split]
			if !has || outHash == "" {
				continue
			}
			key := split + ":" + outHash
			if seenManifest[key] {
				continue
			}
			seenManifest[key] = true
			m, err := st.ReadPkgManifestByHash(outHash, split)
			if err != nil {
				return nil, fmt.Errorf("reading %s manifest for %s:%s (%s): %w", split, node.Package, node.Version, outHash, err)
			}
			rc.Manifests = append(rc.Manifests, m)
			rc.PkgHashes = append(rc.PkgHashes, outHash)
		}
	}

	sort.Strings(rc.Packages)
	return rc, nil
}

func normalizeOutputs(raw []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
