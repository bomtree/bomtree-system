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

// CollectRuntimeClosure walks g.Roots (using g.RootOutput(i)) following only
// Node.RuntimeOutputsFor(split), skips source nodes, rejects host_provided runtime
// nodes unless AllowIncompleteClosure is true, and loads the requested split manifests
// in deterministic topological order.
func CollectRuntimeClosure(
	g *eval.Graph,
	bres *BuildResult,
	st *store.Store,
	opts RuntimeClosureOptions,
) (*RuntimeClosure, error) {
	if g == nil || bres == nil || st == nil {
		return nil, fmt.Errorf("CollectRuntimeClosure: graph, build result, and store are required")
	}

	explicitOutputs := normalizeOutputs(opts.Outputs)
	wantOut := len(explicitOutputs) == 0
	var extraOutputs []string
	for _, s := range explicitOutputs {
		if s == "out" {
			wantOut = true
		} else {
			extraOutputs = append(extraOutputs, s)
		}
	}

	type outputKey struct {
		id    string
		split string
	}
	visited := make(map[outputKey]bool)
	reachedSplits := make(map[string]map[string]bool)
	queue := make([]outputKey, 0, len(g.Roots))
	for i, rootID := range g.Roots {
		k := outputKey{id: rootID, split: g.RootOutput(i)}
		if !visited[k] {
			queue = append(queue, k)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		node, ok := g.Nodes[cur.id]
		if !ok {
			return nil, fmt.Errorf("missing node %q in graph", cur.id)
		}
		if node.Kind == "source" {
			continue
		}
		visited[cur] = true
		if reachedSplits[cur.id] == nil {
			reachedSplits[cur.id] = make(map[string]bool)
		}
		reachedSplits[cur.id][cur.split] = true
		for _, dep := range node.RuntimeOutputsFor(cur.split) {
			targetID := dep.NodeID
			if targetID == "" {
				targetID = cur.id
			}
			targetSplit := dep.Output
			if targetSplit == "" {
				targetSplit = "out"
			}
			next := outputKey{id: targetID, split: targetSplit}
			if !visited[next] {
				queue = append(queue, next)
			}
		}
	}

	rc := &RuntimeClosure{}
	seenManifest := make(map[string]bool)
	seenPkgVer := make(map[string]bool)

	for _, id := range bres.Order {
		splitSet := reachedSplits[id]
		if len(splitSet) == 0 {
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

		// Collect reached splits (skipping "out" only when caller explicitly asked for non-"out" splits only)
		// plus any extra splits explicitly requested in opts.Outputs (e.g. "dev").
		collectSet := make(map[string]bool, len(splitSet)+len(extraOutputs))
		for s := range splitSet {
			if s == "out" && !wantOut {
				continue
			}
			collectSet[s] = true
		}
		for _, s := range extraOutputs {
			if h, has := nr.Outputs[s]; has && h != "" {
				collectSet[s] = true
			}
		}

		var splitsToLoad []string
		hasOut := collectSet["out"]
		for s := range collectSet {
			if s != "out" {
				splitsToLoad = append(splitsToLoad, s)
			}
		}
		sort.Strings(splitsToLoad)
		if hasOut {
			splitsToLoad = append([]string{"out"}, splitsToLoad...)
		}

		for _, split := range splitsToLoad {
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
