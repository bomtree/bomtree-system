package builder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/fetch"
	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/store"
)

// ProgressPhase describes the active lifecycle stage of a BuildGraph node.
type ProgressPhase string

const (
	PhaseFetching ProgressPhase = "fetching"
	PhaseBuilding ProgressPhase = "building"
	PhaseTesting  ProgressPhase = "testing"
	PhaseDone     ProgressPhase = "done"
)

// ProgressEvent reports per-node progress during BuildGraph.
type ProgressEvent struct {
	Index       int           // 1-based position across all nodes in topological order
	Total       int           // total number of nodes in topological order
	BinaryIndex int           // 1-based position across binary nodes (0 for source nodes)
	BinaryTotal int           // total number of binary nodes in topological order
	Phase       ProgressPhase // fetching, building, testing, or done
	NodeID      string
	Package     string
	Version     string
	Kind        string
	Status      BuildStatus   // populated on PhaseDone
	Duration    time.Duration // populated on PhaseDone
}

// Remaining returns the number of binary packages remaining after the current one.
func (e ProgressEvent) Remaining() int {
	if e.BinaryTotal > e.BinaryIndex {
		return e.BinaryTotal - e.BinaryIndex
	}
	return 0
}

// Options configures a Builder instance.
type Options struct {
	AllowHostUsr     bool
	HostProvidedPkgs map[string]bool // non-root packages satisfied by host /usr when AllowHostUsr is true
	ExtraUsrDir      string          // optional prebuilt /usr dir overlaid underneath dep outputs (e.g. bootstrap Stage N-1)
	DisableSeccomp   bool
	SkipTests        bool // skip running package test_cmd after build
	BuilderID        string
	KeyID            string
	SigningKey       *store.Signer
	RemoteCache      *cache.Client
	TrustPolicy      *cache.TrustPolicy
	PullSplits       []string            // optional root/runtime splits to verify/pull from cache (defaults to ["out"]; build deps always include "out" and "dev")
	RuntimeOnly      bool                // if true and !AllowHostUsr, return immediately when all runtime-reachable nodes are cached
	OnProgress       func(ProgressEvent) // optional callback invoked during BuildGraph
	WarningWriter    io.Writer           // optional destination for non-fatal build warnings (defaults to os.Stderr)
}

// BuildStatus describes how a node was satisfied during BuildGraph.
type BuildStatus string

const (
	StatusBuilt        BuildStatus = "built"
	StatusCacheHit     BuildStatus = "cache_hit"
	StatusSubstituted  BuildStatus = "substituted"
	StatusEarlyCutoff  BuildStatus = "early_cutoff"
	StatusFetched      BuildStatus = "fetched"
	StatusHostProvided BuildStatus = "host_provided"
)

// NodeResult records the build outcome and output hashes for a single Graph node.
type NodeResult struct {
	NodeID             string            `json:"node_id"`
	Package            string            `json:"package"`
	Version            string            `json:"version"`
	Kind               string            `json:"kind"`
	InputHash          string            `json:"input_hash"`
	EffectiveInputHash string            `json:"effective_input_hash,omitempty"`
	Status             BuildStatus       `json:"status"`
	LibDir             string            `json:"lib_dir,omitempty"`
	Outputs            map[string]string `json:"outputs"`
}

// BuildResult summarizes the full BuildGraph run in deterministic topological order.
type BuildResult struct {
	Nodes map[string]*NodeResult `json:"nodes"`
	Order []string               `json:"order"`
}

// Builder orchestrates Phase 1 fetches and Phase 2 sandboxed builds over an eval.Graph.
type Builder struct {
	Store *store.Store
	Opts  Options
}

// New creates a Builder backed by st.
func New(st *store.Store, opts Options) *Builder {
	return &Builder{Store: st, Opts: opts}
}

func (b *Builder) warnf(format string, args ...any) {
	w := b.Opts.WarningWriter
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, format, args...)
}

// BuildGraph fetches and builds all nodes in g in deterministic topological order,
// applying hybrid input_hash cache lookups and content-addressed early cutoff.
func (b *Builder) BuildGraph(ctx context.Context, g *eval.Graph) (*BuildResult, error) {
	if err := b.Store.EnsureDirs(); err != nil {
		return nil, err
	}
	order, err := topoSort(g.Nodes)
	if err != nil {
		return nil, err
	}

	res := &BuildResult{
		Nodes: make(map[string]*NodeResult, len(order)),
		Order: order,
	}

	rootSet := make(map[string]bool, len(g.Roots))
	for _, r := range g.Roots {
		rootSet[r] = true
	}
	reqSplits := computeRequiredSplits(g, b.Opts.PullSplits)

	if b.Opts.RuntimeOnly && !b.Opts.AllowHostUsr {
		runtimeSplits := b.Opts.PullSplits
		if len(runtimeSplits) == 0 {
			runtimeSplits = []string{"out"}
		}
		if fastRes, ok := b.tryResolveCachedRuntimeClosure(g, runtimeSplits); ok {
			return fastRes, nil
		}
	}

	binaryTotal := 0
	for _, id := range order {
		if g.Nodes[id].Kind != "source" {
			binaryTotal++
		}
	}
	binaryIndex := 0

	for i, id := range order {
		node := g.Nodes[id]
		if node.Kind != "source" {
			binaryIndex++
		}
		curBinIdx := 0
		if node.Kind != "source" {
			curBinIdx = binaryIndex
		}
		emit := func(phase ProgressPhase, status BuildStatus, dur time.Duration) {
			if b.Opts.OnProgress == nil {
				return
			}
			b.Opts.OnProgress(ProgressEvent{
				Index:       i + 1,
				Total:       len(order),
				BinaryIndex: curBinIdx,
				BinaryTotal: binaryTotal,
				Phase:       phase,
				NodeID:      node.ID,
				Package:     node.Package,
				Version:     node.Version,
				Kind:        node.Kind,
				Status:      status,
				Duration:    dur,
			})
		}
		nodeStart := time.Now()
		var nr *NodeResult
		if node.Kind == "source" {
			nr, err = b.buildSourceNode(ctx, node)
		} else if b.Opts.AllowHostUsr && !rootSet[id] && b.Opts.HostProvidedPkgs[node.Package] {
			nr = &NodeResult{
				NodeID:    node.ID,
				Package:   node.Package,
				Version:   node.Version,
				Kind:      node.Kind,
				InputHash: node.InputHash,
				Status:    StatusHostProvided,
				Outputs:   map[string]string{},
			}
		} else {
			nr, err = b.buildBinaryNode(ctx, g, node, res.Nodes, reqSplits[id], emit)
		}
		if err != nil {
			return nil, fmt.Errorf("building %s:%s: %w", node.Package, node.Version, err)
		}
		res.Nodes[id] = nr
		emit(PhaseDone, nr.Status, time.Since(nodeStart))
	}
	return res, nil
}

// tryResolveCachedRuntimeClosure checks whether every non-source node reachable from
// g.Roots via RuntimeDeps already has a verified local realisation in b.Store. If so,
// it returns a BuildResult containing only those runtime nodes with StatusCacheHit,
// bypassing BuildDeps and SourceDeps completely.
func (b *Builder) tryResolveCachedRuntimeClosure(g *eval.Graph, runtimeSplits []string) (*BuildResult, bool) {
	visited := make(map[string]bool)
	visiting := make(map[string]bool)
	var order []string
	var visit func(id string) bool
	visit = func(id string) bool {
		if visited[id] {
			return true
		}
		if visiting[id] {
			return false
		}
		n, ok := g.Nodes[id]
		if !ok || n == nil || n.Kind == "source" {
			return true
		}
		visiting[id] = true
		deps := append([]string(nil), n.RuntimeDeps...)
		sort.Strings(deps)
		for _, depID := range deps {
			if !visit(depID) {
				return false
			}
		}
		delete(visiting, id)
		visited[id] = true
		order = append(order, id)
		return true
	}

	roots := append([]string(nil), g.Roots...)
	sort.Strings(roots)
	for _, r := range roots {
		if !visit(r) {
			return nil, false
		}
	}
	if len(order) == 0 {
		return nil, false
	}

	res := &BuildResult{
		Nodes: make(map[string]*NodeResult, len(order)),
		Order: order,
	}
	for i, id := range order {
		node := g.Nodes[id]
		if node.Kind == "source" {
			continue
		}
		cached, err := b.Store.ReadRealisation(node.InputHash)
		if err != nil {
			return nil, false
		}
		libDir, ok := b.verifyRealisationOutputs(cached, runtimeSplits)
		if !ok {
			return nil, false
		}
		nr := &NodeResult{
			NodeID:             node.ID,
			Package:            node.Package,
			Version:            node.Version,
			Kind:               node.Kind,
			InputHash:          node.InputHash,
			EffectiveInputHash: cached.EffectiveInputHash,
			Status:             StatusCacheHit,
			LibDir:             libDir,
			Outputs:            cached.Outputs,
		}
		res.Nodes[id] = nr
		if b.Opts.OnProgress != nil {
			b.Opts.OnProgress(ProgressEvent{
				Index:       i + 1,
				Total:       len(order),
				BinaryIndex: i + 1,
				BinaryTotal: len(order),
				Phase:       PhaseDone,
				NodeID:      node.ID,
				Package:     node.Package,
				Version:     node.Version,
				Kind:        node.Kind,
				Status:      StatusCacheHit,
			})
		}
	}
	return res, true
}

func (b *Builder) buildSourceNode(ctx context.Context, node *eval.Node) (*NodeResult, error) {
	m, err := fetch.FetchSource(ctx, b.Store, node.Package, node.Version, node.License, node.PURL, node.Source)
	if err != nil {
		return nil, err
	}
	if len(node.Patches) > 0 {
		patchDir, err := os.MkdirTemp(filepath.Join(b.Store.Root, "tmp"), "src-patch-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(patchDir)
		if err := b.Store.MaterializeManifest(m, patchDir); err != nil {
			return nil, fmt.Errorf("materializing source for patching: %w", err)
		}
		targetDir := patchDir
		if strings.HasPrefix(node.Package, "go-mod/") {
			if zipPath, ok := findSingleZipFile(patchDir); ok {
				extractDir, err := os.MkdirTemp(filepath.Join(b.Store.Root, "tmp"), "src-gomod-unzip-")
				if err != nil {
					return nil, err
				}
				defer os.RemoveAll(extractDir)
				modPath := strings.TrimPrefix(node.Package, "go-mod/")
				if err := extractGoModuleZip(zipPath, extractDir, modPath, node.Version); err != nil {
					return nil, fmt.Errorf("extracting go module zip for patching: %w", err)
				}
				targetDir = extractDir
			}
		}
		if err := ApplyPatches(targetDir, node.Patches); err != nil {
			return nil, fmt.Errorf("applying patches: %w", err)
		}
		entries, treeHash, err := b.Store.IngestDir(targetDir)
		if err != nil {
			return nil, fmt.Errorf("ingesting patched source tree: %w", err)
		}
		patched := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "source",
			Package:       node.Package,
			Version:       node.Version,
			Output:        "src",
			TargetOS:      m.TargetOS,
			TargetArch:    m.TargetArch,
			License:       node.License,
			PURL:          node.PURL,
			Entries:       entries,
			OutputHash:    treeHash,
		}
		if _, err := b.Store.WriteSrcManifest(patched); err != nil {
			return nil, fmt.Errorf("writing patched source manifest: %w", err)
		}
		m = patched
	}
	return &NodeResult{
		NodeID:    node.ID,
		Package:   node.Package,
		Version:   node.Version,
		Kind:      node.Kind,
		InputHash: node.InputHash,
		Status:    StatusFetched,
		Outputs:   map[string]string{"src": m.OutputHash},
	}, nil
}

func (b *Builder) buildBinaryNode(
	ctx context.Context,
	g *eval.Graph,
	node *eval.Node,
	results map[string]*NodeResult,
	splits []string,
	emit func(ProgressPhase, BuildStatus, time.Duration),
) (*NodeResult, error) {
	// Compute effective_input_hash from resolved dependency output hashes so both local
	// and remote cache lookups reject realisations built against different dep outputs
	// (e.g. a rebuilt shared library with a different relocated /usr/lib/bomtree/<pkg>-<hash>).
	effHash, err := computeEffectiveInputHash(node, results)
	if err != nil {
		return nil, err
	}

	// 1. Pre-build input_hash cache hit check (avoids Phase 1 & Phase 2 completely).
	if cached, err := b.Store.ReadRealisation(node.InputHash); err == nil && realisationMatchesEffectiveHash(cached, effHash) {
		if libDir, ok := b.verifyRealisationOutputs(cached, splits); ok {
			return &NodeResult{
				NodeID:             node.ID,
				Package:            node.Package,
				Version:            node.Version,
				Kind:               node.Kind,
				InputHash:          node.InputHash,
				EffectiveInputHash: cached.EffectiveInputHash,
				Status:             StatusCacheHit,
				LibDir:             libDir,
				Outputs:            cached.Outputs,
			}, nil
		}
	}

	// 1b. Remote binary cache substitution (strictly verified before accepting).
	if b.Opts.RemoteCache != nil && b.Opts.TrustPolicy != nil {
		pulled, _, pullErr := b.Opts.RemoteCache.PullRealisationMatching(ctx, b.Store, node.InputHash, effHash, b.Opts.TrustPolicy, splits...)
		if pullErr == nil {
			libDir, _ := b.verifyRealisationOutputs(pulled, splits)
			return &NodeResult{
				NodeID:             node.ID,
				Package:            node.Package,
				Version:            node.Version,
				Kind:               node.Kind,
				InputHash:          node.InputHash,
				EffectiveInputHash: pulled.EffectiveInputHash,
				Status:             StatusSubstituted,
				LibDir:             libDir,
				Outputs:            pulled.Outputs,
			}, nil
		}
		if !errors.Is(pullErr, os.ErrNotExist) &&
			!errors.Is(pullErr, store.ErrUntrustedSigner) &&
			!errors.Is(pullErr, cache.ErrEffectiveHashMismatch) {
			return nil, fmt.Errorf("remote cache error for %s: %w", node.InputHash, pullErr)
		}
	}

	// 2. Effective input hash check (early cutoff from content-addressed dependency outputs).
	if cached, err := b.Store.ReadRealisation(effHash); err == nil {
		if libDir, ok := b.verifyRealisationOutputs(cached, splits); ok {
			alias := &store.Realisation{
				InputHash:          node.InputHash,
				EffectiveInputHash: effHash,
				Package:            node.Package,
				Version:            node.Version,
				TargetOS:           node.TargetOS,
				TargetArch:         node.TargetArch,
				Outputs:            cached.Outputs,
			}
			if err := b.signIfConfigured(alias); err != nil {
				return nil, err
			}
			if err := b.Store.WriteRealisation(node.InputHash, alias); err != nil {
				return nil, err
			}
			return &NodeResult{
				NodeID:             node.ID,
				Package:            node.Package,
				Version:            node.Version,
				Kind:               node.Kind,
				InputHash:          node.InputHash,
				EffectiveInputHash: effHash,
				Status:             StatusEarlyCutoff,
				LibDir:             libDir,
				Outputs:            cached.Outputs,
			}, nil
		}
	}

	// 3. Cache miss -> Phase 1 fetch + Phase 2 sandboxed build.
	if emit != nil {
		emit(PhaseFetching, "", 0)
	}
	srcManifest, err := fetch.FetchSource(ctx, b.Store, node.Package, node.Version, node.License, node.PURL, node.Source)
	if err != nil {
		return nil, fmt.Errorf("phase 1 fetch: %w", err)
	}

	stageDir, err := os.MkdirTemp(filepath.Join(b.Store.Root, "tmp"), "build-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = sandbox.RemoveAllWritable(stageDir) }()

	// Stage /usr from optional ExtraUsrDir (bootstrap Stage N-1) plus build_deps and runtime_deps.
	usrStage := filepath.Join(stageDir, "deps_usr")
	if err := os.MkdirAll(usrStage, 0o755); err != nil {
		return nil, err
	}
	extraUsr := b.Opts.ExtraUsrDir
	if extraUsr == "" && !b.Opts.AllowHostUsr {
		candidate := b.Store.BootstrapUsrDir(node.TargetArch)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			extraUsr = candidate
		}
	}
	if extraUsr != "" {
		if err := mergeCopyDir(extraUsr, usrStage); err != nil {
			return nil, fmt.Errorf("staging ExtraUsrDir %s: %w", extraUsr, err)
		}
	}
	var libDirs []string
	seenLibDirs := make(map[string]bool)
	seenDeps := make(map[string]bool)

	var stageDep func(depID string, collectLibDir bool) error
	visitedRuntime := make(map[string]bool)
	stageDep = func(depID string, collectLibDir bool) error {
		depRes, ok := results[depID]
		if !ok {
			return fmt.Errorf("missing built dependency %q", depID)
		}
		if depRes.Status == StatusHostProvided {
			return nil
		}
		if b.Opts.AllowHostUsr && b.Opts.HostProvidedPkgs[depRes.Package] {
			return nil
		}
		for _, split := range []string{"out", "dev"} {
			outHash, has := depRes.Outputs[split]
			if !has {
				continue
			}
			m, err := b.Store.ReadPkgManifestByHash(outHash, split)
			if err != nil && errors.Is(err, os.ErrNotExist) && b.Opts.RemoteCache != nil && b.Opts.TrustPolicy != nil {
				_, _, pullErr := b.Opts.RemoteCache.PullRealisation(ctx, b.Store, depRes.InputHash, b.Opts.TrustPolicy, split)
				if pullErr != nil && errors.Is(pullErr, os.ErrNotExist) && depRes.EffectiveInputHash != "" && depRes.EffectiveInputHash != depRes.InputHash {
					_, _, _ = b.Opts.RemoteCache.PullRealisation(ctx, b.Store, depRes.EffectiveInputHash, b.Opts.TrustPolicy, split)
				}
				m, err = b.Store.ReadPkgManifestByHash(outHash, split)
			}
			if err != nil {
				return fmt.Errorf("reading %s manifest for %s: %w", split, depID, err)
			}
			if split == "out" && collectLibDir && m.LibDir != "" && !seenLibDirs[m.LibDir] {
				seenLibDirs[m.LibDir] = true
				libDirs = append(libDirs, m.LibDir)
			}
			if seenDeps[depID+":"+split] {
				continue
			}
			seenDeps[depID+":"+split] = true
			// Strip leading "usr/" by materializing into stage parent that contains usr/.
			depStageRoot := filepath.Join(stageDir, "dep_root")
			if err := os.MkdirAll(depStageRoot, 0o755); err != nil {
				return err
			}
			if err := b.Store.MaterializeManifest(m, depStageRoot); err != nil {
				return fmt.Errorf("materializing %s:%s (%s): %w", m.Package, m.Version, split, err)
			}
			// Merge depStageRoot/usr (if present) into usrStage.
			depUsr := filepath.Join(depStageRoot, "usr")
			if info, err := os.Stat(depUsr); err == nil && info.IsDir() {
				if err := mergeCopyDir(depUsr, usrStage); err != nil {
					return err
				}
			}
			_ = os.RemoveAll(depStageRoot)
		}
		// Recursively stage transitive runtime_deps so build tools and shared libraries
		// can locate relocated /usr/lib/bomtree/<dep>-<hash> libraries without adding
		// indirect libDirs to this package's own DT_RUNPATH.
		if !visitedRuntime[depID] {
			visitedRuntime[depID] = true
			if depNode, ok := g.Nodes[depID]; ok {
				for _, rdep := range depNode.RuntimeDeps {
					if err := stageDep(rdep, false); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	for _, depID := range node.BuildDeps {
		if err := stageDep(depID, false); err != nil {
			return nil, err
		}
	}
	for _, depID := range node.RuntimeDeps {
		if err := stageDep(depID, true); err != nil {
			return nil, err
		}
	}

	// Stage proactive RPATH compiler/linker wrappers (skip for glibc itself so
	// ld-linux-*.so.* never carries DT_RUNPATH, which trips ld.so's self-check assertion).
	wrappersUsr := ""
	if node.Package != "glibc" {
		wrappersUsr = filepath.Join(stageDir, "wrappers_usr")
		wrapperLibDirs := libDirs
		if node.TargetOS == "darwin" {
			wrapperLibDirs = make([]string, len(libDirs))
			for i, d := range libDirs {
				if strings.HasPrefix(d, "/usr/") {
					wrapperLibDirs[i] = filepath.Join(usrStage, filepath.FromSlash(strings.TrimPrefix(d, "/usr/")))
				} else {
					wrapperLibDirs[i] = d
				}
			}
		} else if node.Package != "gcc" {
			wrapperLibDirs = append([]string{sandbox.SelfLibDirPlaceholder(node.Package)}, libDirs...)
		}
		if err := sandbox.GenerateWrappers(filepath.Join(wrappersUsr, "lib", "bomtree-wrappers", "bin"), wrapperLibDirs, ""); err != nil {
			return nil, fmt.Errorf("generating RPATH wrappers: %w", err)
		}
	}

	// Stage /src/main.
	srcMainDir := filepath.Join(stageDir, "src_main")
	if err := b.Store.MaterializeManifest(srcManifest, srcMainDir); err != nil {
		return nil, fmt.Errorf("materializing src/main: %w", err)
	}
	if len(node.Patches) > 0 {
		if err := ApplyPatches(srcMainDir, node.Patches); err != nil {
			return nil, fmt.Errorf("applying patches: %w", err)
		}
	}

	// Fetch and stage /src/extra/<name> for extra_srcs.
	var extraSrcsMap map[string]string
	if len(node.ExtraSources) > 0 {
		extraKeys := make([]string, 0, len(node.ExtraSources))
		for k := range node.ExtraSources {
			extraKeys = append(extraKeys, k)
		}
		sort.Strings(extraKeys)
		extraSrcsMap = make(map[string]string, len(extraKeys))
		for _, k := range extraKeys {
			em, err := fetch.FetchSource(ctx, b.Store, node.Package+"/"+k, node.Version, node.License, node.PURL, node.ExtraSources[k])
			if err != nil {
				return nil, fmt.Errorf("phase 1 fetch extra_src %q: %w", k, err)
			}
			dst := filepath.Join(stageDir, "src_extra", k)
			if err := b.Store.MaterializeManifest(em, dst); err != nil {
				return nil, fmt.Errorf("materializing src/extra/%s: %w", k, err)
			}
			extraSrcsMap[k] = dst
		}
	}

	// Stage /src/deps/<name>@<ver> for source_deps.
	srcDepsMap := make(map[string]string, len(node.SourceDeps))
	srcDepHashes := make(map[string]string, len(node.SourceDeps))
	for _, depID := range node.SourceDeps {
		depNode := g.Nodes[depID]
		depRes := results[depID]
		srcHash := depRes.Outputs["src"]
		sm, err := b.Store.FindSrcManifest(srcHash, depNode.Package, depNode.Version)
		if err != nil {
			return nil, fmt.Errorf("reading source_dep manifest %s:%s: %w", depNode.Package, depNode.Version, err)
		}
		key := depNode.Package + "@" + depNode.Version
		dst := filepath.Join(stageDir, "src_deps", filepath.FromSlash(key))
		if err := b.Store.MaterializeManifest(sm, dst); err != nil {
			return nil, fmt.Errorf("materializing source_dep %s: %w", key, err)
		}
		srcDepsMap[key] = dst
		if depNode.Source.Hash != "" {
			srcDepHashes[key] = depNode.Source.Hash
		}
	}

	// Build offline Go/Rust language bridges when go-mod/* or cargo/* source_deps exist.
	bridgesDir := ""
	mergedEnv := make(map[string]string, len(node.Env)+6)
	bridgeCandidate := filepath.Join(stageDir, "bridges")
	bridgeEnv, hasBridges, err := PrepareLanguageBridges(bridgeCandidate, srcDepsMap, srcDepHashes)
	if err != nil {
		return nil, fmt.Errorf("preparing language bridges: %w", err)
	}
	if hasBridges {
		bridgesDir = bridgeCandidate
		for k, v := range bridgeEnv {
			mergedEnv[k] = v
		}
		if err := SyncBuildLockfiles(srcMainDir, bridgeCandidate, srcDepsMap, srcDepHashes); err != nil {
			return nil, fmt.Errorf("syncing lockfiles: %w", err)
		}
	}
	for k, v := range node.Env {
		mergedEnv[k] = v
	}

	// Prepare writable split outputs directory.
	outputs := node.Outputs
	if len(outputs) == 0 {
		outputs = []string{"out"}
	}
	outRoot := filepath.Join(stageDir, "out")
	for _, split := range []string{"out", "dev", "doc", "debug"} {
		if err := os.MkdirAll(filepath.Join(outRoot, split, "usr"), 0o755); err != nil {
			return nil, err
		}
	}

	// Execute Phase 2 sandbox.
	if emit != nil {
		emit(PhaseBuilding, "", 0)
	}
	_, err = sandbox.Run(ctx, sandbox.Config{
		WorkDir:        filepath.Join(stageDir, "work"),
		UsrDir:         usrStage,
		WrappersUsrDir: wrappersUsr,
		AllowHostUsr:   b.Opts.AllowHostUsr,
		DisableSeccomp: b.Opts.DisableSeccomp,
		SrcMainDir:     srcMainDir,
		ExtraSrcs:      extraSrcsMap,
		SrcDeps:        srcDepsMap,
		BridgesDir:     bridgesDir,
		OutDir:         outRoot,
		BuildCmd:       node.BuildCmd,
		Env:            mergedEnv,
		Package:        node.Package,
		Version:        node.Version,
	})
	if err != nil {
		return nil, err
	}

	// Relocate shared libraries into /usr/lib/bomtree/<pkg>-<libhash>/ proactively.
	hasDev := false
	hasDebug := false
	for _, o := range outputs {
		if o == "dev" {
			hasDev = true
		}
		if o == "debug" {
			hasDebug = true
		}
	}
	libDir, err := sandbox.RelocateSharedLibs(filepath.Join(outRoot, "out"), filepath.Join(outRoot, "dev"), node.Package, hasDev)
	if err != nil {
		return nil, fmt.Errorf("relocating shared libs: %w", err)
	}
	if hasDebug {
		if err := sandbox.MoveDSYMs(filepath.Join(outRoot, "out"), filepath.Join(outRoot, "debug")); err != nil {
			return nil, fmt.Errorf("moving dSYM bundles to debug split: %w", err)
		}
	}
	finalizeLibDirs := libDirs
	if libDir != "" {
		finalizeLibDirs = append(append([]string(nil), libDirs...), libDir)
	}
	if err := sandbox.FinalizePlatformArtifacts(filepath.Join(outRoot, "out"), node.Package, node.Version, finalizeLibDirs); err != nil {
		return nil, fmt.Errorf("finalizing platform artifacts: %w", err)
	}
	if (node.TargetOS == "" || node.TargetOS == "linux") && node.Package != "glibc" && node.Package != "gcc" {
		issues, auditErr := sandbox.AuditELFRPATH(filepath.Join(outRoot, "out"), usrStage, extraUsr)
		if auditErr != nil {
			b.warnf("warning: %s:%s: DT_RUNPATH audit failed: %v\n", node.Package, node.Version, auditErr)
		}
		for _, issue := range issues {
			b.warnf("warning: %s:%s: %s needs %s (from %s), missing from DT_RUNPATH — may fail under multi-version coexistence\n",
				node.Package, node.Version, issue.BinaryPath, issue.Needed, strings.Join(issue.ProviderDirs, ", "))
		}
	}

	if emit != nil && strings.TrimSpace(node.TestCmd) != "" && !b.Opts.SkipTests &&
		!(node.HostOS != "" && node.TargetOS != "" && (node.HostOS != node.TargetOS || node.HostArch != node.TargetArch)) {
		emit(PhaseTesting, "", 0)
	}
	if err := b.runPostBuildTest(ctx, g, node, results, stageDir, extraUsr, outRoot); err != nil {
		return nil, err
	}

	// Ingest each declared output split and write content-addressed manifests.
	outputMap := make(map[string]string, len(outputs))
	for _, split := range outputs {
		splitDir := filepath.Join(outRoot, split)
		entries, outHash, err := b.Store.IngestDir(splitDir)
		if err != nil {
			return nil, fmt.Errorf("ingesting output %q: %w", split, err)
		}
		m := &store.Manifest{
			Kind:       "binary",
			Package:    node.Package,
			Version:    node.Version,
			Output:     split,
			TargetOS:   node.TargetOS,
			TargetArch: node.TargetArch,
			License:    node.License,
			PURL:       node.PURL,
			Entries:    entries,
			OutputHash: outHash,
		}
		if split == "out" && libDir != "" {
			m.LibDir = libDir
		}
		if _, err := b.Store.WritePkgManifest(m); err != nil {
			return nil, err
		}
		outputMap[split] = outHash
	}

	// Record realisations under both input_hash and effective_input_hash.
	realisation := &store.Realisation{
		InputHash:          node.InputHash,
		EffectiveInputHash: effHash,
		Package:            node.Package,
		Version:            node.Version,
		TargetOS:           node.TargetOS,
		TargetArch:         node.TargetArch,
		Outputs:            outputMap,
	}
	if err := b.signIfConfigured(realisation); err != nil {
		return nil, err
	}
	if err := b.Store.WriteRealisation(node.InputHash, realisation); err != nil {
		return nil, err
	}
	if effHash != node.InputHash {
		effReal := &store.Realisation{
			InputHash:          effHash,
			EffectiveInputHash: effHash,
			Package:            node.Package,
			Version:            node.Version,
			TargetOS:           node.TargetOS,
			TargetArch:         node.TargetArch,
			Outputs:            outputMap,
		}
		if err := b.signIfConfigured(effReal); err != nil {
			return nil, err
		}
		if err := b.Store.WriteRealisation(effHash, effReal); err != nil {
			return nil, err
		}
	}

	return &NodeResult{
		NodeID:             node.ID,
		Package:            node.Package,
		Version:            node.Version,
		Kind:               node.Kind,
		InputHash:          node.InputHash,
		EffectiveInputHash: effHash,
		Status:             StatusBuilt,
		LibDir:             libDir,
		Outputs:            outputMap,
	}, nil
}

func (b *Builder) runPostBuildTest(
	ctx context.Context,
	g *eval.Graph,
	node *eval.Node,
	results map[string]*NodeResult,
	stageDir, extraUsr, outRoot string,
) error {
	if strings.TrimSpace(node.TestCmd) == "" || b.Opts.SkipTests {
		return nil
	}
	if node.HostOS != "" && node.TargetOS != "" && (node.HostOS != node.TargetOS || node.HostArch != node.TargetArch) {
		fmt.Fprintf(os.Stderr, "[test] skipping test_cmd for %s:%s (cross-compiling %s/%s -> %s/%s)\n",
			node.Package, node.Version, node.HostOS, node.HostArch, node.TargetOS, node.TargetArch)
		return nil
	}

	testUsr := filepath.Join(stageDir, "test_usr")
	if err := os.MkdirAll(testUsr, 0o755); err != nil {
		return err
	}
	if extraUsr != "" {
		if err := mergeCopyDir(extraUsr, testUsr); err != nil {
			return fmt.Errorf("post-build test: staging ExtraUsrDir %s: %w", extraUsr, err)
		}
	}

	visited := make(map[string]bool)
	var stageRuntime func(depID string) error
	stageRuntime = func(depID string) error {
		if visited[depID] {
			return nil
		}
		visited[depID] = true
		depRes, ok := results[depID]
		if !ok {
			return fmt.Errorf("post-build test: missing runtime dependency %q", depID)
		}
		if depRes.Status == StatusHostProvided {
			return nil
		}
		if b.Opts.AllowHostUsr && b.Opts.HostProvidedPkgs[depRes.Package] {
			return nil
		}
		outHash, has := depRes.Outputs["out"]
		if has {
			m, err := b.Store.ReadPkgManifestByHash(outHash, "out")
			if err != nil {
				return fmt.Errorf("post-build test: reading out manifest for %s: %w", depID, err)
			}
			depStageRoot := filepath.Join(stageDir, "test_dep_root")
			_ = os.RemoveAll(depStageRoot)
			if err := os.MkdirAll(depStageRoot, 0o755); err != nil {
				return err
			}
			if err := b.Store.MaterializeManifest(m, depStageRoot); err != nil {
				return fmt.Errorf("post-build test: materializing %s:%s (out): %w", m.Package, m.Version, err)
			}
			depUsr := filepath.Join(depStageRoot, "usr")
			if info, err := os.Stat(depUsr); err == nil && info.IsDir() {
				if err := mergeCopyDir(depUsr, testUsr); err != nil {
					return fmt.Errorf("post-build test: staging %s:%s: %w", m.Package, m.Version, err)
				}
			}
			_ = os.RemoveAll(depStageRoot)
		}
		if depNode, ok := g.Nodes[depID]; ok {
			for _, rdep := range depNode.RuntimeDeps {
				if err := stageRuntime(rdep); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, depID := range node.RuntimeDeps {
		if err := stageRuntime(depID); err != nil {
			return err
		}
	}

	builtUsr := filepath.Join(outRoot, "out", "usr")
	if info, err := os.Stat(builtUsr); err == nil && info.IsDir() {
		if err := mergeCopyDir(builtUsr, testUsr); err != nil {
			return fmt.Errorf("post-build test: staging built output for %s:%s: %w", node.Package, node.Version, err)
		}
	}
	if err := synthesizeBomtreeLibSymlinks(testUsr); err != nil {
		return fmt.Errorf("post-build test: synthesizing /usr/lib symlinks: %w", err)
	}

	res, err := sandbox.Run(ctx, sandbox.Config{
		WorkDir:        filepath.Join(stageDir, "test_work"),
		UsrDir:         testUsr,
		AllowHostUsr:   b.Opts.AllowHostUsr,
		DisableSeccomp: b.Opts.DisableSeccomp,
		OutDir:         filepath.Join(stageDir, "test_out"),
		BuildCmd:       node.TestCmd,
		Env: map[string]string{
			"PKG_NAME":    node.Package,
			"PKG_VERSION": node.Version,
		},
		Package: node.Package,
		Version: node.Version,
	})
	if err != nil {
		if res != nil && strings.TrimSpace(res.Stderr) == "" && strings.TrimSpace(res.Stdout) != "" {
			return fmt.Errorf("post-build test failed: %w\n%s", err, strings.TrimSpace(res.Stdout))
		}
		return fmt.Errorf("post-build test failed: %w", err)
	}
	return nil
}

// synthesizeBomtreeLibSymlinks mirrors composefs.MergeManifests by creating
// lib/<soname> -> bomtree/<pkg>-<hash>/<soname> symlinks in usrDir for every
// unconflicted shared library so post-build test_cmd matches bomtree shell/run.
func synthesizeBomtreeLibSymlinks(usrDir string) error {
	libDir := filepath.Join(usrDir, "lib")
	bomtreeDir := filepath.Join(libDir, "bomtree")
	info, err := os.Lstat(bomtreeDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("refusing non-directory or symlinked %s", bomtreeDir)
	}

	pkgDirs, err := os.ReadDir(bomtreeDir)
	if err != nil {
		return err
	}

	candidates := make(map[string][]string)
	for _, pd := range pkgDirs {
		pkgPath := filepath.Join(bomtreeDir, pd.Name())
		pinfo, err := os.Lstat(pkgPath)
		if err != nil || pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.IsDir() {
			continue
		}
		entries, err := os.ReadDir(pkgPath)
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".so") && !strings.Contains(name, ".so.") {
				continue
			}
			efull := filepath.Join(pkgPath, name)
			einfo, err := os.Lstat(efull)
			if err != nil {
				continue
			}
			if !einfo.Mode().IsRegular() && einfo.Mode()&os.ModeSymlink == 0 {
				continue
			}
			target := "bomtree/" + pd.Name() + "/" + name
			candidates[name] = append(candidates[name], target)
		}
	}

	sonames := make([]string, 0, len(candidates))
	for s := range candidates {
		sonames = append(sonames, s)
	}
	sort.Strings(sonames)

	for _, soname := range sonames {
		seen := make(map[string]bool)
		var unique []string
		for _, tgt := range candidates[soname] {
			if !seen[tgt] {
				seen[tgt] = true
				unique = append(unique, tgt)
			}
		}
		if len(unique) != 1 {
			continue
		}
		dst := filepath.Join(libDir, soname)
		if _, err := os.Lstat(dst); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := os.Symlink(unique[0], dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *Builder) signIfConfigured(r *store.Realisation) error {
	if b.Opts.SigningKey == nil {
		return nil
	}
	builderID := b.Opts.BuilderID
	if builderID == "" {
		builderID = "local"
	}
	keyID := b.Opts.KeyID
	if keyID == "" {
		keyID = "local"
	}
	return store.SignRealisation(r, builderID, keyID, b.Opts.SigningKey)
}

// computeRequiredSplits computes, for each node in g, the minimal set of output splits
// needed for the build: rootSplits (default ["out"]) for roots and their transitive
// runtime_deps, plus ["out", "dev"] for any node reachable via BuildDeps (and their
// transitive runtime_deps).
func computeRequiredSplits(g *eval.Graph, rootSplits []string) map[string][]string {
	if len(rootSplits) == 0 {
		rootSplits = []string{"out"}
	}
	sets := make(map[string]map[string]bool, len(g.Nodes))
	addSplits := func(id string, splits ...string) {
		m := sets[id]
		if m == nil {
			m = make(map[string]bool, len(splits))
			sets[id] = m
		}
		for _, s := range splits {
			if s != "" {
				m[s] = true
			}
		}
	}

	var markRuntime func(id string, visited map[string]bool, splits ...string)
	markRuntime = func(id string, visited map[string]bool, splits ...string) {
		if visited[id] {
			return
		}
		visited[id] = true
		n, ok := g.Nodes[id]
		if !ok {
			return
		}
		addSplits(id, splits...)
		for _, rdep := range n.RuntimeDeps {
			markRuntime(rdep, visited, splits...)
		}
	}

	rootVisited := make(map[string]bool)
	for _, r := range g.Roots {
		markRuntime(r, rootVisited, rootSplits...)
	}

	buildVisited := make(map[string]bool)
	for _, n := range g.Nodes {
		for _, bdep := range n.BuildDeps {
			markRuntime(bdep, buildVisited, "out", "dev")
		}
	}

	out := make(map[string][]string, len(sets))
	for id, m := range sets {
		list := make([]string, 0, len(m))
		for s := range m {
			list = append(list, s)
		}
		sort.Strings(list)
		out[id] = list
	}
	return out
}

func (b *Builder) verifyRealisationOutputs(r *store.Realisation, splits []string) (libDir string, ok bool) {
	if len(r.Outputs) == 0 {
		return "", false
	}
	var wanted map[string]bool
	if len(splits) > 0 {
		wanted = make(map[string]bool, len(splits))
		for _, s := range splits {
			if s != "" {
				wanted[s] = true
			}
		}
	}
	checked := 0
	for split, outHash := range r.Outputs {
		if wanted != nil && !wanted[split] {
			continue
		}
		checked++
		m, err := b.Store.ReadPkgManifestByHash(outHash, split)
		if err != nil {
			return "", false
		}
		if err := b.Store.VerifyManifestBlobs(m); err != nil {
			return "", false
		}
		if split == "out" {
			libDir = m.LibDir
		}
	}
	if checked == 0 {
		return "", false
	}
	return libDir, true
}

func realisationMatchesEffectiveHash(r *store.Realisation, effHash string) bool {
	if r == nil || effHash == "" || r.EffectiveInputHash == "" || r.EffectiveInputHash == r.InputHash {
		return true
	}
	return r.EffectiveInputHash == effHash
}

func computeEffectiveInputHash(node *eval.Node, results map[string]*NodeResult) (string, error) {
	depOutputs := func(ids []string) ([]map[string]string, error) {
		if len(ids) == 0 {
			return nil, nil
		}
		out := make([]map[string]string, len(ids))
		for i, id := range ids {
			r, ok := results[id]
			if !ok {
				return nil, fmt.Errorf("missing resolved result for dependency %q", id)
			}
			out[i] = r.Outputs
		}
		return out, nil
	}
	bDeps, err := depOutputs(node.BuildDeps)
	if err != nil {
		return "", err
	}
	rDeps, err := depOutputs(node.RuntimeDeps)
	if err != nil {
		return "", err
	}
	sDeps, err := depOutputs(node.SourceDeps)
	if err != nil {
		return "", err
	}

	var feats []string
	for k, v := range node.Features {
		if v {
			feats = append(feats, k)
		}
	}
	sort.Strings(feats)
	outs := append([]string(nil), node.Outputs...)
	sort.Strings(outs)

	var extraHashes map[string]string
	if len(node.ExtraSources) > 0 {
		extraHashes = make(map[string]string, len(node.ExtraSources))
		for k, spec := range node.ExtraSources {
			extraHashes[k] = spec.Hash
		}
	}

	type patchHashInput struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	}
	var patchHashes []patchHashInput
	if len(node.Patches) > 0 {
		patchHashes = make([]patchHashInput, len(node.Patches))
		for i, p := range node.Patches {
			patchHashes[i] = patchHashInput{Name: p.Name, SHA256: p.SHA256}
		}
	}

	payload := struct {
		Package           string              `json:"package"`
		Version           string              `json:"version"`
		TargetOS          string              `json:"target_os"`
		TargetArch        string              `json:"target_arch"`
		Features          []string            `json:"features,omitempty"`
		Outputs           []string            `json:"outputs,omitempty"`
		SourceHash        string              `json:"source_hash"`
		ExtraSourceHashes map[string]string   `json:"extra_source_hashes,omitempty"`
		Patches           []patchHashInput    `json:"patches,omitempty"`
		BuildDeps         []map[string]string `json:"build_deps,omitempty"`
		RuntimeDeps       []map[string]string `json:"runtime_deps,omitempty"`
		SourceDeps        []map[string]string `json:"source_deps,omitempty"`
		BuildCmd          string              `json:"build_cmd,omitempty"`
		TestCmd           string              `json:"test_cmd,omitempty"`
		Env               map[string]string   `json:"env,omitempty"`
	}{
		Package:           node.Package,
		Version:           node.Version,
		TargetOS:          node.TargetOS,
		TargetArch:        node.TargetArch,
		Features:          feats,
		Outputs:           outs,
		SourceHash:        node.Source.Hash,
		ExtraSourceHashes: extraHashes,
		Patches:           patchHashes,
		BuildDeps:         bDeps,
		RuntimeDeps:       rDeps,
		SourceDeps:        sDeps,
		BuildCmd:          node.BuildCmd,
		TestCmd:           node.TestCmd,
		Env:               node.Env,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func topoSort(nodes map[string]*eval.Node) ([]string, error) {
	inDegree := make(map[string]int, len(nodes))
	dependents := make(map[string][]string, len(nodes))
	for id := range nodes {
		inDegree[id] = 0
	}
	for id, n := range nodes {
		seen := make(map[string]bool)
		allDeps := append(append(append([]string(nil), n.BuildDeps...), n.RuntimeDeps...), n.SourceDeps...)
		for _, dep := range allDeps {
			if seen[dep] {
				continue
			}
			seen[dep] = true
			if _, ok := nodes[dep]; !ok {
				return nil, fmt.Errorf("node %q references missing dependency %q", id, dep)
			}
			inDegree[id]++
			dependents[dep] = append(dependents[dep], id)
		}
	}

	var queue []string
	for id, deg := range inDegree {
		if deg == 0 {
			queue = append(queue, id)
		}
	}
	sort.Strings(queue)

	var order []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		order = append(order, cur)
		for _, nxt := range dependents[cur] {
			inDegree[nxt]--
			if inDegree[nxt] == 0 {
				queue = append(queue, nxt)
			}
		}
		sort.Strings(queue)
	}
	if len(order) != len(nodes) {
		return nil, fmt.Errorf("dependency cycle detected during topological sort (%d/%d resolved)", len(order), len(nodes))
	}
	return order, nil
}

func ensureParentWithinRoot(root, absRoot, target string) error {
	parent := filepath.Dir(target)
	cur := parent
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return fmt.Errorf("resolving %s: %w", cur, rerr)
			}
			if resolved != absRoot && !strings.HasPrefix(resolved, absRoot+string(os.PathSeparator)) {
				return fmt.Errorf("refusing symlink escape %s -> %s outside %s", cur, resolved, root)
			}
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		next := filepath.Dir(cur)
		if next == cur {
			return fmt.Errorf("parent %s escapes root %s", parent, root)
		}
		cur = next
	}
}

func mergeCopyDir(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	absDst, err := filepath.EvalSymlinks(dst)
	if err != nil {
		return err
	}
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		if err := ensureParentWithinRoot(dst, absDst, target); err != nil {
			return err
		}
		linfo, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case linfo.Mode()&os.ModeSymlink != 0:
			lnk, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			return os.Symlink(lnk, target)
		case linfo.IsDir():
			if tinfo, terr := os.Lstat(target); terr == nil && tinfo.Mode()&os.ModeSymlink != 0 {
				resolved, rerr := filepath.EvalSymlinks(target)
				if rerr != nil {
					return fmt.Errorf("resolving %s: %w", target, rerr)
				}
				if resolved != absDst && !strings.HasPrefix(resolved, absDst+string(os.PathSeparator)) {
					return fmt.Errorf("refusing symlink escape %s -> %s outside %s", target, resolved, dst)
				}
				return nil
			}
			return os.MkdirAll(target, 0o755)
		case linfo.Mode().IsRegular():
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			perm := os.FileMode(0o644)
			if linfo.Mode().Perm()&0o111 != 0 {
				perm = 0o755
				if linfo.Mode()&os.ModeSetuid != 0 {
					perm |= os.ModeSetuid
				}
			}
			_ = os.Remove(target)
			if err := os.WriteFile(target, data, perm.Perm()); err != nil {
				return err
			}
			if perm&os.ModeSetuid != 0 {
				return os.Chmod(target, perm)
			}
			return nil
		}
		return nil
	})
}
