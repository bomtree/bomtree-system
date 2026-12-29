package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/bomtree/bomtree-system/internal/ref"
	"github.com/bomtree/bomtree-system/internal/repo"
)

// SourceSpec describes a Phase 1 audited fetch input.
type SourceSpec struct {
	Handler     string `json:"handler"`
	URL         string `json:"url"`
	Rev         string `json:"rev,omitempty"`
	Hash        string `json:"hash"`
	StripPrefix string `json:"strip_prefix,omitempty"`
	// SkipUnsafeSymlinks makes https_tarball skip (with a warning) symlinks whose
	// target is absolute or escapes the tree, instead of failing the fetch.
	SkipUnsafeSymlinks bool `json:"skip_unsafe_symlinks,omitempty"`
}

// PatchSpec describes a unified diff patch file applied to a package's source tree
// before compilation.
type PatchSpec struct {
	Name    string   `json:"name"`
	Path    string   `json:"path,omitempty"`
	SHA256  string   `json:"sha256"`
	Fixes   []string `json:"fixes,omitempty"`
	Content string   `json:"-"` // raw patch text; omitted from JSON so eval output stays compact
}

// FeatureDef declares a package feature flag and its default value.
type FeatureDef struct {
	Default bool   `json:"default"`
	Doc     string `json:"doc,omitempty"`
}

// OverrideRule rewrites matching package references across the dependency graph.
type OverrideRule struct {
	Target      string `json:"target"`
	Replacement string `json:"replacement"`
}

// DepRef references a specific output split of a dependency node,
// or a sibling output of the current node when NodeID is empty.
type DepRef struct {
	NodeID string `json:"node_id,omitempty"`
	Output string `json:"output,omitempty"` // empty means "out"
}

// Node is the canonical Build IR representation of a resolved package target.
type Node struct {
	ID                string                `json:"id"`
	Kind              string                `json:"kind"` // "source", "binary", or "meta"
	RepoURL           string                `json:"repo_url"`
	CommitSHA         string                `json:"commit_sha"`
	Package           string                `json:"package"`
	Version           string                `json:"version"`
	License           string                `json:"license"`
	PURL              string                `json:"purl,omitempty"`
	Homepage          string                `json:"homepage,omitempty"`
	Maintainer        string                `json:"maintainer,omitempty"`
	Description       string                `json:"description,omitempty"`
	HostOS            string                `json:"host_os"`
	HostArch          string                `json:"host_arch"`
	TargetOS          string                `json:"target_os"`
	TargetArch        string                `json:"target_arch"`
	Features          map[string]bool       `json:"features,omitempty"`
	Outputs           []string              `json:"outputs,omitempty"`
	Source            SourceSpec            `json:"source"`
	ExtraSources      map[string]SourceSpec `json:"extra_sources,omitempty"`
	Patches           []PatchSpec           `json:"patches,omitempty"`
	BuildDeps         []string              `json:"build_deps,omitempty"`
	BuildDepOutputs   map[string][]string   `json:"build_dep_outputs,omitempty"`
	RuntimeDeps       []string              `json:"runtime_deps,omitempty"`
	RuntimeDepOutputs map[string][]string   `json:"runtime_dep_outputs,omitempty"`
	OutputDeps        map[string][]DepRef   `json:"output_deps,omitempty"`
	SourceDeps        []string              `json:"source_deps,omitempty"`
	BuildCmd          string                `json:"build_cmd,omitempty"`
	TestCmd           string                `json:"test_cmd,omitempty"`
	Env               map[string]string     `json:"env,omitempty"`
	OverriddenFrom    string                `json:"overridden_from,omitempty"`
	InputHash         string                `json:"input_hash"`
}

// Graph is the resolved dependency DAG returned by Starlark evaluation.
type Graph struct {
	Roots       []string                     `json:"roots"`
	RootOutputs []string                     `json:"root_outputs,omitempty"`
	Nodes       map[string]*Node             `json:"nodes"`
	Repos       map[string]repo.ResolvedRepo `json:"repos"`
	Overrides   []OverrideRule               `json:"overrides,omitempty"`
}

// RootOutput returns the requested output split for g.Roots[i], defaulting to "out".
func (g *Graph) RootOutput(i int) string {
	if g != nil && i >= 0 && i < len(g.RootOutputs) && g.RootOutputs[i] != "" {
		return g.RootOutputs[i]
	}
	return "out"
}

// HasOutput reports whether n declares the given output split.
// For binary nodes with an empty Outputs list, "out" is implicitly declared.
func (n *Node) HasOutput(name string) bool {
	if n == nil || name == "" {
		return false
	}
	if len(n.Outputs) == 0 {
		return (n.Kind == "binary" || n.Kind == "meta") && name == "out"
	}
	for _, o := range n.Outputs {
		if o == name {
			return true
		}
	}
	return false
}

// RuntimeOutputNames returns declared outputs excluding "dev", "doc", "debug", and "src",
// with "out" first (if present) and any remaining splits sorted deterministically.
func (n *Node) RuntimeOutputNames() []string {
	if n == nil {
		return nil
	}
	if len(n.Outputs) == 0 {
		if n.Kind == "binary" || n.Kind == "meta" {
			return []string{"out"}
		}
		return nil
	}
	hasOut := false
	var others []string
	seen := make(map[string]bool, len(n.Outputs))
	for _, o := range n.Outputs {
		if seen[o] {
			continue
		}
		seen[o] = true
		switch o {
		case "dev", "doc", "debug", "src":
			continue
		case "out":
			hasOut = true
		default:
			others = append(others, o)
		}
	}
	sort.Strings(others)
	out := make([]string, 0, len(others)+1)
	if hasOut {
		out = append(out, "out")
	}
	out = append(out, others...)
	return out
}

// RuntimeDepSplits returns the requested output splits for depID in RuntimeDeps, defaulting to ["out"].
func (n *Node) RuntimeDepSplits(depID string) []string {
	if n != nil && n.RuntimeDepOutputs != nil {
		if splits, ok := n.RuntimeDepOutputs[depID]; ok && len(splits) > 0 {
			return splits
		}
	}
	return []string{"out"}
}

// BuildDepSplits returns the requested output splits for depID in BuildDeps, defaulting to ["out"].
func (n *Node) BuildDepSplits(depID string) []string {
	if n != nil && n.BuildDepOutputs != nil {
		if splits, ok := n.BuildDepOutputs[depID]; ok && len(splits) > 0 {
			return splits
		}
	}
	return []string{"out"}
}

// RuntimeOutputsFor returns the runtime dependency references for the given output split.
// If OutputDeps contains an explicit entry for output (even an empty slice), it is returned.
// Otherwise it falls back to RuntimeDeps with RuntimeDepOutputs applied.
func (n *Node) RuntimeOutputsFor(output string) []DepRef {
	if n == nil {
		return nil
	}
	if output == "" {
		output = "out"
	}
	if n.OutputDeps != nil {
		if deps, ok := n.OutputDeps[output]; ok {
			return deps
		}
	}
	if len(n.RuntimeDeps) == 0 {
		return nil
	}
	out := make([]DepRef, 0, len(n.RuntimeDeps))
	for _, depID := range n.RuntimeDeps {
		for _, split := range n.RuntimeDepSplits(depID) {
			out = append(out, DepRef{NodeID: depID, Output: split})
		}
	}
	return out
}

// AllDepNodeIDs returns a deduplicated deterministic list of all dependency node IDs
// referenced by BuildDeps, RuntimeDeps, SourceDeps, and external OutputDeps entries.
func (n *Node) AllDepNodeIDs() []string {
	if n == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, id := range n.BuildDeps {
		add(id)
	}
	for _, id := range n.RuntimeDeps {
		add(id)
	}
	for _, id := range n.SourceDeps {
		add(id)
	}
	if len(n.OutputDeps) > 0 {
		keys := make([]string, 0, len(n.OutputDeps))
		for k := range n.OutputDeps {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, d := range n.OutputDeps[k] {
				if d.NodeID != "" {
					add(d.NodeID)
				}
			}
		}
	}
	return out
}

// MakeNodeID builds the canonical unique identifier for a resolved Node.
func MakeNodeID(repoURL, commitSHA, pkg, version string, features map[string]bool, targetOS, targetArch string) string {
	return fmt.Sprintf("%s@%s#%s:%s%s@%s-%s",
		repoURL, commitSHA, pkg, version, ref.FormatEnabledFeatures(features), targetOS, targetArch)
}

// ComputeInputHash deterministically computes the input_hash of a Node from its
// canonical build-relevant fields and the InputHashes of its resolved dependencies.
func (n *Node) ComputeInputHash(nodes map[string]*Node) error {
	depHashes := func(ids []string) ([]string, error) {
		if len(ids) == 0 {
			return nil, nil
		}
		out := make([]string, len(ids))
		for i, id := range ids {
			child, ok := nodes[id]
			if !ok {
				return nil, fmt.Errorf("missing dependency node %q for %q", id, n.ID)
			}
			if child.InputHash == "" {
				return nil, fmt.Errorf("dependency node %q has empty input_hash", id)
			}
			out[i] = child.InputHash
		}
		return out, nil
	}

	depOutputHashes := func(m map[string][]string) (map[string][]string, error) {
		if len(m) == 0 {
			return nil, nil
		}
		out := make(map[string][]string, len(m))
		for id, splits := range m {
			child, ok := nodes[id]
			if !ok {
				return nil, fmt.Errorf("missing dependency node %q for %q", id, n.ID)
			}
			if child.InputHash == "" {
				return nil, fmt.Errorf("dependency node %q has empty input_hash", id)
			}
			cp := append([]string(nil), splits...)
			sort.Strings(cp)
			out[child.InputHash] = cp
		}
		return out, nil
	}

	buildHashes, err := depHashes(n.BuildDeps)
	if err != nil {
		return err
	}
	runtimeHashes, err := depHashes(n.RuntimeDeps)
	if err != nil {
		return err
	}
	sourceHashes, err := depHashes(n.SourceDeps)
	if err != nil {
		return err
	}
	buildOutHashes, err := depOutputHashes(n.BuildDepOutputs)
	if err != nil {
		return err
	}
	runtimeOutHashes, err := depOutputHashes(n.RuntimeDepOutputs)
	if err != nil {
		return err
	}

	var outputDepHashes map[string][]DepRef
	if len(n.OutputDeps) > 0 {
		outputDepHashes = make(map[string][]DepRef, len(n.OutputDeps))
		for outName, deps := range n.OutputDeps {
			refs := make([]DepRef, len(deps))
			for i, d := range deps {
				if d.NodeID == "" {
					refs[i] = DepRef{Output: d.Output}
					continue
				}
				child, ok := nodes[d.NodeID]
				if !ok {
					return fmt.Errorf("missing dependency node %q for %q", d.NodeID, n.ID)
				}
				if child.InputHash == "" {
					return fmt.Errorf("dependency node %q has empty input_hash", d.NodeID)
				}
				refs[i] = DepRef{NodeID: child.InputHash, Output: d.Output}
			}
			outputDepHashes[outName] = refs
		}
	}

	var enabledFeatures []string
	for k, v := range n.Features {
		if v {
			enabledFeatures = append(enabledFeatures, k)
		}
	}
	sort.Strings(enabledFeatures)

	outputs := make([]string, len(n.Outputs))
	copy(outputs, n.Outputs)
	sort.Strings(outputs)

	type patchHashInput struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	}
	var patchHashes []patchHashInput
	if len(n.Patches) > 0 {
		patchHashes = make([]patchHashInput, len(n.Patches))
		for i, p := range n.Patches {
			patchHashes[i] = patchHashInput{Name: p.Name, SHA256: p.SHA256}
		}
	}

	// encoding/json marshals maps with sorted keys, guaranteeing deterministic bytes.
	payload := struct {
		Kind              string                `json:"kind"`
		Package           string                `json:"package"`
		Version           string                `json:"version"`
		HostOS            string                `json:"host_os"`
		HostArch          string                `json:"host_arch"`
		TargetOS          string                `json:"target_os"`
		TargetArch        string                `json:"target_arch"`
		Features          []string              `json:"features,omitempty"`
		Outputs           []string              `json:"outputs,omitempty"`
		Source            SourceSpec            `json:"source"`
		ExtraSources      map[string]SourceSpec `json:"extra_sources,omitempty"`
		Patches           []patchHashInput      `json:"patches,omitempty"`
		BuildDeps         []string              `json:"build_deps,omitempty"`
		BuildDepOutputs   map[string][]string   `json:"build_dep_outputs,omitempty"`
		RuntimeDeps       []string              `json:"runtime_deps,omitempty"`
		RuntimeDepOutputs map[string][]string   `json:"runtime_dep_outputs,omitempty"`
		OutputDeps        map[string][]DepRef   `json:"output_deps,omitempty"`
		SourceDeps        []string              `json:"source_deps,omitempty"`
		BuildCmd          string                `json:"build_cmd,omitempty"`
		TestCmd           string                `json:"test_cmd,omitempty"`
		Env               map[string]string     `json:"env,omitempty"`
	}{
		Kind:              n.Kind,
		Package:           n.Package,
		Version:           n.Version,
		HostOS:            n.HostOS,
		HostArch:          n.HostArch,
		TargetOS:          n.TargetOS,
		TargetArch:        n.TargetArch,
		Features:          enabledFeatures,
		Outputs:           outputs,
		Source:            n.Source,
		ExtraSources:      n.ExtraSources,
		Patches:           patchHashes,
		BuildDeps:         buildHashes,
		BuildDepOutputs:   buildOutHashes,
		RuntimeDeps:       runtimeHashes,
		RuntimeDepOutputs: runtimeOutHashes,
		OutputDeps:        outputDepHashes,
		SourceDeps:        sourceHashes,
		BuildCmd:          n.BuildCmd,
		TestCmd:           n.TestCmd,
		Env:               n.Env,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling input hash payload for %q: %w", n.ID, err)
	}
	sum := sha256.Sum256(raw)
	n.InputHash = "sha256:" + hex.EncodeToString(sum[:])
	return nil
}
