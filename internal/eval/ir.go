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

// Node is the canonical Build IR representation of a resolved package target.
type Node struct {
	ID             string                `json:"id"`
	Kind           string                `json:"kind"` // "source" or "binary"
	RepoURL        string                `json:"repo_url"`
	CommitSHA      string                `json:"commit_sha"`
	Package        string                `json:"package"`
	Version        string                `json:"version"`
	License        string                `json:"license"`
	PURL           string                `json:"purl,omitempty"`
	Homepage       string                `json:"homepage,omitempty"`
	Maintainer     string                `json:"maintainer,omitempty"`
	Description    string                `json:"description,omitempty"`
	HostOS         string                `json:"host_os"`
	HostArch       string                `json:"host_arch"`
	TargetOS       string                `json:"target_os"`
	TargetArch     string                `json:"target_arch"`
	Features       map[string]bool       `json:"features,omitempty"`
	Outputs        []string              `json:"outputs,omitempty"`
	Source         SourceSpec            `json:"source"`
	ExtraSources   map[string]SourceSpec `json:"extra_sources,omitempty"`
	Patches        []PatchSpec           `json:"patches,omitempty"`
	BuildDeps      []string              `json:"build_deps,omitempty"`
	RuntimeDeps    []string              `json:"runtime_deps,omitempty"`
	SourceDeps     []string              `json:"source_deps,omitempty"`
	BuildCmd       string                `json:"build_cmd,omitempty"`
	TestCmd        string                `json:"test_cmd,omitempty"`
	Env            map[string]string     `json:"env,omitempty"`
	OverriddenFrom string                `json:"overridden_from,omitempty"`
	InputHash      string                `json:"input_hash"`
}

// Graph is the resolved dependency DAG returned by Starlark evaluation.
type Graph struct {
	Roots     []string                     `json:"roots"`
	Nodes     map[string]*Node             `json:"nodes"`
	Repos     map[string]repo.ResolvedRepo `json:"repos"`
	Overrides []OverrideRule               `json:"overrides,omitempty"`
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
		Kind         string                `json:"kind"`
		Package      string                `json:"package"`
		Version      string                `json:"version"`
		HostOS       string                `json:"host_os"`
		HostArch     string                `json:"host_arch"`
		TargetOS     string                `json:"target_os"`
		TargetArch   string                `json:"target_arch"`
		Features     []string              `json:"features,omitempty"`
		Outputs      []string              `json:"outputs,omitempty"`
		Source       SourceSpec            `json:"source"`
		ExtraSources map[string]SourceSpec `json:"extra_sources,omitempty"`
		Patches      []patchHashInput      `json:"patches,omitempty"`
		BuildDeps    []string              `json:"build_deps,omitempty"`
		RuntimeDeps  []string              `json:"runtime_deps,omitempty"`
		SourceDeps   []string              `json:"source_deps,omitempty"`
		BuildCmd     string                `json:"build_cmd,omitempty"`
		TestCmd      string                `json:"test_cmd,omitempty"`
		Env          map[string]string     `json:"env,omitempty"`
	}{
		Kind:         n.Kind,
		Package:      n.Package,
		Version:      n.Version,
		HostOS:       n.HostOS,
		HostArch:     n.HostArch,
		TargetOS:     n.TargetOS,
		TargetArch:   n.TargetArch,
		Features:     enabledFeatures,
		Outputs:      outputs,
		Source:       n.Source,
		ExtraSources: n.ExtraSources,
		Patches:      patchHashes,
		BuildDeps:    buildHashes,
		RuntimeDeps:  runtimeHashes,
		SourceDeps:   sourceHashes,
		BuildCmd:     n.BuildCmd,
		TestCmd:      n.TestCmd,
		Env:          n.Env,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling input hash payload for %q: %w", n.ID, err)
	}
	sum := sha256.Sum256(raw)
	n.InputHash = "sha256:" + hex.EncodeToString(sum[:])
	return nil
}
