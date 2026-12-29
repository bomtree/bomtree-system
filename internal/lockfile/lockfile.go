package lockfile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
)

const CurrentVersion = 1

// LockedRepo records a pinned repository revision and its exact resolved 40-char commit SHA.
type LockedRepo struct {
	Alias        string `json:"alias,omitempty"`
	URL          string `json:"url"`
	Rev          string `json:"rev,omitempty"`
	CommitPrefix string `json:"commit_prefix,omitempty"`
	CommitSHA    string `json:"commit_sha"`
}

// Lockfile is the canonical serialized bomtree.lock / system.lock format.
type Lockfile struct {
	Version   int                   `json:"version"`
	Repos     map[string]LockedRepo `json:"repos"`
	Overrides []eval.OverrideRule   `json:"overrides,omitempty"`
	Shells    map[string][]string   `json:"shells,omitempty"`
	Images    map[string][]string   `json:"images,omitempty"`
	System    []string              `json:"system,omitempty"`
	Packages  map[string]*eval.Node `json:"packages"`
}

// WhyEdge describes a reverse dependency edge from a dependent package to the queried package.
type WhyEdge struct {
	TargetID      string `json:"target_id"`
	TargetPackage string `json:"target_package"`
	TargetVersion string `json:"target_version"`
	FromID        string `json:"from_id"`
	FromPackage   string `json:"from_package"`
	FromVersion   string `json:"from_version"`
	Kind          string `json:"kind"` // "build", "runtime", or "source"
}

// FromGraph constructs a Lockfile from resolved repository pins, workspace metadata, and an evaluated Graph.
func FromGraph(
	repos map[string]repo.ResolvedRepo,
	overrides []eval.OverrideRule,
	shells map[string][]string,
	systemRoots []string,
	g *eval.Graph,
) *Lockfile {
	lockedRepos := make(map[string]LockedRepo, len(repos)+len(g.Repos))
	for _, rr := range g.Repos {
		key := rr.Alias
		if key == "" {
			key = rr.URL
		}
		lockedRepos[key] = LockedRepo{
			Alias:        rr.Alias,
			URL:          rr.URL,
			Rev:          rr.Rev,
			CommitPrefix: rr.CommitPrefix,
			CommitSHA:    rr.CommitSHA,
		}
	}
	for k, rr := range repos {
		lockedRepos[k] = LockedRepo{
			Alias:        rr.Alias,
			URL:          rr.URL,
			Rev:          rr.Rev,
			CommitPrefix: rr.CommitPrefix,
			CommitSHA:    rr.CommitSHA,
		}
	}

	pkgs := make(map[string]*eval.Node, len(g.Nodes))
	for id, node := range g.Nodes {
		pkgs[id] = node
	}

	return &Lockfile{
		Version:   CurrentVersion,
		Repos:     lockedRepos,
		Overrides: append([]eval.OverrideRule(nil), overrides...),
		Shells:    shells,
		System:    systemRoots,
		Packages:  pkgs,
	}
}

// Write serializes lf as deterministic indented JSON and writes it atomically to path.
func Write(path string, lf *Lockfile) error {
	if lf == nil {
		return fmt.Errorf("cannot write nil lockfile")
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling lockfile: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bomtree-lock-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Read parses a lockfile from disk.
func Read(path string) (*Lockfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lf Lockfile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("parsing lockfile %s: %w", path, err)
	}
	if lf.Version != CurrentVersion {
		return nil, fmt.Errorf("unsupported lockfile version %d (expected %d)", lf.Version, CurrentVersion)
	}
	return &lf, nil
}

// Why finds all reverse-dependency edges targeting pkgQuery (matched as "<pkg>", "<pkg>:<ver>", or full node ID).
func Why(lf *Lockfile, pkgQuery string) []WhyEdge {
	if lf == nil || pkgQuery == "" {
		return nil
	}

	query := pkgQuery
	if _, after, ok := strings.Cut(pkgQuery, "#"); ok {
		query = after
	}
	targetPkg, targetVer, hasVer := strings.Cut(query, ":")
	matches := func(n *eval.Node) bool {
		if n.ID == pkgQuery {
			return true
		}
		if n.Package != targetPkg {
			return false
		}
		if hasVer && n.Version != targetVer {
			return false
		}
		return true
	}

	targetIDs := make(map[string]*eval.Node)
	for id, node := range lf.Packages {
		if matches(node) {
			targetIDs[id] = node
		}
	}
	if len(targetIDs) == 0 {
		return nil
	}

	var edges []WhyEdge
	checkList := func(from *eval.Node, ids []string, kind string) {
		for _, depID := range ids {
			if target, ok := targetIDs[depID]; ok {
				edges = append(edges, WhyEdge{
					TargetID:      target.ID,
					TargetPackage: target.Package,
					TargetVersion: target.Version,
					FromID:        from.ID,
					FromPackage:   from.Package,
					FromVersion:   from.Version,
					Kind:          kind,
				})
			}
		}
	}

	for _, node := range lf.Packages {
		checkList(node, node.BuildDeps, "build")
		checkList(node, node.RuntimeDeps, "runtime")
		if len(node.OutputDeps) > 0 {
			seenRuntime := make(map[string]bool, len(node.RuntimeDeps))
			for _, id := range node.RuntimeDeps {
				seenRuntime[id] = true
			}
			var extra []string
			for _, deps := range node.OutputDeps {
				for _, d := range deps {
					if d.NodeID != "" && !seenRuntime[d.NodeID] {
						seenRuntime[d.NodeID] = true
						extra = append(extra, d.NodeID)
					}
				}
			}
			checkList(node, extra, "runtime")
		}
		checkList(node, node.SourceDeps, "source")
	}

	sort.Slice(edges, func(i, j int) bool {
		if edges[i].TargetID != edges[j].TargetID {
			return edges[i].TargetID < edges[j].TargetID
		}
		if edges[i].FromPackage != edges[j].FromPackage {
			return edges[i].FromPackage < edges[j].FromPackage
		}
		if edges[i].FromVersion != edges[j].FromVersion {
			return edges[i].FromVersion < edges[j].FromVersion
		}
		return edges[i].Kind < edges[j].Kind
	})
	return edges
}
