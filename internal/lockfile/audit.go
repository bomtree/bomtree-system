package lockfile

import (
	"encoding/json"
	"os"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
)

// Advisory describes a vulnerability advisory matched against locked package nodes.
type Advisory struct {
	ID               string   `json:"id"`
	Package          string   `json:"package"`
	Severity         string   `json:"severity,omitempty"`
	Summary          string   `json:"summary,omitempty"`
	AffectedVersions []string `json:"affected_versions,omitempty"` // empty matches all versions
}

// Finding reports a matched vulnerable package plus its reverse dependency impact.
type Finding struct {
	AdvisoryID       string    `json:"advisory_id,omitempty"`
	Severity         string    `json:"severity,omitempty"`
	Summary          string    `json:"summary,omitempty"`
	TargetID         string    `json:"target_id"`
	TargetPackage    string    `json:"target_package"`
	TargetVersion    string    `json:"target_version"`
	DirectDependents []WhyEdge `json:"direct_dependents,omitempty"`
	AffectedRoots    []string  `json:"affected_roots,omitempty"`
}

// ReadAdvisories loads a JSON array of Advisory records from path.
func ReadAdvisories(path string) ([]Advisory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Advisory
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ToGraph reconstructs an *eval.Graph from a Lockfile so SBOM exporters and tools
// can operate directly on pinned system.lock / bomtree.lock files without re-evaluating Git.
func ToGraph(lf *Lockfile) *eval.Graph {
	repos := make(map[string]repo.ResolvedRepo, len(lf.Repos))
	for k, lr := range lf.Repos {
		repos[k] = repo.ResolvedRepo{
			Alias:        lr.Alias,
			URL:          lr.URL,
			Rev:          lr.Rev,
			CommitPrefix: lr.CommitPrefix,
			CommitSHA:    lr.CommitSHA,
		}
	}

	var roots []string
	rootSeen := make(map[string]bool)
	addRoot := func(id string) {
		if !rootSeen[id] {
			rootSeen[id] = true
			roots = append(roots, id)
		}
	}
	for _, id := range lf.System {
		addRoot(id)
	}
	if len(roots) == 0 {
		var shellNames []string
		for name := range lf.Shells {
			shellNames = append(shellNames, name)
		}
		sort.Strings(shellNames)
		for _, name := range shellNames {
			for _, id := range lf.Shells[name] {
				addRoot(id)
			}
		}
		var imageNames []string
		for name := range lf.Images {
			imageNames = append(imageNames, name)
		}
		sort.Strings(imageNames)
		for _, name := range imageNames {
			for _, id := range lf.Images[name] {
				addRoot(id)
			}
		}
	}

	nodes := make(map[string]*eval.Node, len(lf.Packages))
	for id, n := range lf.Packages {
		nodes[id] = n
	}

	return &eval.Graph{
		Roots:     roots,
		Nodes:     nodes,
		Repos:     repos,
		Overrides: append([]eval.OverrideRule(nil), lf.Overrides...),
	}
}

// Audit matches advisories against lf.Packages and traces transitive reverse dependencies
// up to every impacted root in lf.System and lf.Shells.
func Audit(lf *Lockfile, advisories []Advisory) []Finding {
	revIndex := buildReverseIndex(lf)
	rootSet := collectAllRoots(lf)

	var nodeIDs []string
	for id := range lf.Packages {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	var findings []Finding
	for _, adv := range advisories {
		for _, id := range nodeIDs {
			n := lf.Packages[id]
			if !matchesPkgName(n.Package, adv.Package) {
				continue
			}
			if !matchesAffectedVersion(n.Version, adv.AffectedVersions) {
				continue
			}
			direct := Why(lf, n.Package+":"+n.Version)
			roots := transitiveAffectedRoots(id, revIndex, rootSet, lf)
			findings = append(findings, Finding{
				AdvisoryID:       adv.ID,
				Severity:         adv.Severity,
				Summary:          adv.Summary,
				TargetID:         id,
				TargetPackage:    n.Package,
				TargetVersion:    n.Version,
				DirectDependents: direct,
				AffectedRoots:    roots,
			})
		}
	}
	return findings
}

// AuditQueries checks ad-hoc package[:version] queries against lf.Packages and traces
// impacted roots and direct dependents.
func AuditQueries(lf *Lockfile, queries []string) []Finding {
	advs := make([]Advisory, 0, len(queries))
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if _, after, ok := strings.Cut(q, "#"); ok {
			q = after
		}
		pkg, ver, hasVer := strings.Cut(q, ":")
		adv := Advisory{
			ID:      "QUERY:" + q,
			Package: pkg,
		}
		if hasVer && ver != "" {
			adv.AffectedVersions = []string{ver}
		}
		advs = append(advs, adv)
	}
	return Audit(lf, advs)
}

func matchesPkgName(pkg, pattern string) bool {
	return pkg == pattern || strings.HasSuffix(pkg, "/"+pattern)
}

func matchesAffectedVersion(ver string, affected []string) bool {
	if len(affected) == 0 {
		return true
	}
	for _, a := range affected {
		if a == "*" || a == ver {
			return true
		}
	}
	return false
}

func buildReverseIndex(lf *Lockfile) map[string][]string {
	rev := make(map[string][]string)
	for fromID, n := range lf.Packages {
		for _, dep := range n.BuildDeps {
			rev[dep] = append(rev[dep], fromID)
		}
		for _, dep := range n.RuntimeDeps {
			rev[dep] = append(rev[dep], fromID)
		}
		for _, dep := range n.SourceDeps {
			rev[dep] = append(rev[dep], fromID)
		}
	}
	return rev
}

func collectAllRoots(lf *Lockfile) map[string]bool {
	roots := make(map[string]bool)
	for _, id := range lf.System {
		roots[id] = true
	}
	for _, list := range lf.Shells {
		for _, id := range list {
			roots[id] = true
		}
	}
	for _, list := range lf.Images {
		for _, id := range list {
			roots[id] = true
		}
	}
	return roots
}

func transitiveAffectedRoots(startID string, revIndex map[string][]string, rootSet map[string]bool, lf *Lockfile) []string {
	visited := map[string]bool{startID: true}
	queue := []string{startID}
	roots := make(map[string]bool)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if rootSet[cur] {
			if n, ok := lf.Packages[cur]; ok {
				roots[n.Package+":"+n.Version] = true
			}
		}
		for _, parent := range revIndex[cur] {
			if !visited[parent] {
				visited[parent] = true
				queue = append(queue, parent)
			}
		}
	}
	var out []string
	for r := range roots {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
