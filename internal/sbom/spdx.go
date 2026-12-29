package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/ref"
	"github.com/bomtree/bomtree-system/internal/store"
)

const (
	DefaultToolVersion = "0.1.0"
	DefaultNamespace   = "https://bomtree.org/spdx"
	DefaultCreated     = "1970-01-01T00:00:00Z"
)

// Options configures deterministic SBOM generation.
type Options struct {
	ToolVersion string
	Namespace   string
	Created     string
}

func (o Options) normalize() Options {
	if o.ToolVersion == "" {
		o.ToolVersion = DefaultToolVersion
	}
	if o.Namespace == "" {
		o.Namespace = DefaultNamespace
	}
	if o.Created == "" {
		o.Created = DefaultCreated
	}
	return o
}

func nodeSpdxID(ns string, n *eval.Node) string {
	sum := sha256.Sum256([]byte(n.ID))
	return fmt.Sprintf("%s/pkg/%s-%s", strings.TrimRight(ns, "/"), store.SafeName(n.Package), hex.EncodeToString(sum[:])[:16])
}

func lookupOutputHash(st *store.Store, inputHash string) string {
	if st == nil || inputHash == "" {
		return ""
	}
	r, err := st.ReadRealisation(inputHash)
	if err != nil {
		return ""
	}
	if h, ok := r.Outputs["out"]; ok {
		return h
	}
	return ""
}

// ExportSPDX3 emits a deterministic SPDX 3.0.1 JSON-LD document covering every package,
// compiler/build tool, runtime library, and first-class source dependency in g.
func ExportSPDX3(g *eval.Graph, st *store.Store, opts Options) ([]byte, error) {
	if g == nil {
		return nil, fmt.Errorf("cannot export SBOM for nil graph")
	}
	opts = opts.normalize()
	ns := strings.TrimRight(opts.Namespace, "/")

	creationID := "_:creationinfo"
	agentID := ns + "/agent/bomtree"
	sbomID := ns + "/sbom/closure"

	graph := make([]map[string]any, 0, len(g.Nodes)*2+4)
	graph = append(graph, map[string]any{
		"@id":          creationID,
		"type":         "CreationInfo",
		"specVersion":  "3.0.1",
		"created":      opts.Created,
		"createdBy":    []string{agentID},
		"createdUsing": []string{agentID},
		"comment":      "Generated deterministically by Bomtree " + opts.ToolVersion,
	})
	graph = append(graph, map[string]any{
		"@id":          agentID,
		"type":         "SoftwareAgent",
		"creationInfo": creationID,
		"name":         "bomtree " + opts.ToolVersion,
	})

	// Sort node IDs deterministically.
	nodeIDs := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	rootSpdxIDs := make([]string, 0, len(g.Roots))
	for _, rid := range g.Roots {
		if n, ok := g.Nodes[rid]; ok {
			rootSpdxIDs = append(rootSpdxIDs, nodeSpdxID(ns, n))
		}
	}
	sort.Strings(rootSpdxIDs)

	elemIDs := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		elemIDs = append(elemIDs, nodeSpdxID(ns, g.Nodes[id]))
	}
	graph = append(graph, map[string]any{
		"spdxId":       sbomID,
		"type":         "software_Sbom",
		"creationInfo": creationID,
		"name":         "bomtree-sbom",
		"sbomType":     []string{"build", "analyzed"},
		"rootElement":  rootSpdxIDs,
		"element":      elemIDs,
	})

	for _, id := range nodeIDs {
		n := g.Nodes[id]
		pkgID := nodeSpdxID(ns, n)

		purpose := "application"
		if n.Kind == "source" {
			purpose = "source"
		}

		hashes := []map[string]any{}
		if n.Source.Hash != "" {
			hashes = append(hashes, map[string]any{
				"type":      "Hash",
				"algorithm": "sha256",
				"hashValue": store.TrimHashPrefix(n.Source.Hash),
				"comment":   "source",
			})
		}
		if len(n.ExtraSources) > 0 {
			extraKeys := make([]string, 0, len(n.ExtraSources))
			for k := range n.ExtraSources {
				extraKeys = append(extraKeys, k)
			}
			sort.Strings(extraKeys)
			for _, k := range extraKeys {
				spec := n.ExtraSources[k]
				if spec.Hash != "" {
					hashes = append(hashes, map[string]any{
						"type":      "Hash",
						"algorithm": "sha256",
						"hashValue": store.TrimHashPrefix(spec.Hash),
						"comment":   "extra_source:" + k,
					})
				}
			}
		}
		for _, p := range n.Patches {
			if p.SHA256 != "" {
				comment := "bomtree:patch:" + p.Name
				if len(p.Fixes) > 0 {
					comment += " (fixes: " + strings.Join(p.Fixes, ", ") + ")"
				}
				hashes = append(hashes, map[string]any{
					"type":      "Hash",
					"algorithm": "sha256",
					"hashValue": store.TrimHashPrefix(p.SHA256),
					"comment":   comment,
				})
			}
		}
		if n.InputHash != "" {
			hashes = append(hashes, map[string]any{
				"type":      "Hash",
				"algorithm": "sha256",
				"hashValue": store.TrimHashPrefix(n.InputHash),
				"comment":   "bomtree:input_hash",
			})
		}
		if outHash := lookupOutputHash(st, n.InputHash); outHash != "" {
			hashes = append(hashes, map[string]any{
				"type":      "Hash",
				"algorithm": "sha256",
				"hashValue": store.TrimHashPrefix(outHash),
				"comment":   "bomtree:output_hash",
			})
		}

		pkg := map[string]any{
			"spdxId":                    pkgID,
			"type":                      "software_Package",
			"creationInfo":              creationID,
			"name":                      n.Package,
			"software_packageVersion":   n.Version,
			"software_primaryPurpose":   purpose,
			"software_downloadLocation": n.Source.URL,
			"verifiedUsing":             hashes,
			"comment": fmt.Sprintf("repo=%s commit=%s arch=%s features=%s",
				n.RepoURL, n.CommitSHA, n.TargetArch, ref.FormatEnabledFeatures(n.Features)),
		}
		if n.PURL != "" {
			pkg["software_packageUrl"] = n.PURL
		}
		if n.License != "" {
			pkg["software_declaredLicense"] = n.License
		}
		if n.Homepage != "" {
			pkg["software_homePage"] = n.Homepage
		}
		if n.Description != "" {
			pkg["summary"] = n.Description
		}
		graph = append(graph, pkg)
	}

	// Emit typed Relationship elements in deterministic order.
	addRels := func(from *eval.Node, depIDs []string, relType string) {
		if len(depIDs) == 0 {
			return
		}
		toIDs := make([]string, 0, len(depIDs))
		for _, depID := range depIDs {
			if dep, ok := g.Nodes[depID]; ok {
				toIDs = append(toIDs, nodeSpdxID(ns, dep))
			}
		}
		sort.Strings(toIDs)
		if len(toIDs) == 0 {
			return
		}
		fromID := nodeSpdxID(ns, from)
		relHash := sha256.Sum256([]byte(fromID + "|" + relType))
		graph = append(graph, map[string]any{
			"spdxId":           fmt.Sprintf("%s/rel/%s-%s", ns, relType, hex.EncodeToString(relHash[:])[:12]),
			"type":             "Relationship",
			"creationInfo":     creationID,
			"relationshipType": relType,
			"from":             fromID,
			"to":               toIDs,
		})
	}

	for _, id := range nodeIDs {
		n := g.Nodes[id]
		rtDeps := n.RuntimeDeps
		if len(n.OutputDeps) > 0 {
			seen := make(map[string]bool, len(rtDeps))
			for _, d := range rtDeps {
				seen[d] = true
			}
			rtDeps = append([]string(nil), rtDeps...)
			for _, list := range n.OutputDeps {
				for _, d := range list {
					if d.NodeID != "" && !seen[d.NodeID] {
						seen[d.NodeID] = true
						rtDeps = append(rtDeps, d.NodeID)
					}
				}
			}
		}
		addRels(n, rtDeps, "dependsOn")
		addRels(n, n.BuildDeps, "buildTool")
		addRels(n, n.SourceDeps, "staticallyLinks")
	}

	doc := map[string]any{
		"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
		"@graph":   graph,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
