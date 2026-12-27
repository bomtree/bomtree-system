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

// ExportCycloneDX emits a deterministic CycloneDX 1.6 JSON document covering every
// package, build tool, runtime library, and first-class source dependency in g.
func ExportCycloneDX(g *eval.Graph, st *store.Store, opts Options) ([]byte, error) {
	if g == nil {
		return nil, fmt.Errorf("cannot export SBOM for nil graph")
	}
	opts = opts.normalize()

	nodeIDs := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	components := make([]map[string]any, 0, len(nodeIDs))
	dependencies := make([]map[string]any, 0, len(nodeIDs))

	for _, id := range nodeIDs {
		n := g.Nodes[id]
		compType := "application"
		if n.Kind == "source" {
			compType = "library"
		}

		hashes := []map[string]string{}
		if n.Source.Hash != "" {
			hashes = append(hashes, map[string]string{
				"alg":     "SHA-256",
				"content": store.TrimHashPrefix(n.Source.Hash),
			})
		}
		outHash := lookupOutputHash(st, n.InputHash)
		if outHash != "" {
			hashes = append(hashes, map[string]string{
				"alg":     "SHA-256",
				"content": store.TrimHashPrefix(outHash),
			})
		}

		props := []map[string]string{
			{"name": "bomtree:kind", "value": n.Kind},
			{"name": "bomtree:repo", "value": n.RepoURL},
			{"name": "bomtree:commit", "value": n.CommitSHA},
			{"name": "bomtree:arch", "value": n.TargetArch},
			{"name": "bomtree:input_hash", "value": n.InputHash},
		}
		if feats := ref.FormatEnabledFeatures(n.Features); feats != "" {
			props = append(props, map[string]string{"name": "bomtree:features", "value": feats})
		}
		if outHash != "" {
			props = append(props, map[string]string{"name": "bomtree:output_hash", "value": outHash})
		}
		var extraKeys []string
		if len(n.ExtraSources) > 0 {
			extraKeys = make([]string, 0, len(n.ExtraSources))
			for k := range n.ExtraSources {
				extraKeys = append(extraKeys, k)
			}
			sort.Strings(extraKeys)
			for _, k := range extraKeys {
				spec := n.ExtraSources[k]
				if spec.Hash != "" {
					props = append(props, map[string]string{"name": "bomtree:extra_source:" + k, "value": spec.Hash})
				}
			}
		}
		for _, p := range n.Patches {
			if p.SHA256 != "" {
				props = append(props, map[string]string{"name": "bomtree:patch:" + p.Name, "value": p.SHA256})
				if len(p.Fixes) > 0 {
					props = append(props, map[string]string{"name": "bomtree:patch_fixes:" + p.Name, "value": strings.Join(p.Fixes, ",")})
				}
			}
		}

		comp := map[string]any{
			"bom-ref":    n.ID,
			"type":       compType,
			"name":       n.Package,
			"version":    n.Version,
			"hashes":     hashes,
			"properties": props,
		}
		if n.PURL != "" {
			comp["purl"] = n.PURL
		}
		if n.Description != "" {
			comp["description"] = n.Description
		}
		if n.License != "" {
			comp["licenses"] = []map[string]any{
				{"expression": n.License},
			}
		}
		var extRefs []map[string]string
		if n.Source.URL != "" {
			extRefs = append(extRefs, map[string]string{"type": "distribution", "url": n.Source.URL})
		}
		for _, k := range extraKeys {
			spec := n.ExtraSources[k]
			if spec.URL != "" {
				extRefs = append(extRefs, map[string]string{"type": "distribution", "url": spec.URL, "comment": "extra_source:" + k})
			}
		}
		if n.Homepage != "" {
			extRefs = append(extRefs, map[string]string{"type": "website", "url": n.Homepage})
		}
		if len(extRefs) > 0 {
			comp["externalReferences"] = extRefs
		}
		components = append(components, comp)

		seen := make(map[string]bool)
		var depRefs []string
		for _, list := range [][]string{n.BuildDeps, n.RuntimeDeps, n.SourceDeps} {
			for _, depID := range list {
				if !seen[depID] {
					seen[depID] = true
					depRefs = append(depRefs, depID)
				}
			}
		}
		sort.Strings(depRefs)
		dependencies = append(dependencies, map[string]any{
			"ref":       n.ID,
			"dependsOn": depRefs,
		})
	}

	rootSum := sha256.Sum256([]byte(fmt.Sprintf("%v", nodeIDs)))
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", hex.EncodeToString(rootSum[0:4]), hex.EncodeToString(rootSum[4:6]), hex.EncodeToString(rootSum[6:8]), hex.EncodeToString(rootSum[8:10]), hex.EncodeToString(rootSum[10:16])),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": opts.Created,
			"tools": map[string]any{
				"components": []map[string]string{
					{"type": "application", "name": "bomtree", "version": opts.ToolVersion},
				},
			},
		},
		"components":   components,
		"dependencies": dependencies,
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
