package eval

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.starlark.net/starlark"

	"github.com/bomtree/bomtree-system/internal/repo"
)

// PackageSummary captures the evaluated metadata of a single declared package version.
type PackageSummary struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Kind        string            `json:"kind"`
	License     string            `json:"license,omitempty"`
	PURL        string            `json:"purl,omitempty"`
	Homepage    string            `json:"homepage,omitempty"`
	Maintainer  string            `json:"maintainer,omitempty"`
	Description string            `json:"description,omitempty"`
	Default     bool              `json:"default,omitempty"`
	Aliases     map[string]string `json:"aliases,omitempty"`
	Source      *SourceSpec       `json:"source,omitempty"`
	Patches     []string          `json:"patches,omitempty"`
	PatchedCVEs []string          `json:"patched_cves,omitempty"`
	IgnoredCVEs map[string]string `json:"ignored_cves,omitempty"`
	Outputs     []string          `json:"outputs,omitempty"`
	Features    []string          `json:"features,omitempty"`
	FilePath    string            `json:"file_path"`
}

// ListOptions controls which package trees are walked by ListPackages / ListDirPackages.
type ListOptions struct {
	IncludeSources bool
}

func shortSHA(s string) string {
	if len(s) >= 7 {
		return s[:7]
	}
	return s
}

// ListPackages evaluates every package file under pkgs/ (and optionally sources/)
// in rr.TreeDir and returns all declared package versions sorted deterministically.
func (e *Evaluator) ListPackages(rr repo.ResolvedRepo, opts ListOptions) ([]PackageSummary, error) {
	if rr.TreeDir == "" {
		return nil, fmt.Errorf("resolved repository %q has empty TreeDir", rr.URL)
	}

	var relPaths []string
	pkgsRoot := filepath.Join(rr.TreeDir, "pkgs")
	if info, err := os.Stat(pkgsRoot); err == nil && info.IsDir() {
		err := filepath.WalkDir(pkgsRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || d.Name() != "BUILD.bt" {
				return nil
			}
			rel, err := filepath.Rel(rr.TreeDir, p)
			if err != nil {
				return err
			}
			relPaths = append(relPaths, filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walking %s: %w", pkgsRoot, err)
		}
	}

	if opts.IncludeSources {
		sourcesRoot := filepath.Join(rr.TreeDir, "sources")
		if info, err := os.Stat(sourcesRoot); err == nil && info.IsDir() {
			err := filepath.WalkDir(sourcesRoot, func(p string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if d.IsDir() || !strings.HasSuffix(d.Name(), ".bt") {
					return nil
				}
				rel, err := filepath.Rel(rr.TreeDir, p)
				if err != nil {
					return err
				}
				relPaths = append(relPaths, filepath.ToSlash(rel))
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("walking %s: %w", sourcesRoot, err)
			}
		}
	}

	sort.Strings(relPaths)

	var out []PackageSummary
	for _, relPath := range relPaths {
		defs, err := e.loadPackageFile(rr, relPath)
		if err != nil {
			return nil, err
		}
		for _, def := range defs {
			summary := PackageSummary{
				Name:        def.Name,
				Version:     def.Version,
				Kind:        def.Kind,
				License:     def.License,
				PURL:        def.PURL,
				Homepage:    def.Homepage,
				Maintainer:  def.Maintainer,
				Description: def.Description,
				IgnoredCVEs: def.IgnoredCVEs,
				Default:     def.Default,
				FilePath:    relPath,
			}
			if len(def.Aliases) > 0 {
				aliases := make(map[string]string, len(def.Aliases))
				for k, v := range def.Aliases {
					aliases[k] = v
				}
				summary.Aliases = aliases
			}
			if def.Source.URL != "" || def.Source.Handler != "" {
				src := def.Source
				summary.Source = &src
			}
			if def.Patches != nil && def.Patches != starlark.None {
				if _, isCallable := def.Patches.(starlark.Callable); !isCallable {
					decls, err := unpackPatchDecls("package", "patches", def.Patches)
					if err != nil {
						return nil, fmt.Errorf("%s:%s: %w", def.Name, def.Version, err)
					}
					if len(decls) > 0 {
						patchNames := make([]string, len(decls))
						seenCVE := make(map[string]bool)
						var patchedCVEs []string
						for i, pd := range decls {
							patchNames[i] = pd.Name
							for _, id := range pd.Fixes {
								if !seenCVE[id] {
									seenCVE[id] = true
									patchedCVEs = append(patchedCVEs, id)
								}
							}
						}
						summary.Patches = patchNames
						if len(patchedCVEs) > 0 {
							sort.Strings(patchedCVEs)
							summary.PatchedCVEs = patchedCVEs
						}
					}
				}
			}
			if len(def.Outputs) > 0 {
				outputs := make([]string, len(def.Outputs))
				copy(outputs, def.Outputs)
				summary.Outputs = outputs
			}
			if len(def.Features) > 0 {
				features := make([]string, 0, len(def.Features))
				for k := range def.Features {
					features = append(features, k)
				}
				sort.Strings(features)
				summary.Features = features
			}
			out = append(out, summary)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].FilePath < out[j].FilePath
	})

	return out, nil
}

// ListDirPackages evaluates all declared packages in a local Bomtree package repository directory.
func ListDirPackages(treeDir string, opts ListOptions) ([]PackageSummary, error) {
	absDir, err := filepath.Abs(treeDir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("not a directory: %s", absDir)
	}
	ev := NewEvaluator(nil, HostPlatform(), HostPlatform(), nil, nil)
	rr := repo.ResolvedRepo{
		URL:       "file://" + filepath.ToSlash(absDir),
		CommitSHA: "working-tree",
		TreeDir:   absDir,
	}
	return ev.ListPackages(rr, opts)
}
