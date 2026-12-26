package eval

import (
	"fmt"
	"os"
	"sort"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"

	"github.com/bomtree/bomtree-system/internal/ref"
)

// RepoDecl represents a repository declaration from repos = { ... } in bomtree.bt.
type RepoDecl struct {
	Alias        string `json:"alias"`
	URL          string `json:"url"`
	Rev          string `json:"rev,omitempty"`
	CommitPrefix string `json:"commit_prefix,omitempty"`
}

// ShellDecl represents a shell(...) declaration in bomtree.bt.
type ShellDecl struct {
	Name     string            `json:"name"`
	Packages []string          `json:"packages"`
	Env      map[string]string `json:"env,omitempty"`
}

// ImageDecl represents an image(...) declaration in bomtree.bt.
type ImageDecl struct {
	Name         string            `json:"name"`
	Packages     []string          `json:"packages"`
	Outputs      []string          `json:"outputs,omitempty"`
	Targets      []string          `json:"targets,omitempty"`
	Tag          string            `json:"tag,omitempty"`
	Entrypoint   []string          `json:"entrypoint,omitempty"`
	Cmd          []string          `json:"cmd,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	WorkingDir   string            `json:"workdir,omitempty"`
	User         string            `json:"user,omitempty"`
	ExposedPorts []string          `json:"exposed_ports,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Overlay      string            `json:"overlay,omitempty"`
}

// SystemDecl represents a system(...) declaration in system.bt.
type SystemDecl struct {
	Packages []string          `json:"packages"`
	Profile  string            `json:"profile,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
}

// WorkspaceConfig holds the evaluated contents of bomtree.bt or system.bt.
type WorkspaceConfig struct {
	Repos     map[string]RepoDecl
	Overrides []OverrideRule
	Shells    map[string]ShellDecl
	Images    map[string]ImageDecl
	System    *SystemDecl
}

var pureFileOptions = &syntax.FileOptions{
	Set:             true,
	While:           false,
	Recursion:       false,
	TopLevelControl: true,
}

// EvalWorkspace evaluates a bomtree.bt / system.bt / repos.bt file using pure starlark-go.
func EvalWorkspace(path string) (*WorkspaceConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return EvalWorkspaceSource(path, data)
}

// EvalWorkspaceSource evaluates workspace Starlark source bytes.
func EvalWorkspaceSource(filename string, src []byte) (*WorkspaceConfig, error) {
	cfg := &WorkspaceConfig{
		Repos:  make(map[string]RepoDecl),
		Shells: make(map[string]ShellDecl),
		Images: make(map[string]ImageDecl),
	}

	repoBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var url, rev, commitPrefix string
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"url", &url,
			"rev?", &rev,
			"commit_prefix?", &commitPrefix,
		); err != nil {
			return nil, err
		}
		if url == "" {
			return nil, fmt.Errorf("repo(): url must not be empty")
		}
		// Allow inline tag+prefix in rev (e.g. rev = "v2026.12@9f86d08").
		if rev != "" {
			parsedRev, parsedPrefix, err := ref.ParseRevAndPrefix(rev)
			if err != nil {
				return nil, fmt.Errorf("repo(): %w", err)
			}
			if parsedPrefix != "" {
				if commitPrefix != "" && commitPrefix != parsedPrefix {
					return nil, fmt.Errorf("repo(): conflicting commit_prefix %q and inline prefix %q", commitPrefix, parsedPrefix)
				}
				rev = parsedRev
				commitPrefix = parsedPrefix
			}
		}
		if commitPrefix != "" && !ref.IsHexSHA(commitPrefix) {
			return nil, fmt.Errorf("repo(): invalid commit_prefix %q: must be 4-40 lowercase hex chars", commitPrefix)
		}
		return starlarkstruct.FromStringDict(starlark.String("repo"), starlark.StringDict{
			"url":           starlark.String(url),
			"rev":           starlark.String(rev),
			"commit_prefix": starlark.String(commitPrefix),
		}), nil
	}

	overrideBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var target, replacement string
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"target", &target,
			"replacement", &replacement,
		); err != nil {
			return nil, err
		}
		if target == "" || replacement == "" {
			return nil, fmt.Errorf("override(): target and replacement are required")
		}
		return starlarkstruct.FromStringDict(starlark.String("override"), starlark.StringDict{
			"target":      starlark.String(target),
			"replacement": starlark.String(replacement),
		}), nil
	}

	shellBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var (
			name   string
			pkgsV  starlark.Value = starlark.None
			envV   starlark.Value = starlark.None
		)
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"name", &name,
			"packages?", &pkgsV,
			"env?", &envV,
		); err != nil {
			return nil, err
		}
		if name == "" {
			return nil, fmt.Errorf("shell(): name must not be empty")
		}
		if _, dup := cfg.Shells[name]; dup {
			return nil, fmt.Errorf("shell(): duplicate shell %q", name)
		}
		pkgs, err := unpackStringList(fn.Name(), "packages", pkgsV)
		if err != nil {
			return nil, err
		}
		env, err := unpackStringDict(fn.Name(), "env", envV)
		if err != nil {
			return nil, err
		}
		cfg.Shells[name] = ShellDecl{
			Name:     name,
			Packages: pkgs,
			Env:      env,
		}
		return starlark.None, nil
	}

	systemBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var (
			pkgsV   starlark.Value = starlark.None
			profile                = "workstation"
			envV    starlark.Value = starlark.None
		)
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"packages?", &pkgsV,
			"profile?", &profile,
			"env?", &envV,
		); err != nil {
			return nil, err
		}
		if cfg.System != nil {
			return nil, fmt.Errorf("system(): declared more than once")
		}
		pkgs, err := unpackStringList(fn.Name(), "packages", pkgsV)
		if err != nil {
			return nil, err
		}
		env, err := unpackStringDict(fn.Name(), "env", envV)
		if err != nil {
			return nil, err
		}
		cfg.System = &SystemDecl{
			Packages: pkgs,
			Profile:  profile,
			Env:      env,
		}
		return starlark.None, nil
	}

	imageBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var (
			name       string
			pkgsV      starlark.Value = starlark.None
			outputsV   starlark.Value = starlark.None
			targetsV   starlark.Value = starlark.None
			tag        string
			entryV     starlark.Value = starlark.None
			cmdV       starlark.Value = starlark.None
			envV       starlark.Value = starlark.None
			workdir    string
			user       string
			portsV     starlark.Value = starlark.None
			labelsV    starlark.Value = starlark.None
			overlay    string
		)
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"name", &name,
			"packages?", &pkgsV,
			"outputs?", &outputsV,
			"targets?", &targetsV,
			"tag?", &tag,
			"entrypoint?", &entryV,
			"cmd?", &cmdV,
			"env?", &envV,
			"workdir?", &workdir,
			"user?", &user,
			"exposed_ports?", &portsV,
			"labels?", &labelsV,
			"overlay?", &overlay,
		); err != nil {
			return nil, err
		}
		if name == "" {
			return nil, fmt.Errorf("image(): name must not be empty")
		}
		if _, dup := cfg.Images[name]; dup {
			return nil, fmt.Errorf("image(): duplicate image %q", name)
		}
		pkgs, err := unpackStringList(fn.Name(), "packages", pkgsV)
		if err != nil {
			return nil, err
		}
		outputs, err := unpackStringList(fn.Name(), "outputs", outputsV)
		if err != nil {
			return nil, err
		}
		targets, err := unpackStringList(fn.Name(), "targets", targetsV)
		if err != nil {
			return nil, err
		}
		for i, t := range targets {
			p, err := ParseArch(t)
			if err != nil {
				return nil, fmt.Errorf("image(%q): targets[%d]: %w", name, i, err)
			}
			targets[i] = p.Arch
		}
		entrypoint, err := unpackStringList(fn.Name(), "entrypoint", entryV)
		if err != nil {
			return nil, err
		}
		cmd, err := unpackStringList(fn.Name(), "cmd", cmdV)
		if err != nil {
			return nil, err
		}
		env, err := unpackStringDict(fn.Name(), "env", envV)
		if err != nil {
			return nil, err
		}
		ports, err := unpackStringList(fn.Name(), "exposed_ports", portsV)
		if err != nil {
			return nil, err
		}
		labels, err := unpackStringDict(fn.Name(), "labels", labelsV)
		if err != nil {
			return nil, err
		}
		cfg.Images[name] = ImageDecl{
			Name:         name,
			Packages:     pkgs,
			Outputs:      outputs,
			Targets:      targets,
			Tag:          tag,
			Entrypoint:   entrypoint,
			Cmd:          cmd,
			Env:          env,
			WorkingDir:   workdir,
			User:         user,
			ExposedPorts: ports,
			Labels:       labels,
			Overlay:      overlay,
		}
		return starlark.None, nil
	}

	predeclared := starlark.StringDict{
		"repo":     starlark.NewBuiltin("repo", repoBuiltin),
		"override": starlark.NewBuiltin("override", overrideBuiltin),
		"shell":    starlark.NewBuiltin("shell", shellBuiltin),
		"image":    starlark.NewBuiltin("image", imageBuiltin),
		"system":   starlark.NewBuiltin("system", systemBuiltin),
	}

	thread := &starlark.Thread{
		Name: "workspace:" + filename,
		Load: func(_ *starlark.Thread, module string) (starlark.StringDict, error) {
			return nil, fmt.Errorf("load(%q) is not permitted in workspace files", module)
		},
	}

	globals, err := starlark.ExecFileOptions(pureFileOptions, thread, filename, src, predeclared)
	if err != nil {
		return nil, fmt.Errorf("evaluating workspace %s: %w", filename, err)
	}

	if reposV, ok := globals["repos"]; ok {
		dict, ok := reposV.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("workspace %s: 'repos' must be a dict", filename)
		}
		for _, item := range dict.Items() {
			k, ok := item[0].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("workspace %s: 'repos' keys must be strings", filename)
			}
			st, ok := item[1].(*starlarkstruct.Struct)
			if !ok || st.Constructor() != starlark.String("repo") {
				return nil, fmt.Errorf("workspace %s: repos[%q] must be created with repo()", filename, string(k))
			}
			url, err := structStringField(st, "url")
			if err != nil {
				return nil, err
			}
			rev, err := structStringField(st, "rev")
			if err != nil {
				return nil, err
			}
			prefix, err := structStringField(st, "commit_prefix")
			if err != nil {
				return nil, err
			}
			cfg.Repos[string(k)] = RepoDecl{
				Alias:        string(k),
				URL:          url,
				Rev:          rev,
				CommitPrefix: prefix,
			}
		}
	}

	if ovV, ok := globals["overrides"]; ok {
		list, ok := ovV.(*starlark.List)
		if !ok {
			return nil, fmt.Errorf("workspace %s: 'overrides' must be a list", filename)
		}
		for i := 0; i < list.Len(); i++ {
			st, ok := list.Index(i).(*starlarkstruct.Struct)
			if !ok || st.Constructor() != starlark.String("override") {
				return nil, fmt.Errorf("workspace %s: overrides[%d] must be created with override()", filename, i)
			}
			target, err := structStringField(st, "target")
			if err != nil {
				return nil, err
			}
			replacement, err := structStringField(st, "replacement")
			if err != nil {
				return nil, err
			}
			cfg.Overrides = append(cfg.Overrides, OverrideRule{
				Target:      target,
				Replacement: replacement,
			})
		}
	}

	return cfg, nil
}

// SortedShellNames returns shell names in deterministic sorted order.
func (c *WorkspaceConfig) SortedShellNames() []string {
	names := make([]string, 0, len(c.Shells))
	for k := range c.Shells {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// SortedImageNames returns image names in deterministic sorted order.
func (c *WorkspaceConfig) SortedImageNames() []string {
	names := make([]string, 0, len(c.Images))
	for k := range c.Images {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Aliases returns a map of alias -> URL for configuring a repo.Manager.
func (c *WorkspaceConfig) Aliases() map[string]string {
	out := make(map[string]string, len(c.Repos))
	for alias, decl := range c.Repos {
		out[alias] = decl.URL
	}
	return out
}
