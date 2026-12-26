package eval

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/bomtree/bomtree-system/internal/ref"
)

var allowedSourceHandlers = map[string]bool{
	"https":         true,
	"https_tarball": true,
	"git":           true,
	"oci":           true,
}

func baseBuiltins() starlark.StringDict {
	return starlark.StringDict{
		"feature":     starlark.NewBuiltin("feature", featureBuiltin),
		"source_spec": starlark.NewBuiltin("source_spec", sourceSpecBuiltin),
		"struct":      starlark.NewBuiltin("struct", starlarkstruct.Make),
	}
}

func featureBuiltin(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		def = false
		doc = ""
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"default?", &def,
		"doc?", &doc,
	); err != nil {
		return nil, err
	}
	return starlarkstruct.FromStringDict(starlark.String("feature"), starlark.StringDict{
		"default": starlark.Bool(def),
		"doc":     starlark.String(doc),
	}), nil
}

func sourceSpecBuiltin(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		handler     string
		url         string
		hash        string
		rev         string
		stripPrefix string
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"handler", &handler,
		"url", &url,
		"hash", &hash,
		"rev?", &rev,
		"strip_prefix?", &stripPrefix,
	); err != nil {
		return nil, err
	}
	if !allowedSourceHandlers[handler] {
		return nil, fmt.Errorf("source_spec(): unsupported handler %q (allowed: https, https_tarball, git, oci)", handler)
	}
	if url == "" {
		return nil, fmt.Errorf("source_spec(): url must not be empty")
	}
	if !hashRe.MatchString(hash) {
		return nil, fmt.Errorf("source_spec(): invalid hash %q (expected sha256:<hex> or blake3:<hex>)", hash)
	}
	if handler == "git" && rev == "" {
		return nil, fmt.Errorf("source_spec(): git handler requires rev")
	}
	return starlarkstruct.FromStringDict(starlark.String("source_spec"), starlark.StringDict{
		"handler":      starlark.String(handler),
		"url":          starlark.String(url),
		"hash":         starlark.String(hash),
		"rev":          starlark.String(rev),
		"strip_prefix": starlark.String(stripPrefix),
	}), nil
}

func selectVersion(defs []*PackageDef, pkg, reqVersion string) (*PackageDef, error) {
	if reqVersion == "" {
		if len(defs) == 1 {
			return defs[0], nil
		}
		var defaults []*PackageDef
		for _, d := range defs {
			if d.Default {
				defaults = append(defaults, d)
			}
		}
		if len(defaults) == 1 {
			return defaults[0], nil
		}
		if len(defaults) == 0 {
			return nil, fmt.Errorf("package %q has multiple versions (%s) and none is marked default = True", pkg, availableVersions(defs))
		}
		return nil, fmt.Errorf("package %q has multiple versions marked default = True", pkg)
	}

	// Exact version match first.
	for _, d := range defs {
		if d.Version == reqVersion {
			return d, nil
		}
	}
	// Alias match.
	var aliasMatches []*PackageDef
	for _, d := range defs {
		if target, ok := d.Aliases[reqVersion]; ok {
			for _, candidate := range defs {
				if candidate.Version == target {
					aliasMatches = append(aliasMatches, candidate)
					break
				}
			}
		}
	}
	if len(aliasMatches) == 1 {
		return aliasMatches[0], nil
	}
	if len(aliasMatches) > 1 {
		return nil, fmt.Errorf("package %q alias %q is ambiguous", pkg, reqVersion)
	}
	return nil, fmt.Errorf("package %q has no version or alias %q (available: %s)", pkg, reqVersion, availableVersions(defs))
}

func availableVersions(defs []*PackageDef) string {
	parts := make([]string, 0, len(defs))
	for _, d := range defs {
		label := d.Version
		if len(d.Aliases) > 0 {
			var keys []string
			for k := range d.Aliases {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			label += " (aliases: " + strings.Join(keys, ",") + ")"
		}
		if d.Default {
			label += " [default]"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, ", ")
}

func resolveFeatures(def *PackageDef, mods []ref.FeatureMod) (map[string]bool, error) {
	if len(def.Features) == 0 && len(mods) == 0 {
		return nil, nil
	}
	out := make(map[string]bool, len(def.Features))
	for name, fdef := range def.Features {
		out[name] = fdef.Default
	}
	for _, m := range mods {
		if _, ok := def.Features[m.Name]; !ok {
			var known []string
			for k := range def.Features {
				known = append(known, k)
			}
			sort.Strings(known)
			if len(known) == 0 {
				return nil, fmt.Errorf("unknown feature %q (package declares no features)", m.Name)
			}
			return nil, fmt.Errorf("unknown feature %q (available: %s)", m.Name, strings.Join(known, ", "))
		}
		out[m.Name] = m.Enabled
	}
	return out, nil
}

func buildContextStruct(name, version string, host, target Platform, features map[string]bool) *starlarkstruct.Struct {
	featDict := make(starlark.StringDict, len(features))
	for k, v := range features {
		featDict[k] = starlark.Bool(v)
	}
	hostStruct := starlarkstruct.FromStringDict(starlark.String("platform"), starlark.StringDict{
		"os":      starlark.String(host.OS),
		"arch":    starlark.String(host.Arch),
		"triplet": starlark.String(host.Triplet),
		"cc":      starlark.String(host.CC),
	})
	targetStruct := starlarkstruct.FromStringDict(starlark.String("platform"), starlark.StringDict{
		"os":      starlark.String(target.OS),
		"arch":    starlark.String(target.Arch),
		"triplet": starlark.String(target.Triplet),
		"cc":      starlark.String(target.CC),
	})
	ctx := starlarkstruct.FromStringDict(starlark.String("ctx"), starlark.StringDict{
		"name":     starlark.String(name),
		"version":  starlark.String(version),
		"host":     hostStruct,
		"target":   targetStruct,
		"features": starlarkstruct.FromStringDict(starlark.String("features"), featDict),
	})
	ctx.Freeze()
	return ctx
}

func evalStringList(thread *starlark.Thread, evalCtx *starlarkstruct.Struct, v starlark.Value, pkg, field string) ([]string, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	if fn, ok := v.(starlark.Callable); ok {
		res, err := starlark.Call(thread, fn, starlark.Tuple{evalCtx}, nil)
		if err != nil {
			return nil, fmt.Errorf("%s.%s callback error: %w", pkg, field, err)
		}
		v = res
	}
	return unpackStringList(pkg, field, v)
}

func evalStringValue(thread *starlark.Thread, evalCtx *starlarkstruct.Struct, v starlark.Value, pkg, field string) (string, error) {
	if v == nil || v == starlark.None {
		return "", nil
	}
	if fn, ok := v.(starlark.Callable); ok {
		res, err := starlark.Call(thread, fn, starlark.Tuple{evalCtx}, nil)
		if err != nil {
			return "", fmt.Errorf("%s.%s callback error: %w", pkg, field, err)
		}
		v = res
	}
	s, ok := v.(starlark.String)
	if !ok {
		return "", fmt.Errorf("%s.%s must be a string, got %s", pkg, field, v.Type())
	}
	return string(s), nil
}

func evalStringDict(thread *starlark.Thread, evalCtx *starlarkstruct.Struct, v starlark.Value, pkg, field string) (map[string]string, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	if fn, ok := v.(starlark.Callable); ok {
		res, err := starlark.Call(thread, fn, starlark.Tuple{evalCtx}, nil)
		if err != nil {
			return nil, fmt.Errorf("%s.%s callback error: %w", pkg, field, err)
		}
		v = res
	}
	return unpackStringDict(pkg, field, v)
}

var extraSrcKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func evalExtraSources(thread *starlark.Thread, evalCtx *starlarkstruct.Struct, v starlark.Value, pkg, field string) (map[string]SourceSpec, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	if fn, ok := v.(starlark.Callable); ok {
		res, err := starlark.Call(thread, fn, starlark.Tuple{evalCtx}, nil)
		if err != nil {
			return nil, fmt.Errorf("%s.%s callback error: %w", pkg, field, err)
		}
		v = res
	}
	if v == nil || v == starlark.None {
		return nil, nil
	}
	dict, ok := v.(*starlark.Dict)
	if !ok {
		return nil, fmt.Errorf("%s.%s must be a dict, got %s", pkg, field, v.Type())
	}
	if dict.Len() == 0 {
		return nil, nil
	}
	out := make(map[string]SourceSpec, dict.Len())
	for _, item := range dict.Items() {
		k, ok := item[0].(starlark.String)
		if !ok {
			return nil, fmt.Errorf("%s.%s keys must be strings, got %s", pkg, field, item[0].Type())
		}
		key := string(k)
		if !extraSrcKeyRe.MatchString(key) {
			return nil, fmt.Errorf("%s.%s: invalid key %q (must match ^[A-Za-z0-9][A-Za-z0-9._-]*$)", pkg, field, key)
		}
		spec, err := unpackSourceSpec(item[1])
		if err != nil {
			return nil, fmt.Errorf("%s.%s[%q]: %w", pkg, field, key, err)
		}
		out[key] = spec
	}
	return out, nil
}

func unpackSourceSpec(v starlark.Value) (SourceSpec, error) {
	st, ok := v.(*starlarkstruct.Struct)
	if !ok || st.Constructor() != starlark.String("source_spec") {
		return SourceSpec{}, fmt.Errorf("src must be created with source_spec() (via //lib/fetch.bt)")
	}
	handler, err := structStringField(st, "handler")
	if err != nil {
		return SourceSpec{}, err
	}
	url, err := structStringField(st, "url")
	if err != nil {
		return SourceSpec{}, err
	}
	hash, err := structStringField(st, "hash")
	if err != nil {
		return SourceSpec{}, err
	}
	rev, err := structStringField(st, "rev")
	if err != nil {
		return SourceSpec{}, err
	}
	strip, err := structStringField(st, "strip_prefix")
	if err != nil {
		return SourceSpec{}, err
	}
	return SourceSpec{
		Handler:     handler,
		URL:         url,
		Rev:         rev,
		Hash:        hash,
		StripPrefix: strip,
	}, nil
}

func unpackFeatures(v starlark.Value) (map[string]FeatureDef, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	dict, ok := v.(*starlark.Dict)
	if !ok {
		return nil, fmt.Errorf("features must be a dict, got %s", v.Type())
	}
	out := make(map[string]FeatureDef, dict.Len())
	for _, item := range dict.Items() {
		k, ok := item[0].(starlark.String)
		if !ok {
			return nil, fmt.Errorf("features keys must be strings, got %s", item[0].Type())
		}
		st, ok := item[1].(*starlarkstruct.Struct)
		if !ok || st.Constructor() != starlark.String("feature") {
			return nil, fmt.Errorf("features[%q] must be created with feature()", string(k))
		}
		defV, err := st.Attr("default")
		if err != nil {
			return nil, err
		}
		defBool, ok := defV.(starlark.Bool)
		if !ok {
			return nil, fmt.Errorf("features[%q].default must be a bool", string(k))
		}
		doc, err := structStringField(st, "doc")
		if err != nil {
			return nil, err
		}
		out[string(k)] = FeatureDef{
			Default: bool(defBool),
			Doc:     doc,
		}
	}
	return out, nil
}

func unpackStringList(owner, field string, v starlark.Value) ([]string, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	iterable, ok := v.(starlark.Iterable)
	if !ok {
		return nil, fmt.Errorf("%s.%s must be a list/tuple of strings, got %s", owner, field, v.Type())
	}
	// Reject bare strings masquerading as iterables.
	if _, isStr := v.(starlark.String); isStr {
		return nil, fmt.Errorf("%s.%s must be a list/tuple of strings, got string", owner, field)
	}
	iter := iterable.Iterate()
	defer iter.Done()
	var out []string
	var elem starlark.Value
	for iter.Next(&elem) {
		s, ok := elem.(starlark.String)
		if !ok {
			return nil, fmt.Errorf("%s.%s elements must be strings, got %s", owner, field, elem.Type())
		}
		out = append(out, string(s))
	}
	return out, nil
}

func unpackStringDict(owner, field string, v starlark.Value) (map[string]string, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	dict, ok := v.(*starlark.Dict)
	if !ok {
		return nil, fmt.Errorf("%s.%s must be a dict, got %s", owner, field, v.Type())
	}
	if dict.Len() == 0 {
		return nil, nil
	}
	out := make(map[string]string, dict.Len())
	for _, item := range dict.Items() {
		k, ok := item[0].(starlark.String)
		if !ok {
			return nil, fmt.Errorf("%s.%s keys must be strings, got %s", owner, field, item[0].Type())
		}
		val, ok := item[1].(starlark.String)
		if !ok {
			return nil, fmt.Errorf("%s.%s[%q] must be a string, got %s", owner, field, string(k), item[1].Type())
		}
		out[string(k)] = string(val)
	}
	return out, nil
}

func structStringField(st *starlarkstruct.Struct, name string) (string, error) {
	v, err := st.Attr(name)
	if err != nil {
		return "", err
	}
	s, ok := v.(starlark.String)
	if !ok {
		return "", fmt.Errorf("struct field %q must be a string, got %s", name, v.Type())
	}
	return string(s), nil
}
