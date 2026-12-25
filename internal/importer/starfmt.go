package importer

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"go.starlark.net/syntax"
)

// VersionSpec represents a single source version entry inside a .star file.
type VersionSpec struct {
	Handler     string
	URL         string
	Rev         string
	Hash        string
	StripPrefix string
}

// SourceFile represents the canonical AST-parsed content of a multi-version source .star file.
type SourceFile struct {
	HelperModule string // e.g. "//lib/go.star" or "//lib/rust.star"
	HelperFunc   string // e.g. "go_module_versions" or "crate_versions"
	Name         string
	License      string
	Versions     map[string]VersionSpec
}

var starOpts = &syntax.FileOptions{
	Set:             true,
	While:           false,
	Recursion:       false,
	TopLevelControl: true,
}

// MergeAndWriteSourceFile parses any existing .star file at dst using go.starlark.net/syntax
// so manually curated licenses and existing versions are preserved, merges incoming versions,
// validates the formatted Starlark output parses cleanly, and writes it atomically.
func MergeAndWriteSourceFile(dst string, incoming SourceFile) (added, preserved int, err error) {
	merged := SourceFile{
		HelperModule: incoming.HelperModule,
		HelperFunc:   incoming.HelperFunc,
		Name:         incoming.Name,
		License:      incoming.License,
		Versions:     make(map[string]VersionSpec),
	}

	if raw, readErr := os.ReadFile(dst); readErr == nil {
		existing, parseErr := parseSourceFileAST(dst, raw, incoming.HelperFunc)
		if parseErr != nil {
			return 0, 0, fmt.Errorf("parsing existing %s: %w", dst, parseErr)
		}
		if existing.License != "" {
			merged.License = existing.License
		}
		for v, spec := range existing.Versions {
			merged.Versions[v] = spec
			preserved++
		}
	}

	for v, spec := range incoming.Versions {
		if _, exists := merged.Versions[v]; !exists {
			added++
		}
		merged.Versions[v] = spec
	}
	if merged.License == "" {
		merged.License = "NOASSERTION"
	}

	formatted := formatSourceFile(merged)
	if _, err := starOpts.Parse(dst, formatted, 0); err != nil {
		return 0, 0, fmt.Errorf("internal error: generated invalid Starlark for %s: %w", dst, err)
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".import-*")
	if err != nil {
		return 0, 0, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(formatted); err != nil {
		_ = tmp.Close()
		return 0, 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, 0, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return 0, 0, err
	}
	cleanup = false
	return added, preserved, nil
}

func parseSourceFileAST(filename string, src []byte, helperFunc string) (*SourceFile, error) {
	f, err := starOpts.Parse(filename, src, 0)
	if err != nil {
		return nil, err
	}
	out := &SourceFile{
		HelperFunc: helperFunc,
		Versions:   make(map[string]VersionSpec),
	}

	for _, stmt := range f.Stmts {
		exprStmt, ok := stmt.(*syntax.ExprStmt)
		if !ok {
			continue
		}
		call, ok := exprStmt.X.(*syntax.CallExpr)
		if !ok {
			continue
		}
		ident, ok := call.Fn.(*syntax.Ident)
		if !ok || ident.Name != helperFunc {
			continue
		}
		for _, arg := range call.Args {
			kw, ok := arg.(*syntax.BinaryExpr)
			if !ok || kw.Op != syntax.EQ {
				continue
			}
			keyIdent, ok := kw.X.(*syntax.Ident)
			if !ok {
				continue
			}
			switch keyIdent.Name {
			case "name":
				if s, ok := literalString(kw.Y); ok {
					out.Name = s
				}
			case "license":
				if s, ok := literalString(kw.Y); ok {
					out.License = s
				}
			case "versions":
				dict, ok := kw.Y.(*syntax.DictExpr)
				if !ok {
					return nil, fmt.Errorf("versions must be a dict literal")
				}
				for _, entry := range dict.List {
					de, ok := entry.(*syntax.DictEntry)
					if !ok {
						continue
					}
					ver, ok := literalString(de.Key)
					if !ok {
						continue
					}
					spec, err := parseVersionCall(de.Value)
					if err != nil {
						return nil, fmt.Errorf("version %q: %w", ver, err)
					}
					out.Versions[ver] = spec
				}
			}
		}
	}
	return out, nil
}

func parseVersionCall(expr syntax.Expr) (VersionSpec, error) {
	call, ok := expr.(*syntax.CallExpr)
	if !ok {
		return VersionSpec{}, fmt.Errorf("expected fetcher call expression")
	}
	fnIdent, ok := call.Fn.(*syntax.Ident)
	if !ok {
		return VersionSpec{}, fmt.Errorf("expected simple fetcher function name")
	}
	spec := VersionSpec{Handler: fnIdent.Name}

	posArgs := []string{}
	for _, arg := range call.Args {
		if kw, ok := arg.(*syntax.BinaryExpr); ok && kw.Op == syntax.EQ {
			ki, ok := kw.X.(*syntax.Ident)
			if !ok {
				continue
			}
			val, ok := literalString(kw.Y)
			if !ok {
				continue
			}
			switch ki.Name {
			case "url":
				spec.URL = val
			case "rev":
				spec.Rev = val
			case "hash":
				spec.Hash = val
			case "strip_prefix":
				spec.StripPrefix = val
			}
		} else if s, ok := literalString(arg); ok {
			posArgs = append(posArgs, s)
		}
	}
	// Map positional args matching lib/fetch.star signatures.
	switch spec.Handler {
	case "https", "oci":
		if spec.URL == "" && len(posArgs) >= 1 {
			spec.URL = posArgs[0]
		}
		if spec.Hash == "" && len(posArgs) >= 2 {
			spec.Hash = posArgs[1]
		}
	case "https_tarball":
		if spec.URL == "" && len(posArgs) >= 1 {
			spec.URL = posArgs[0]
		}
		if spec.Hash == "" && len(posArgs) >= 2 {
			spec.Hash = posArgs[1]
		}
		if spec.StripPrefix == "" && len(posArgs) >= 3 {
			spec.StripPrefix = posArgs[2]
		}
	case "git":
		if spec.URL == "" && len(posArgs) >= 1 {
			spec.URL = posArgs[0]
		}
		if spec.Rev == "" && len(posArgs) >= 2 {
			spec.Rev = posArgs[1]
		}
		if spec.Hash == "" && len(posArgs) >= 3 {
			spec.Hash = posArgs[2]
		}
	}
	return spec, nil
}

func literalString(expr syntax.Expr) (string, bool) {
	lit, ok := expr.(*syntax.Literal)
	if !ok || lit.Token != syntax.STRING {
		return "", false
	}
	if s, ok := lit.Value.(string); ok {
		return s, true
	}
	return "", false
}

func formatSourceFile(sf SourceFile) string {
	handlerSet := make(map[string]bool)
	for _, spec := range sf.Versions {
		handlerSet[spec.Handler] = true
	}
	handlers := make([]string, 0, len(handlerSet))
	for h := range handlerSet {
		handlers = append(handlers, strconv.Quote(h))
	}
	sort.Strings(handlers)

	var vers []string
	for v := range sf.Versions {
		vers = append(vers, v)
	}
	sort.Strings(vers)

	var b strings.Builder
	if len(handlers) > 0 {
		fmt.Fprintf(&b, "load(\"//lib/fetch.star\", %s)\n", strings.Join(handlers, ", "))
	}
	fmt.Fprintf(&b, "load(%s, %s)\n\n", strconv.Quote(sf.HelperModule), strconv.Quote(sf.HelperFunc))
	fmt.Fprintf(&b, "%s(\n", sf.HelperFunc)
	fmt.Fprintf(&b, "    name = %s,\n", strconv.Quote(sf.Name))
	fmt.Fprintf(&b, "    license = %s,\n", strconv.Quote(sf.License))
	b.WriteString("    versions = {\n")
	for _, v := range vers {
		sp := sf.Versions[v]
		fmt.Fprintf(&b, "        %s: %s(\n", strconv.Quote(v), sp.Handler)
		fmt.Fprintf(&b, "            url = %s,\n", strconv.Quote(sp.URL))
		if sp.Rev != "" {
			fmt.Fprintf(&b, "            rev = %s,\n", strconv.Quote(sp.Rev))
		}
		fmt.Fprintf(&b, "            hash = %s,\n", strconv.Quote(sp.Hash))
		if sp.StripPrefix != "" {
			fmt.Fprintf(&b, "            strip_prefix = %s,\n", strconv.Quote(sp.StripPrefix))
		}
		b.WriteString("        ),\n")
	}
	b.WriteString("    },\n")
	b.WriteString(")\n")
	return b.String()
}
