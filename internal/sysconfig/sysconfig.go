package sysconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.starlark.net/syntax"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/ref"
)

const defaultSystemStar = `repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "main"),
}

system(
    profile = "workstation",
    packages = [],
)
`

var fileOpts = &syntax.FileOptions{
	Set:             true,
	While:           false,
	Recursion:       false,
	TopLevelControl: true,
}

// AddPackages parses system.bt at path (initializing a default template if missing),
// appends any new refs not already present in system(packages = [...]), validates the
// updated Starlark file with eval.EvalWorkspaceSource, and returns the new bytes.
func AddPackages(path string, refs []string) (added []string, updated []byte, err error) {
	src, err := readOrDefault(path)
	if err != nil {
		return nil, nil, err
	}
	return editSystemPackages(path, src, func(existing []string) ([]string, []string, error) {
		seen := make(map[string]bool, len(existing))
		for _, p := range existing {
			seen[p] = true
		}
		out := append([]string(nil), existing...)
		var addedList []string
		for _, r := range refs {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			if _, err := ref.Parse(r); err != nil {
				return nil, nil, fmt.Errorf("invalid package reference %q: %w", r, err)
			}
			if seen[r] {
				continue
			}
			seen[r] = true
			out = append(out, r)
			addedList = append(addedList, r)
		}
		return out, addedList, nil
	})
}

// RemovePackages removes entries matching any query in queries from system(packages = [...]).
// A query matches either an exact package ref or the package name after '#' (ignoring :version and [features]).
func RemovePackages(path string, queries []string) (removed []string, updated []byte, err error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return editSystemPackages(path, src, func(existing []string) ([]string, []string, error) {
		var out []string
		var removedList []string
		for _, entry := range existing {
			if matchesAnyQuery(entry, queries) {
				removedList = append(removedList, entry)
				continue
			}
			out = append(out, entry)
		}
		return out, removedList, nil
	})
}

// WriteAtomic writes updated system.bt bytes atomically.
func WriteAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".system-star-*")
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
	if err := tmp.Chmod(0o644); err != nil {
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

func readOrDefault(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []byte(defaultSystemStar), nil
		}
		return nil, err
	}
	return data, nil
}

func matchesAnyQuery(entry string, queries []string) bool {
	parsedEntry, entryErr := ref.Parse(entry)
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if entry == q {
			return true
		}
		if entryErr == nil {
			// Match bare package name (e.g. "nginx" or "go-mod/golang.org/x/crypto").
			if parsedEntry.Package == q {
				return true
			}
			// Match "<pkg>:<ver>" shorthand.
			if parsedEntry.Version != "" && parsedEntry.Package+":"+parsedEntry.Version == q {
				return true
			}
			// Match parsed ref ignoring features/rev if not specified.
			if pq, err := ref.Parse(q); err == nil {
				if pq.Package == parsedEntry.Package &&
					(pq.Version == "" || pq.Version == parsedEntry.Version) {
					return true
				}
			}
		}
	}
	return false
}

func editSystemPackages(filename string, src []byte, mutate func([]string) (next, changed []string, err error)) ([]string, []byte, error) {
	// Parse current workspace to get authoritative package list and verify syntax.
	ws, err := eval.EvalWorkspaceSource(filename, src)
	if err != nil {
		return nil, nil, err
	}
	var existing []string
	if ws.System != nil {
		existing = ws.System.Packages
	}
	next, changed, err := mutate(existing)
	if err != nil {
		return nil, nil, err
	}
	// Preserve deterministic order? Keep existing order with additions appended.
	if len(changed) == 0 && ws.System != nil {
		return nil, src, nil
	}

	updated, err := replaceSystemPackagesAST(filename, src, next)
	if err != nil {
		return nil, nil, err
	}
	// Validate edited Starlark evaluates cleanly before returning.
	if _, err := eval.EvalWorkspaceSource(filename, updated); err != nil {
		return nil, nil, fmt.Errorf("edited %s failed validation: %w", filename, err)
	}
	return changed, updated, nil
}

func replaceSystemPackagesAST(filename string, src []byte, packages []string) ([]byte, error) {
	file, err := fileOpts.Parse(filename, src, 0)
	if err != nil {
		return nil, err
	}

	lineOffsets := buildLineOffsets(src)
	posToOffset := func(p syntax.Position) int {
		if p.Line <= 0 || int(p.Line) > len(lineOffsets) {
			return -1
		}
		off := lineOffsets[p.Line-1] + int(p.Col) - 1
		if off < 0 || off > len(src) {
			return -1
		}
		return off
	}

	var sysCall *syntax.CallExpr
	for _, stmt := range file.Stmts {
		es, ok := stmt.(*syntax.ExprStmt)
		if !ok {
			continue
		}
		ce, ok := es.X.(*syntax.CallExpr)
		if !ok {
			continue
		}
		id, ok := ce.Fn.(*syntax.Ident)
		if ok && id.Name == "system" {
			sysCall = ce
			break
		}
	}

	formattedList := formatPackageList(packages, "    ")
	if sysCall == nil {
		var sb strings.Builder
		sb.Write(src)
		if len(src) > 0 && src[len(src)-1] != '\n' {
			sb.WriteByte('\n')
		}
		if len(src) > 0 {
			sb.WriteByte('\n')
		}
		fmt.Fprintf(&sb, "system(\n    profile = \"workstation\",\n    packages = %s,\n)\n", formattedList)
		return []byte(sb.String()), nil
	}

	// Find packages = [...] keyword argument span.
	for _, arg := range sysCall.Args {
		bin, ok := arg.(*syntax.BinaryExpr)
		if !ok || bin.Op != syntax.EQ {
			continue
		}
		id, ok := bin.X.(*syntax.Ident)
		if !ok || id.Name != "packages" {
			continue
		}
		startPos, endPos := bin.Y.Span()
		startOff := posToOffset(startPos)
		endOff := posToOffset(endPos)
		if startOff < 0 || endOff < startOff {
			return nil, fmt.Errorf("could not compute byte span for packages list in %s", filename)
		}
		var sb strings.Builder
		sb.Write(src[:startOff])
		sb.WriteString(formattedList)
		sb.Write(src[endOff:])
		return []byte(sb.String()), nil
	}

	// system(...) exists without a packages= argument; rewrite system(...) preserving other kwargs.
	startPos, endPos := sysCall.Span()
	startOff := posToOffset(startPos)
	endOff := posToOffset(endPos)
	if startOff < 0 || endOff < startOff {
		return nil, fmt.Errorf("could not compute byte span for system() in %s", filename)
	}
	var argTexts []string
	for _, arg := range sysCall.Args {
		aStart, aEnd := arg.Span()
		so, eo := posToOffset(aStart), posToOffset(aEnd)
		if so >= 0 && eo >= so {
			argTexts = append(argTexts, strings.TrimSpace(string(src[so:eo])))
		}
	}
	sort.Strings(argTexts)
	var inner strings.Builder
	inner.WriteString("system(\n")
	for _, at := range argTexts {
		fmt.Fprintf(&inner, "    %s,\n", at)
	}
	fmt.Fprintf(&inner, "    packages = %s,\n)", formattedList)

	var sb strings.Builder
	sb.Write(src[:startOff])
	sb.WriteString(inner.String())
	sb.Write(src[endOff:])
	return []byte(sb.String()), nil
}

func formatPackageList(packages []string, indent string) string {
	if len(packages) == 0 {
		return "[]"
	}
	var sb strings.Builder
	sb.WriteString("[\n")
	for _, p := range packages {
		fmt.Fprintf(&sb, "%s    %q,\n", indent, p)
	}
	sb.WriteString(indent)
	sb.WriteByte(']')
	return sb.String()
}

func buildLineOffsets(src []byte) []int {
	offsets := []int{0}
	for i, b := range src {
		if b == '\n' {
			offsets = append(offsets, i+1)
		}
	}
	return offsets
}

// SetDesktop parses system.bt at path (initializing a default template if missing),
// replaces the system(desktop = ...) field (and optionally display_manager = ... when
// displayManager != ""), validates the result with eval.EvalWorkspaceSource, and returns
// the updated Starlark bytes.
func SetDesktop(path string, desktops []string, displayManager string) (updated []byte, err error) {
	src, err := readOrDefault(path)
	if err != nil {
		return nil, err
	}
	if _, err := eval.EvalWorkspaceSource(path, src); err != nil {
		return nil, err
	}

	var norm []string
	seen := make(map[string]bool, len(desktops))
	for _, d := range desktops {
		d = strings.TrimSpace(d)
		if d == "" || d == "none" || d == "None" {
			continue
		}
		if err := eval.ValidateDesktopEntry(d); err != nil {
			return nil, err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		norm = append(norm, d)
	}
	dm := strings.TrimSpace(displayManager)
	if dm != "" {
		if err := eval.ValidateDisplayManager(dm); err != nil {
			return nil, err
		}
	}

	updated, err = setSystemKwargAST(path, src, "desktop", formatDesktopValue(norm))
	if err != nil {
		return nil, err
	}
	if dm != "" {
		updated, err = setSystemKwargAST(path, updated, "display_manager", fmt.Sprintf("%q", dm))
		if err != nil {
			return nil, err
		}
	}
	if _, err := eval.EvalWorkspaceSource(path, updated); err != nil {
		return nil, fmt.Errorf("edited %s failed validation: %w", path, err)
	}
	return updated, nil
}

// AddDesktop appends any new entries in desktops to system(desktop = ...) (and optionally
// sets display_manager when displayManager != ""), returning the newly added entries and
// validated updated bytes.
func AddDesktop(path string, desktops []string, displayManager string) (added []string, updated []byte, err error) {
	src, err := readOrDefault(path)
	if err != nil {
		return nil, nil, err
	}
	ws, err := eval.EvalWorkspaceSource(path, src)
	if err != nil {
		return nil, nil, err
	}
	var existing []string
	if ws.System != nil {
		existing = ws.System.Desktop
	}
	seen := make(map[string]bool, len(existing))
	next := append([]string(nil), existing...)
	for _, d := range existing {
		seen[d] = true
	}
	for _, d := range desktops {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if err := eval.ValidateDesktopEntry(d); err != nil {
			return nil, nil, err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		next = append(next, d)
		added = append(added, d)
	}
	updated, err = SetDesktop(path, next, displayManager)
	if err != nil {
		return nil, nil, err
	}
	return added, updated, nil
}

// RemoveDesktop removes matching entries from system(desktop = ...).
// When names is empty, all configured desktops are removed.
func RemoveDesktop(path string, names []string) (removed []string, remaining []string, updated []byte, err error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, err
	}
	ws, err := eval.EvalWorkspaceSource(path, src)
	if err != nil {
		return nil, nil, nil, err
	}
	var existing []string
	if ws.System != nil {
		existing = ws.System.Desktop
	}
	if len(names) == 0 {
		removed = append([]string(nil), existing...)
		remaining = nil
	} else {
		for _, entry := range existing {
			if matchesDesktopQuery(entry, names) {
				removed = append(removed, entry)
				continue
			}
			remaining = append(remaining, entry)
		}
	}
	if len(removed) == 0 {
		return nil, existing, src, nil
	}
	updated, err = SetDesktop(path, remaining, "")
	if err != nil {
		return nil, nil, nil, err
	}
	return removed, remaining, updated, nil
}

func matchesDesktopQuery(entry string, queries []string) bool {
	shortEntry := strings.TrimPrefix(entry, "desktop-")
	parsedEntry, entryErr := ref.Parse(entry)
	parsedShort := ""
	if entryErr == nil {
		parsedShort = strings.TrimPrefix(parsedEntry.Package, "desktop-")
	}
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if entry == q {
			return true
		}
		shortQ := strings.TrimPrefix(q, "desktop-")
		if shortEntry == shortQ {
			return true
		}
		if entryErr == nil && (parsedEntry.Package == q || parsedShort == shortQ) {
			return true
		}
	}
	return false
}

func formatDesktopValue(desktops []string) string {
	switch len(desktops) {
	case 0:
		return "None"
	case 1:
		return fmt.Sprintf("%q", desktops[0])
	default:
		var sb strings.Builder
		sb.WriteString("[")
		for i, d := range desktops {
			if i > 0 {
				sb.WriteString(", ")
			}
			fmt.Fprintf(&sb, "%q", d)
		}
		sb.WriteString("]")
		return sb.String()
	}
}

func setSystemKwargAST(filename string, src []byte, key, formattedValue string) ([]byte, error) {
	file, err := fileOpts.Parse(filename, src, 0)
	if err != nil {
		return nil, err
	}

	lineOffsets := buildLineOffsets(src)
	posToOffset := func(p syntax.Position) int {
		if p.Line <= 0 || int(p.Line) > len(lineOffsets) {
			return -1
		}
		off := lineOffsets[p.Line-1] + int(p.Col) - 1
		if off < 0 || off > len(src) {
			return -1
		}
		return off
	}

	var sysCall *syntax.CallExpr
	for _, stmt := range file.Stmts {
		es, ok := stmt.(*syntax.ExprStmt)
		if !ok {
			continue
		}
		ce, ok := es.X.(*syntax.CallExpr)
		if !ok {
			continue
		}
		id, ok := ce.Fn.(*syntax.Ident)
		if ok && id.Name == "system" {
			sysCall = ce
			break
		}
	}

	if sysCall == nil {
		var sb strings.Builder
		sb.Write(src)
		if len(src) > 0 && src[len(src)-1] != '\n' {
			sb.WriteByte('\n')
		}
		if len(src) > 0 {
			sb.WriteByte('\n')
		}
		fmt.Fprintf(&sb, "system(\n    profile = \"workstation\",\n    %s = %s,\n    packages = [],\n)\n", key, formattedValue)
		return []byte(sb.String()), nil
	}

	// Replace existing keyword argument value span in-place to preserve comments and formatting.
	for _, arg := range sysCall.Args {
		bin, ok := arg.(*syntax.BinaryExpr)
		if !ok || bin.Op != syntax.EQ {
			continue
		}
		id, ok := bin.X.(*syntax.Ident)
		if !ok || id.Name != key {
			continue
		}
		startPos, endPos := bin.Y.Span()
		startOff := posToOffset(startPos)
		endOff := posToOffset(endPos)
		if startOff < 0 || endOff < startOff {
			return nil, fmt.Errorf("could not compute byte span for %s in %s", key, filename)
		}
		var sb strings.Builder
		sb.Write(src[:startOff])
		sb.WriteString(formattedValue)
		sb.Write(src[endOff:])
		return []byte(sb.String()), nil
	}

	// Key not present yet: insert before closing ')' for multi-line calls, or rewrite single-line calls.
	startPos, endPos := sysCall.Span()
	startOff := posToOffset(startPos)
	endOff := posToOffset(endPos)
	if startOff < 0 || endOff < startOff {
		return nil, fmt.Errorf("could not compute byte span for system() in %s", filename)
	}
	if startPos.Line != endPos.Line {
		closeOff := endOff - 1
		if closeOff >= startOff && src[closeOff] == ')' {
			lineStart := closeOff
			for lineStart > 0 && src[lineStart-1] != '\n' {
				lineStart--
			}
			// Check whether the line before ')' only has whitespace (normal multi-line formatting).
			if strings.TrimSpace(string(src[lineStart:closeOff])) == "" {
				// Ensure previous argument ends with a comma if there are existing args.
				prefix := src[:lineStart]
				insert := fmt.Sprintf("    %s = %s,\n", key, formattedValue)
				if len(sysCall.Args) > 0 {
					trimmedRight := strings.TrimRight(string(prefix), " \t\r\n")
					if len(trimmedRight) > 0 && !strings.HasSuffix(trimmedRight, ",") {
						lastArg := sysCall.Args[len(sysCall.Args)-1]
						_, aEnd := lastArg.Span()
						if eo := posToOffset(aEnd); eo >= startOff && eo <= lineStart {
							var sb strings.Builder
							sb.Write(src[:eo])
							sb.WriteByte(',')
							sb.Write(src[eo:lineStart])
							sb.WriteString(insert)
							sb.Write(src[lineStart:])
							return []byte(sb.String()), nil
						}
					}
				}
				var sb strings.Builder
				sb.Write(prefix)
				sb.WriteString(insert)
				sb.Write(src[lineStart:])
				return []byte(sb.String()), nil
			}
		}
	}

	var argTexts []string
	for _, arg := range sysCall.Args {
		aStart, aEnd := arg.Span()
		so, eo := posToOffset(aStart), posToOffset(aEnd)
		if so >= 0 && eo >= so {
			argTexts = append(argTexts, strings.TrimSpace(string(src[so:eo])))
		}
	}
	var inner strings.Builder
	inner.WriteString("system(\n")
	for _, at := range argTexts {
		fmt.Fprintf(&inner, "    %s,\n", at)
	}
	fmt.Fprintf(&inner, "    %s = %s,\n)", key, formattedValue)

	var sb strings.Builder
	sb.Write(src[:startOff])
	sb.WriteString(inner.String())
	sb.Write(src[endOff:])
	return []byte(sb.String()), nil
}

