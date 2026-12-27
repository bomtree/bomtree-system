package builder

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
)

type patchOp struct {
	kind byte // ' ', '-', '+'
	text string
}

type patchHunk struct {
	header       string
	oldStart     int
	oldCount     int
	newStart     int
	newCount     int
	ops          []patchOp
	oldNoNewline bool
	newNoNewline bool
}

type fileDiff struct {
	oldPath    string
	newPath    string
	sawGitDiff bool
	hasNewMode bool
	newMode    os.FileMode
	hunks      []patchHunk
}

// ApplyPatches applies patches in declaration order to rootDir before compilation.
func ApplyPatches(rootDir string, patches []eval.PatchSpec) error {
	for _, p := range patches {
		if p.Content == "" {
			return fmt.Errorf("patch %q has empty content", p.Name)
		}
		if err := ApplyUnifiedDiff(rootDir, p.Name, p.Content); err != nil {
			return err
		}
	}
	return nil
}

// ApplyUnifiedDiff parses and applies a single unified diff (diff -u, git diff, or
// git format-patch) to rootDir. All writes are performed atomically via temp file +
// rename so hardlinked store objects are never mutated in place, and any symlink
// traversal or path escape outside rootDir is refused.
func ApplyUnifiedDiff(rootDir, patchName, diffText string) error {
	absRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return fmt.Errorf("patch %q: resolving root %s: %w", patchName, rootDir, err)
	}
	diffs, err := parseUnifiedDiff(patchName, diffText)
	if err != nil {
		return err
	}
	for _, fd := range diffs {
		if err := applyFileDiff(rootDir, absRoot, patchName, fd); err != nil {
			return err
		}
	}
	return nil
}

func parseUnifiedDiff(patchName, diffText string) ([]fileDiff, error) {
	// Split lines without keeping a spurious trailing empty element after final '\n'.
	lines := strings.Split(diffText, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	var diffs []fileDiff
	i := 0
	sawGitDiff := false
	hasNewMode := false
	var newMode os.FileMode

	for i < len(lines) {
		line := lines[i]

		if strings.HasPrefix(line, "GIT binary patch") ||
			(strings.HasPrefix(line, "Binary files ") && strings.HasSuffix(line, " differ")) {
			return nil, fmt.Errorf("patch %q: binary patches are not supported", patchName)
		}
		if strings.HasPrefix(line, "diff --git ") {
			sawGitDiff = true
			hasNewMode = false
			newMode = 0
			i++
			continue
		}
		if strings.HasPrefix(line, "new file mode ") || strings.HasPrefix(line, "new mode ") {
			modeStr := strings.TrimSpace(line[strings.LastIndexByte(line, ' ')+1:])
			if parsed, err := parseGitFileMode(modeStr); err == nil {
				hasNewMode = true
				newMode = parsed
			}
			i++
			continue
		}
		if strings.HasPrefix(line, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ ") {
			oldPath, err := parseDiffHeaderPath(strings.TrimPrefix(line, "--- "))
			if err != nil {
				return nil, fmt.Errorf("patch %q: line %d: invalid old file header: %w", patchName, i+1, err)
			}
			newPath, err := parseDiffHeaderPath(strings.TrimPrefix(lines[i+1], "+++ "))
			if err != nil {
				return nil, fmt.Errorf("patch %q: line %d: invalid new file header: %w", patchName, i+2, err)
			}
			i += 2

			fd := fileDiff{
				oldPath:    oldPath,
				newPath:    newPath,
				sawGitDiff: sawGitDiff,
				hasNewMode: hasNewMode,
				newMode:    newMode,
			}
			sawGitDiff = false
			hasNewMode = false
			newMode = 0

			for i < len(lines) && strings.HasPrefix(lines[i], "@@ ") {
				hunk, nextIdx, err := parseHunk(patchName, lines, i)
				if err != nil {
					return nil, err
				}
				fd.hunks = append(fd.hunks, hunk)
				i = nextIdx
			}
			if len(fd.hunks) == 0 {
				return nil, fmt.Errorf("patch %q: file header (%s -> %s) has no hunks", patchName, oldPath, newPath)
			}
			diffs = append(diffs, fd)
			continue
		}
		i++
	}

	if len(diffs) == 0 {
		return nil, fmt.Errorf("patch %q: no unified diff hunks found", patchName)
	}
	return diffs, nil
}

func parseGitFileMode(s string) (os.FileMode, error) {
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, err
	}
	if v&0o111 != 0 {
		return 0o755, nil
	}
	return 0o644, nil
}

func parseDiffHeaderPath(raw string) (string, error) {
	if tab := strings.IndexByte(raw, '\t'); tab >= 0 {
		raw = raw[:tab]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty path")
	}
	if strings.HasPrefix(raw, `"`) {
		unq, err := strconv.Unquote(raw)
		if err != nil {
			return "", fmt.Errorf("invalid quoted path %s: %w", raw, err)
		}
		return unq, nil
	}
	return raw, nil
}

func parseHunk(patchName string, lines []string, startIdx int) (patchHunk, int, error) {
	header := lines[startIdx]
	oldStart, oldCount, newStart, newCount, err := parseHunkHeader(header)
	if err != nil {
		return patchHunk{}, 0, fmt.Errorf("patch %q: line %d: %w", patchName, startIdx+1, err)
	}

	h := patchHunk{
		header:   header,
		oldStart: oldStart,
		oldCount: oldCount,
		newStart: newStart,
		newCount: newCount,
	}

	oldRem := oldCount
	newRem := newCount
	i := startIdx + 1
	var lastOp byte

	for i < len(lines) {
		line := lines[i]
		if strings.HasPrefix(line, `\ `) {
			if strings.Contains(strings.ToLower(line), "no newline") {
				switch lastOp {
				case ' ':
					h.oldNoNewline = true
					h.newNoNewline = true
				case '-':
					h.oldNoNewline = true
				case '+':
					h.newNoNewline = true
				}
			}
			i++
			continue
		}
		if oldRem == 0 && newRem == 0 {
			break
		}
		if line == "" {
			if oldRem > 0 && newRem > 0 {
				h.ops = append(h.ops, patchOp{kind: ' ', text: ""})
				oldRem--
				newRem--
				lastOp = ' '
				i++
				continue
			}
			return patchHunk{}, 0, fmt.Errorf("patch %q: line %d: unexpected empty line in hunk %q", patchName, i+1, header)
		}
		switch line[0] {
		case ' ':
			if oldRem == 0 || newRem == 0 {
				return patchHunk{}, 0, fmt.Errorf("patch %q: line %d: extra context line in hunk %q", patchName, i+1, header)
			}
			h.ops = append(h.ops, patchOp{kind: ' ', text: line[1:]})
			oldRem--
			newRem--
			lastOp = ' '
		case '-':
			if oldRem == 0 {
				return patchHunk{}, 0, fmt.Errorf("patch %q: line %d: extra removal line in hunk %q", patchName, i+1, header)
			}
			h.ops = append(h.ops, patchOp{kind: '-', text: line[1:]})
			oldRem--
			lastOp = '-'
		case '+':
			if newRem == 0 {
				return patchHunk{}, 0, fmt.Errorf("patch %q: line %d: extra addition line in hunk %q", patchName, i+1, header)
			}
			h.ops = append(h.ops, patchOp{kind: '+', text: line[1:]})
			newRem--
			lastOp = '+'
		default:
			return patchHunk{}, 0, fmt.Errorf("patch %q: line %d: unexpected line prefix %q in hunk %q", patchName, i+1, line[0], header)
		}
		i++
	}

	if oldRem != 0 || newRem != 0 {
		return patchHunk{}, 0, fmt.Errorf("patch %q: truncated hunk %q (remaining old=%d new=%d)", patchName, header, oldRem, newRem)
	}
	return h, i, nil
}

func parseHunkHeader(header string) (oldStart, oldCount, newStart, newCount int, err error) {
	if !strings.HasPrefix(header, "@@ ") {
		return 0, 0, 0, 0, fmt.Errorf("invalid hunk header %q", header)
	}
	rest := strings.TrimPrefix(header, "@@ ")
	end := strings.Index(rest, " @@")
	if end < 0 {
		return 0, 0, 0, 0, fmt.Errorf("invalid hunk header %q: missing closing @@", header)
	}
	fields := strings.Fields(rest[:end])
	if len(fields) != 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
		return 0, 0, 0, 0, fmt.Errorf("invalid hunk header %q", header)
	}
	oldStart, oldCount, err = parseHunkRange(strings.TrimPrefix(fields[0], "-"))
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("invalid old range in %q: %w", header, err)
	}
	newStart, newCount, err = parseHunkRange(strings.TrimPrefix(fields[1], "+"))
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("invalid new range in %q: %w", header, err)
	}
	return oldStart, oldCount, newStart, newCount, nil
}

func parseHunkRange(s string) (start, count int, err error) {
	startStr, countStr, hasComma := strings.Cut(s, ",")
	start, err = strconv.Atoi(startStr)
	if err != nil || start < 0 {
		return 0, 0, fmt.Errorf("invalid start %q", s)
	}
	if !hasComma {
		return start, 1, nil
	}
	count, err = strconv.Atoi(countStr)
	if err != nil || count < 0 {
		return 0, 0, fmt.Errorf("invalid count %q", s)
	}
	return start, count, nil
}

func stripFirstComponent(p string) (string, bool) {
	first, rest, ok := strings.Cut(p, "/")
	if !ok || first == "" || rest == "" {
		return p, false
	}
	return rest, true
}

func resolveDiffTargetPath(rootDir string, fd fileDiff) (rel string, isCreate, isDelete bool, err error) {
	isCreate = fd.oldPath == "/dev/null"
	isDelete = fd.newPath == "/dev/null"
	if isCreate && isDelete {
		return "", false, false, fmt.Errorf("both old and new paths are /dev/null")
	}

	if isCreate {
		p := fd.newPath
		if strings.HasPrefix(p, "b/") {
			p = strings.TrimPrefix(p, "b/")
		} else if fd.sawGitDiff && strings.Contains(p, "/") {
			if stripped, ok := stripFirstComponent(p); ok {
				p = stripped
			}
		}
		return p, true, false, nil
	}

	primary := fd.oldPath
	secondary := fd.newPath
	if isDelete {
		secondary = fd.oldPath
	}

	if strings.Contains(primary, "/") {
		stripped, ok := stripFirstComponent(primary)
		if ok {
			if strings.HasPrefix(primary, "a/") || strings.HasPrefix(primary, "b/") {
				return stripped, false, isDelete, nil
			}
			if _, statErr := os.Lstat(filepath.Join(rootDir, filepath.FromSlash(stripped))); statErr == nil {
				return stripped, false, isDelete, nil
			}
			if _, statErr := os.Lstat(filepath.Join(rootDir, filepath.FromSlash(primary))); os.IsNotExist(statErr) {
				pFirst, _, pOk := strings.Cut(primary, "/")
				sFirst, _, sOk := strings.Cut(secondary, "/")
				if pOk && sOk && pFirst != "" && pFirst == sFirst {
					return stripped, false, isDelete, nil
				}
			}
		}
	}
	return primary, false, isDelete, nil
}

func resolveSafePatchTarget(rootDir, absRoot, relPath string, mustExist bool) (string, error) {
	if relPath == "" {
		return "", fmt.Errorf("empty target path")
	}
	if strings.HasPrefix(relPath, "/") || strings.Contains(relPath, `\`) {
		return "", fmt.Errorf("invalid target path %q: must be relative with forward slashes", relPath)
	}
	if strings.HasSuffix(relPath, "/") || relPath == "." {
		return "", fmt.Errorf("invalid target path %q", relPath)
	}
	segs := strings.Split(relPath, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid target path %q: disallowed segment %q", relPath, seg)
		}
	}
	cleaned := path.Clean(relPath)
	if cleaned != relPath {
		return "", fmt.Errorf("invalid target path %q: must be clean", relPath)
	}

	cur := rootDir
	for i, seg := range segs {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				if mustExist {
					return "", fmt.Errorf("target file %q does not exist", relPath)
				}
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to patch through symlink %q", strings.Join(segs[:i+1], "/"))
		}
		if i < len(segs)-1 && !info.IsDir() {
			return "", fmt.Errorf("parent component %q is not a directory", strings.Join(segs[:i+1], "/"))
		}
		if i == len(segs)-1 {
			if !mustExist {
				return "", fmt.Errorf("cannot create %q: already exists", relPath)
			}
			if !info.Mode().IsRegular() {
				return "", fmt.Errorf("target %q is not a regular file", relPath)
			}
		}
	}

	// Double-check the deepest existing parent stays within absRoot.
	parent := filepath.Dir(cur)
	check := parent
	for {
		if _, err := os.Lstat(check); err == nil {
			resolved, rerr := filepath.EvalSymlinks(check)
			if rerr != nil {
				return "", fmt.Errorf("resolving %s: %w", check, rerr)
			}
			if resolved != absRoot && !strings.HasPrefix(resolved, absRoot+string(os.PathSeparator)) {
				return "", fmt.Errorf("refusing path escape %q outside %s", relPath, rootDir)
			}
			break
		} else if !os.IsNotExist(err) {
			return "", err
		}
		next := filepath.Dir(check)
		if next == check {
			return "", fmt.Errorf("parent of %q escapes %s", relPath, rootDir)
		}
		check = next
	}

	return cur, nil
}

func applyFileDiff(rootDir, absRoot, patchName string, fd fileDiff) error {
	relPath, isCreate, isDelete, err := resolveDiffTargetPath(rootDir, fd)
	if err != nil {
		return fmt.Errorf("patch %q: %w", patchName, err)
	}
	target, err := resolveSafePatchTarget(rootDir, absRoot, relPath, !isCreate)
	if err != nil {
		return fmt.Errorf("patch %q: %s: %w", patchName, relPath, err)
	}

	var origLines []string
	var origTrailingNL bool
	var outMode os.FileMode = 0o644

	if !isCreate {
		info, err := os.Lstat(target)
		if err != nil {
			return fmt.Errorf("patch %q: %s: %w", patchName, relPath, err)
		}
		outMode = info.Mode().Perm()
		if outMode&0o200 == 0 {
			outMode |= 0o200
		}
		raw, err := os.ReadFile(target)
		if err != nil {
			return fmt.Errorf("patch %q: %s: %w", patchName, relPath, err)
		}
		origLines, origTrailingNL = splitFileLines(string(raw))
	}
	if fd.hasNewMode {
		outMode = fd.newMode
	}

	patchedLines, patchedTrailingNL, err := applyHunks(patchName, relPath, origLines, origTrailingNL, fd.hunks)
	if err != nil {
		return err
	}

	if isDelete {
		if len(patchedLines) != 0 {
			return fmt.Errorf("patch %q: %s: delete patch left %d line(s) remaining", patchName, relPath, len(patchedLines))
		}
		if err := os.Remove(target); err != nil {
			return fmt.Errorf("patch %q: removing %s: %w", patchName, relPath, err)
		}
		return nil
	}

	if isCreate {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("patch %q: creating parent directory for %s: %w", patchName, relPath, err)
		}
		// Re-check resolved parent stays inside absRoot after directory creation.
		resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(target))
		if err != nil {
			return fmt.Errorf("patch %q: resolving parent for %s: %w", patchName, relPath, err)
		}
		if resolvedParent != absRoot && !strings.HasPrefix(resolvedParent, absRoot+string(os.PathSeparator)) {
			return fmt.Errorf("patch %q: refusing path escape %q outside %s", patchName, relPath, rootDir)
		}
	}

	content := joinFileLines(patchedLines, patchedTrailingNL)
	if err := writeFileAtomic(target, []byte(content), outMode); err != nil {
		return fmt.Errorf("patch %q: writing %s: %w", patchName, relPath, err)
	}
	return nil
}

func splitFileLines(content string) (lines []string, trailingNL bool) {
	if content == "" {
		return nil, false
	}
	if strings.HasSuffix(content, "\n") {
		trimmed := content[:len(content)-1]
		return strings.Split(trimmed, "\n"), true
	}
	return strings.Split(content, "\n"), false
}

func joinFileLines(lines []string, trailingNL bool) string {
	if len(lines) == 0 {
		return ""
	}
	out := strings.Join(lines, "\n")
	if trailingNL {
		out += "\n"
	}
	return out
}

func applyHunks(patchName, relPath string, lines []string, trailingNL bool, hunks []patchHunk) ([]string, bool, error) {
	cur := append([]string(nil), lines...)
	curNL := trailingNL
	lineDelta := 0

	for hi, h := range hunks {
		var oldLines []string
		var newLines []string
		for _, op := range h.ops {
			switch op.kind {
			case ' ':
				oldLines = append(oldLines, op.text)
				newLines = append(newLines, op.text)
			case '-':
				oldLines = append(oldLines, op.text)
			case '+':
				newLines = append(newLines, op.text)
			}
		}

		expected := h.oldStart - 1 + lineDelta
		if len(oldLines) == 0 && h.oldStart == 0 {
			expected = 0
		} else if len(oldLines) == 0 {
			expected = h.oldStart + lineDelta
		}
		if expected < 0 {
			expected = 0
		}
		if expected > len(cur) {
			expected = len(cur)
		}

		pos, ok := findHunkPosition(cur, curNL, oldLines, h.oldNoNewline, expected)
		if !ok {
			return nil, false, fmt.Errorf("patch %q: %s: hunk #%d (%s) failed to match", patchName, relPath, hi+1, h.header)
		}

		touchesEOF := pos+len(oldLines) == len(cur)
		next := make([]string, 0, len(cur)-len(oldLines)+len(newLines))
		next = append(next, cur[:pos]...)
		next = append(next, newLines...)
		next = append(next, cur[pos+len(oldLines):]...)

		if touchesEOF {
			if len(newLines) == 0 {
				// Deleted through EOF; remaining file ends with newline if anything remains.
				curNL = len(next) > 0
			} else {
				curNL = !h.newNoNewline
			}
		} else if len(cur) == 0 && len(newLines) > 0 {
			curNL = !h.newNoNewline
		}

		cur = next
		lineDelta += len(newLines) - len(oldLines)
	}

	return cur, curNL, nil
}

func findHunkPosition(lines []string, trailingNL bool, oldLines []string, oldNoNewline bool, expected int) (int, bool) {
	maxPos := len(lines) - len(oldLines)
	if maxPos < 0 {
		return 0, false
	}
	if expected < 0 {
		expected = 0
	}
	if expected > maxPos {
		expected = maxPos
	}

	matches := func(pos int) bool {
		for i, want := range oldLines {
			if lines[pos+i] != want {
				return false
			}
		}
		if oldNoNewline && len(oldLines) > 0 {
			if pos+len(oldLines) != len(lines) || trailingNL {
				return false
			}
		}
		return true
	}

	if matches(expected) {
		return expected, true
	}
	for offset := 1; offset <= maxPos; offset++ {
		if pos := expected + offset; pos <= maxPos && matches(pos) {
			return pos, true
		}
		if pos := expected - offset; pos >= 0 && matches(pos) {
			return pos, true
		}
	}
	return 0, false
}

// writeFileAtomic writes data to a new temp file in the same directory as target,
// sets perm, closes, and atomically renames it over target so hardlinked blobs in
// the content-addressed store are never mutated in place.
func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".bomtree-patch-*")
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
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
