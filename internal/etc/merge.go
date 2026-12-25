package etc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DiffOptions configures Diff.
type DiffOptions struct {
	EtcDir    string
	VarLibDir string
	Paths     []string
}

// FileDiff describes differences for a tracked /etc file.
type FileDiff struct {
	RelPath     string `json:"path"`
	Status      string `json:"status"` // "modified", "pending_upgrade", "missing"
	LocalDiff   string `json:"local_diff,omitempty"`
	UpgradeDiff string `json:"upgrade_diff,omitempty"`
}

// MergeOptions configures Merge.
type MergeOptions struct {
	EtcDir    string
	VarLibDir string
	Strategy  string // "3way" (default), "keep-local", "take-factory"
	DryRun    bool
	Paths     []string
}

// MergeResult describes the outcome of merging a pending factory upgrade into /etc.
type MergeResult struct {
	RelPath      string `json:"path"`
	Strategy     string `json:"strategy"`
	Status       string `json:"status"` // "merged", "conflict_markers", "kept_local", "took_factory"
	HasConflicts bool   `json:"has_conflicts"`
	Merged       string `json:"merged,omitempty"`
}

// Diff compares tracked files in etc-state.db against etcDir, surfacing local edits
// and pending factory upgrades preserved during generation apply.
func Diff(opts DiffOptions) ([]FileDiff, error) {
	if opts.EtcDir == "" || opts.VarLibDir == "" {
		return nil, fmt.Errorf("etc.Diff: EtcDir and VarLibDir are required")
	}
	db, err := LoadState(StateDBPath(opts.VarLibDir))
	if err != nil {
		return nil, err
	}

	filter := makeFilterSet(opts.Paths)
	var rels []string
	for rel := range db.Files {
		if len(filter) == 0 || filter[rel] {
			rels = append(rels, rel)
		}
	}
	sort.Strings(rels)

	var out []FileDiff
	for _, rel := range rels {
		rec := db.Files[rel]
		full := filepath.Join(opts.EtcDir, filepath.FromSlash(rel))
		localHash, localBytes, localSym, exists, err := hashLocalPath(full)
		if err != nil {
			return nil, err
		}
		if !exists {
			out = append(out, FileDiff{
				RelPath: rel,
				Status:  "missing",
			})
			continue
		}

		localStr := string(localBytes)
		if localSym != "" {
			localStr = "symlink -> " + localSym + "\n"
		}
		baseBytes, _ := base64.StdEncoding.DecodeString(rec.FactoryContent)
		baseStr := string(baseBytes)
		if rec.SymlinkTarget != "" {
			baseStr = "symlink -> " + rec.SymlinkTarget + "\n"
		}

		hasPending := rec.PendingFactorySHA256 != ""
		isModified := localHash != rec.FactorySHA256
		if !hasPending && !isModified {
			continue
		}

		fd := FileDiff{
			RelPath: rel,
		}
		if hasPending {
			fd.Status = "pending_upgrade"
			pendBytes, _ := base64.StdEncoding.DecodeString(rec.PendingFactoryContent)
			pendStr := string(pendBytes)
			if rec.PendingSymlinkTarget != "" {
				pendStr = "symlink -> " + rec.PendingSymlinkTarget + "\n"
			}
			fd.UpgradeDiff = UnifiedDiff("factory/"+rel+" (base)", "factory/"+rel+" (new)", baseStr, pendStr)
		} else {
			fd.Status = "modified"
		}
		if isModified {
			fd.LocalDiff = UnifiedDiff("factory/"+rel+" (base)", "etc/"+rel, baseStr, localStr)
		}
		out = append(out, fd)
	}
	return out, nil
}

// Merge resolves pending factory upgrades recorded in etc-state.db using 3-way merge,
// keep-local, or take-factory.
func Merge(opts MergeOptions) ([]MergeResult, error) {
	if opts.EtcDir == "" || opts.VarLibDir == "" {
		return nil, fmt.Errorf("etc.Merge: EtcDir and VarLibDir are required")
	}
	strategy := opts.Strategy
	if strategy == "" {
		strategy = "3way"
	}
	switch strategy {
	case "3way", "keep-local", "take-factory":
	default:
		return nil, fmt.Errorf("unsupported merge strategy %q (expected 3way, keep-local, or take-factory)", strategy)
	}

	dbPath := StateDBPath(opts.VarLibDir)
	db, err := LoadState(dbPath)
	if err != nil {
		return nil, err
	}

	filter := makeFilterSet(opts.Paths)
	var rels []string
	for rel, rec := range db.Files {
		if rec.PendingFactorySHA256 == "" {
			continue
		}
		if len(filter) == 0 || filter[rel] {
			rels = append(rels, rel)
		}
	}
	sort.Strings(rels)

	var results []MergeResult
	dirty := false
	for _, rel := range rels {
		rec := db.Files[rel]
		full := filepath.Join(opts.EtcDir, filepath.FromSlash(rel))

		pendBytes, err := base64.StdEncoding.DecodeString(rec.PendingFactoryContent)
		if err != nil {
			return nil, fmt.Errorf("decoding pending factory content for %s: %w", rel, err)
		}
		pendMode := normalizeFileMode(rec.PendingMode)

		mr := MergeResult{
			RelPath:  rel,
			Strategy: strategy,
		}

		switch strategy {
		case "keep-local":
			mr.Status = "kept_local"
			if !opts.DryRun {
				advanceBaseline(&rec, pendBytes, pendMode)
				db.Files[rel] = rec
				dirty = true
			}

		case "take-factory":
			mr.Status = "took_factory"
			mr.Merged = string(pendBytes)
			if !opts.DryRun {
				ff := FactoryFile{
					RelPath:       rel,
					Mode:          pendMode,
					Content:       pendBytes,
					SymlinkTarget: rec.PendingSymlinkTarget,
				}
				if err := installFactoryFile(full, ff); err != nil {
					return nil, err
				}
				advanceBaseline(&rec, pendBytes, pendMode)
				db.Files[rel] = rec
				dirty = true
			}

		case "3way":
			if rec.PendingSymlinkTarget != "" || rec.SymlinkTarget != "" {
				mr.Status = "conflict_markers"
				mr.HasConflicts = true
				mr.Merged = fmt.Sprintf("<<<<<<< local\n%s\n=======\n%s\n>>>>>>> factory-new\n",
					rec.SymlinkTarget, rec.PendingSymlinkTarget)
				break
			}
			baseBytes, err := base64.StdEncoding.DecodeString(rec.FactoryContent)
			if err != nil {
				return nil, fmt.Errorf("decoding baseline factory content for %s: %w", rel, err)
			}
			localBytes, err := os.ReadFile(full)
			if err != nil {
				return nil, fmt.Errorf("reading local %s: %w", full, err)
			}
			merged, hasConflicts := ThreeWayMerge(
				string(baseBytes),
				string(localBytes),
				string(pendBytes),
				"local (/etc/"+rel+")",
				"factory (new)",
			)
			mr.Merged = merged
			mr.HasConflicts = hasConflicts
			if hasConflicts {
				mr.Status = "conflict_markers"
			} else {
				mr.Status = "merged"
			}
			if !opts.DryRun {
				if err := writeFileAtomic(full, []byte(merged), os.FileMode(pendMode)); err != nil {
					return nil, err
				}
				if !hasConflicts {
					advanceBaseline(&rec, pendBytes, pendMode)
					db.Files[rel] = rec
					dirty = true
				}
			}
		}

		results = append(results, mr)
	}

	if dirty && !opts.DryRun {
		if err := SaveState(dbPath, db); err != nil {
			return nil, err
		}
	}
	return results, nil
}

func advanceBaseline(rec *FileRecord, newBytes []byte, newMode uint32) {
	if rec.PendingSymlinkTarget != "" {
		sum := sha256.Sum256([]byte("symlink:" + rec.PendingSymlinkTarget))
		rec.FactorySHA256 = hex.EncodeToString(sum[:])
		rec.FactoryContent = ""
		rec.SymlinkTarget = rec.PendingSymlinkTarget
	} else {
		rec.FactorySHA256 = rec.PendingFactorySHA256
		rec.FactoryContent = base64.StdEncoding.EncodeToString(newBytes)
		rec.SymlinkTarget = ""
	}
	rec.Mode = newMode
	rec.PendingFactorySHA256 = ""
	rec.PendingMode = 0
	rec.PendingFactoryContent = ""
	rec.PendingSymlinkTarget = ""
}

func makeFilterSet(paths []string) map[string]bool {
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		clean := strings.TrimPrefix(filepath.ToSlash(p), "/")
		clean = strings.TrimPrefix(clean, "etc/")
		if clean != "" {
			set[clean] = true
		}
	}
	return set
}

// UnifiedDiff produces a compact pure-Go unified diff between strings a and b.
func UnifiedDiff(nameA, nameB, a, b string) string {
	if a == b {
		return ""
	}
	linesA := splitLines(a)
	linesB := splitLines(b)
	ops := diffLines(linesA, linesB)

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", nameA, nameB)
	fmt.Fprintf(&sb, "@@ -1,%d +1,%d @@\n", len(linesA), len(linesB))
	for _, op := range ops {
		sb.WriteByte(op.kind)
		sb.WriteString(op.line)
		sb.WriteByte('\n')
	}
	return sb.String()
}

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// diffLines computes an exact LCS-based line edit script.
func diffLines(a, b []string) []diffOp {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var ops []diffOp
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, diffOp{kind: ' ', line: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{kind: '-', line: a[i]})
			i++
		} else {
			ops = append(ops, diffOp{kind: '+', line: b[j]})
			j++
		}
	}
	for i < n {
		ops = append(ops, diffOp{kind: '-', line: a[i]})
		i++
	}
	for j < m {
		ops = append(ops, diffOp{kind: '+', line: b[j]})
		j++
	}
	return ops
}

type hunk struct {
	baseStart int
	baseEnd   int
	lines     []string
}

func computeHunks(base, target []string) []hunk {
	ops := diffLines(base, target)
	var hunks []hunk
	baseIdx := 0
	var cur *hunk

	flush := func() {
		if cur != nil {
			hunks = append(hunks, *cur)
			cur = nil
		}
	}

	for _, op := range ops {
		switch op.kind {
		case ' ':
			flush()
			baseIdx++
		case '-':
			if cur == nil {
				cur = &hunk{baseStart: baseIdx, baseEnd: baseIdx}
			}
			cur.baseEnd++
			baseIdx++
		case '+':
			if cur == nil {
				cur = &hunk{baseStart: baseIdx, baseEnd: baseIdx}
			}
			cur.lines = append(cur.lines, op.line)
		}
	}
	flush()
	return hunks
}

// ThreeWayMerge performs a deterministic line-based 3-way merge of ours and theirs
// against base. Non-overlapping edits auto-merge cleanly; overlapping edits emit
// standard conflict markers and set hasConflicts=true.
func ThreeWayMerge(base, ours, theirs, oursLabel, theirsLabel string) (merged string, hasConflicts bool) {
	if ours == theirs {
		return ours, false
	}
	if base == ours {
		return theirs, false
	}
	if base == theirs {
		return ours, false
	}

	baseLines := splitLines(base)
	ourLines := splitLines(ours)
	theirLines := splitLines(theirs)

	ourHunks := computeHunks(baseLines, ourLines)
	theirHunks := computeHunks(baseLines, theirLines)

	var out []string
	pos := 0
	i, j := 0, 0

	appendRange := func(from, to int) {
		for k := from; k < to && k < len(baseLines); k++ {
			out = append(out, baseLines[k])
		}
	}

	for i < len(ourHunks) || j < len(theirHunks) {
		if i < len(ourHunks) && j < len(theirHunks) {
			oh := ourHunks[i]
			th := theirHunks[j]
			if hunksDisjoint(oh, th) {
				if oh.baseStart < th.baseStart || (oh.baseStart == th.baseStart && oh.baseEnd <= th.baseEnd) {
					appendRange(pos, oh.baseStart)
					out = append(out, oh.lines...)
					pos = oh.baseEnd
					i++
				} else {
					appendRange(pos, th.baseStart)
					out = append(out, th.lines...)
					pos = th.baseEnd
					j++
				}
				continue
			}

			// Overlapping hunks: compute unified span [start, end) and check if identical.
			start := minInt(oh.baseStart, th.baseStart)
			end := maxInt(oh.baseEnd, th.baseEnd)
			iEnd, jEnd := i+1, j+1
			for {
				extended := false
				for iEnd < len(ourHunks) && ourHunks[iEnd].baseStart <= end {
					if ourHunks[iEnd].baseEnd > end {
						end = ourHunks[iEnd].baseEnd
					}
					iEnd++
					extended = true
				}
				for jEnd < len(theirHunks) && theirHunks[jEnd].baseStart <= end {
					if theirHunks[jEnd].baseEnd > end {
						end = theirHunks[jEnd].baseEnd
					}
					jEnd++
					extended = true
				}
				if !extended {
					break
				}
			}

			appendRange(pos, start)
			ourBlock := applyHunks(baseLines, start, end, ourHunks[i:iEnd])
			theirBlock := applyHunks(baseLines, start, end, theirHunks[j:jEnd])
			if slicesEqual(ourBlock, theirBlock) {
				out = append(out, ourBlock...)
			} else {
				hasConflicts = true
				out = append(out, "<<<<<<< "+oursLabel)
				out = append(out, ourBlock...)
				out = append(out, "=======")
				out = append(out, theirBlock...)
				out = append(out, ">>>>>>> "+theirsLabel)
			}
			pos = end
			i = iEnd
			j = jEnd
			continue
		}

		if i < len(ourHunks) {
			oh := ourHunks[i]
			appendRange(pos, oh.baseStart)
			out = append(out, oh.lines...)
			pos = oh.baseEnd
			i++
		} else {
			th := theirHunks[j]
			appendRange(pos, th.baseStart)
			out = append(out, th.lines...)
			pos = th.baseEnd
			j++
		}
	}

	appendRange(pos, len(baseLines))
	if len(out) == 0 {
		return "", hasConflicts
	}
	return strings.Join(out, "\n") + "\n", hasConflicts
}

func hunksDisjoint(a, b hunk) bool {
	if a.baseEnd < b.baseStart {
		return true
	}
	if b.baseEnd < a.baseStart {
		return true
	}
	// Pure insertions at different positions are disjoint; same-position insertions overlap.
	return false
}

func applyHunks(base []string, start, end int, hs []hunk) []string {
	var out []string
	pos := start
	for _, h := range hs {
		for k := pos; k < h.baseStart; k++ {
			out = append(out, base[k])
		}
		out = append(out, h.lines...)
		pos = h.baseEnd
	}
	for k := pos; k < end; k++ {
		out = append(out, base[k])
	}
	return out
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
