package cve

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type verToken struct {
	isNum bool
	num   int64
	str   string
}

type parsedVersion struct {
	core []verToken
	pre  []verToken
}

func tokenizeVersionPart(s string) []verToken {
	var tokens []verToken
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '.' || r == '_' || r == '-'
	})
	for _, part := range parts {
		if part == "" {
			continue
		}
		i := 0
		for i < len(part) {
			if part[i] >= '0' && part[i] <= '9' {
				j := i
				for j < len(part) && part[j] >= '0' && part[j] <= '9' {
					j++
				}
				n, err := strconv.ParseInt(part[i:j], 10, 64)
				if err == nil {
					tokens = append(tokens, verToken{isNum: true, num: n})
				} else {
					tokens = append(tokens, verToken{isNum: false, str: part[i:j]})
				}
				i = j
			} else {
				j := i
				for j < len(part) && (part[j] < '0' || part[j] > '9') {
					j++
				}
				tokens = append(tokens, verToken{isNum: false, str: strings.ToLower(part[i:j])})
				i = j
			}
		}
	}
	return tokens
}

func parseVersion(raw string) parsedVersion {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') && unicode.IsDigit(rune(s[1])) {
		s = s[1:]
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	coreStr := s
	preStr := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		coreStr = s[:idx]
		preStr = s[idx+1:]
	}
	return parsedVersion{
		core: tokenizeVersionPart(coreStr),
		pre:  tokenizeVersionPart(preStr),
	}
}

func compareTokenLists(a, b []verToken, padZero bool) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		if i >= len(a) {
			if padZero && b[i].isNum && b[i].num == 0 {
				continue
			}
			// A trailing alphabetic suffix (e.g. OpenSSL 1.1.1k > 1.1.1) sorts after the bare number.
			return -1
		}
		if i >= len(b) {
			if padZero && a[i].isNum && a[i].num == 0 {
				continue
			}
			return 1
		}
		ta, tb := a[i], b[i]
		if ta.isNum && tb.isNum {
			if ta.num < tb.num {
				return -1
			}
			if ta.num > tb.num {
				return 1
			}
			continue
		}
		if ta.isNum != tb.isNum {
			// Numeric identifiers have lower precedence than non-numeric (or vice versa in semver pre-release).
			if ta.isNum {
				return -1
			}
			return 1
		}
		if ta.str < tb.str {
			return -1
		}
		if ta.str > tb.str {
			return 1
		}
	}
	return 0
}

// CompareVersions compares two version strings.
// Returns -1 if a < b, 0 if a == b, and +1 if a > b.
func CompareVersions(a, b string) int {
	pa := parseVersion(a)
	pb := parseVersion(b)

	if cmp := compareTokenLists(pa.core, pb.core, true); cmp != 0 {
		return cmp
	}
	// Release (no pre-release) sorts after pre-release.
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0
	}
	if len(pa.pre) == 0 {
		return 1
	}
	if len(pb.pre) == 0 {
		return -1
	}
	return compareTokenLists(pa.pre, pb.pre, false)
}

func isUnboundedLower(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "*", "n/a", "unspecified", "all", "before", "unknown", "none", "-":
		return true
	default:
		return false
	}
}

func isUnboundedUpper(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "*", "n/a", "unspecified", "unknown", "none", "tbd", "-":
		return true
	default:
		return false
	}
}

func isPlaceholderVersion(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "n/a", "unspecified", "unknown", "none", "tbd", "-":
		return true
	default:
		return false
	}
}

func isWildcardVersion(v string) bool {
	p := strings.TrimSpace(v)
	return strings.HasSuffix(p, ".*") || strings.HasSuffix(p, ".x") || strings.HasSuffix(p, ".X")
}

// matchVersionWildcard checks patterns such as "3.3.*" or "1.2.x".
func matchVersionWildcard(pkgVer, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if len(p) >= 2 && (p[0] == 'v' || p[0] == 'V') && unicode.IsDigit(rune(p[1])) {
		p = p[1:]
	}
	if !isWildcardVersion(p) {
		return false
	}
	prefix := p[:len(p)-1] // keep trailing "."
	v := strings.TrimSpace(pkgVer)
	if len(v) >= 2 && (v[0] == 'v' || v[0] == 'V') && unicode.IsDigit(rune(v[1])) {
		v = v[1:]
	}
	return strings.HasPrefix(v, prefix)
}

func isInlineRangeSep(b byte) bool {
	switch b {
	case ',', '<', '>', '=', '!', '&', '|':
		return true
	default:
		return false
	}
}

func isSingleVersionToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			return false
		}
		if r < 128 && isInlineRangeSep(byte(r)) {
			return false
		}
	}
	return true
}

func hasAndKeyword(s string, i int) bool {
	if i+3 > len(s) || !strings.EqualFold(s[i:i+3], "and") {
		return false
	}
	if i+3 == len(s) {
		return false
	}
	next := s[i+3]
	return next == ' ' || next == '\t' || next == '\n' || next == '\r' ||
		next == '<' || next == '>' || next == '=' || next == '!'
}

func evalWildcardLE(pkgVer, bound string) bool {
	if matchVersionWildcard(pkgVer, bound) {
		return true
	}
	base := strings.TrimSpace(bound)
	base = base[:len(base)-2] // strip ".*" / ".x" / ".X"
	pa := parseVersion(pkgVer)
	pb := parseVersion(base)
	if len(pb.core) == 0 {
		return CompareVersions(pkgVer, bound) <= 0
	}
	// Compare up to the wildcard prefix length so suffixes like "4.9a" stay <= "4.9.*".
	coreA := pa.core
	if len(coreA) > len(pb.core) {
		coreA = coreA[:len(pb.core)]
	}
	return compareTokenLists(coreA, pb.core, true) <= 0
}

func evalComparator(pkgVer, op, bound string) bool {
	if isWildcardVersion(bound) {
		switch op {
		case "==":
			return matchVersionWildcard(pkgVer, bound)
		case "!=":
			return !matchVersionWildcard(pkgVer, bound)
		case "<=":
			return evalWildcardLE(pkgVer, bound)
		}
	}
	cmp := CompareVersions(pkgVer, bound)
	switch op {
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	case "==":
		return cmp == 0
	case "!=":
		return cmp != 0
	default:
		return false
	}
}

func evalInlineBranch(pkgVer, rawBranch string, allowExact bool) (bool, bool) {
	branch := strings.TrimSpace(rawBranch)
	if branch == "" {
		return false, false
	}

	if strings.Contains(branch, " - ") {
		parts := strings.Split(branch, " - ")
		if len(parts) != 2 {
			return false, false
		}
		low := strings.TrimSpace(parts[0])
		high := strings.TrimSpace(parts[1])
		if !isSingleVersionToken(low) || !isSingleVersionToken(high) {
			return false, false
		}
		lowOK := isUnboundedLower(low) || CompareVersions(pkgVer, low) >= 0
		highOK := isUnboundedUpper(high) || evalComparator(pkgVer, "<=", high)
		return lowOK && highOK, true
	}

	if !strings.ContainsAny(branch, "<>=") {
		if allowExact && isSingleVersionToken(branch) && strings.ContainsAny(branch, "0123456789") {
			if isWildcardVersion(branch) {
				return matchVersionWildcard(pkgVer, branch), true
			}
			return CompareVersions(pkgVer, branch) == 0, true
		}
		return false, false
	}

	matched := true
	clauseCount := 0
	needClause := false
	i := 0
	for i < len(branch) {
		for i < len(branch) && (branch[i] == ' ' || branch[i] == '\t' || branch[i] == '\n' || branch[i] == '\r' || branch[i] == ',') {
			i++
		}
		if i >= len(branch) {
			break
		}
		if strings.HasPrefix(branch[i:], "&&") {
			if clauseCount == 0 || needClause {
				return false, false
			}
			needClause = true
			i += 2
			continue
		}
		if clauseCount > 0 && hasAndKeyword(branch, i) {
			if needClause {
				return false, false
			}
			needClause = true
			i += 3
			continue
		}

		var op string
		switch {
		case strings.HasPrefix(branch[i:], "<="):
			op = "<="
			i += 2
		case strings.HasPrefix(branch[i:], ">="):
			op = ">="
			i += 2
		case strings.HasPrefix(branch[i:], "=="):
			op = "=="
			i += 2
		case strings.HasPrefix(branch[i:], "!="):
			op = "!="
			i += 2
		case strings.HasPrefix(branch[i:], "<"):
			op = "<"
			i++
		case strings.HasPrefix(branch[i:], ">"):
			op = ">"
			i++
		case strings.HasPrefix(branch[i:], "="):
			op = "=="
			i++
		default:
			return false, false
		}

		for i < len(branch) && (branch[i] == ' ' || branch[i] == '\t' || branch[i] == '\n' || branch[i] == '\r') {
			i++
		}
		start := i
		for i < len(branch) && branch[i] != ' ' && branch[i] != '\t' && branch[i] != '\n' && branch[i] != '\r' && !isInlineRangeSep(branch[i]) {
			i++
		}
		bound := branch[start:i]
		if bound == "" {
			return false, false
		}
		if !evalComparator(pkgVer, op, bound) {
			matched = false
		}
		clauseCount++
		needClause = false
	}

	if clauseCount == 0 || needClause {
		return false, false
	}
	return matched, true
}

// matchInlineExpression handles version strings such as "< 8.10.0", "<= 1.2.3",
// ">= 1.0, < 2.0", ">= 4.3.0 < 4.9.4", ">= 1.0 && < 2.0 || >= 3.0 < 4.0", and "4.3.0 - 4.9.3".
func matchInlineExpression(pkgVer, expr string) (bool, bool) {
	s := strings.TrimSpace(expr)
	if !strings.ContainsAny(s, "<>=") && !strings.Contains(s, "||") && !strings.Contains(s, " - ") {
		return false, false
	}
	hasComparator := strings.ContainsAny(s, "<>=")
	branches := strings.Split(s, "||")
	allowExact := len(branches) > 1
	anyMatched := false
	for _, b := range branches {
		matched, ok := evalInlineBranch(pkgVer, b, allowExact)
		if !ok {
			return false, hasComparator
		}
		if matched {
			anyMatched = true
		}
	}
	return anyMatched, true
}

func lowerBoundMatches(pkgVer, ver string) bool {
	if isUnboundedLower(ver) {
		return true
	}
	if ok, isExpr := matchInlineExpression(pkgVer, ver); isExpr {
		return ok
	}
	return CompareVersions(pkgVer, ver) >= 0
}

func upperBoundMatches(pkgVer, bound string, inclusive bool) (bool, string) {
	b := strings.TrimSpace(bound)
	switch {
	case strings.HasPrefix(b, "<="):
		inclusive = true
		b = strings.TrimSpace(b[2:])
	case strings.HasPrefix(b, "<"):
		inclusive = false
		b = strings.TrimSpace(b[1:])
	}
	if b == "" || isUnboundedUpper(b) {
		return false, ""
	}
	op := "<"
	if inclusive {
		op = "<="
	}
	if !evalComparator(pkgVer, op, b) {
		return false, ""
	}
	return true, op + " " + b
}

func isGitCommitHash(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func versionEntryBoundsMatch(pkgVer string, ve VersionEntry) (bool, string) {
	if strings.EqualFold(strings.TrimSpace(ve.VersionType), "git") {
		return false, ""
	}
	ver := strings.TrimSpace(ve.Version)
	lt := strings.TrimSpace(ve.LessThan)
	lte := strings.TrimSpace(ve.LessThanOrEqual)
	if isGitCommitHash(ver) || isGitCommitHash(lt) || isGitCommitHash(lte) {
		return false, ""
	}

	if lt != "" && !isUnboundedUpper(lt) {
		if !lowerBoundMatches(pkgVer, ver) {
			return false, ""
		}
		if ok, upperStr := upperBoundMatches(pkgVer, lt, false); ok {
			return true, formatRange(ver, upperStr)
		}
		return false, ""
	}
	if lte != "" && !isUnboundedUpper(lte) {
		if !lowerBoundMatches(pkgVer, ver) {
			return false, ""
		}
		if ok, upperStr := upperBoundMatches(pkgVer, lte, true); ok {
			return true, formatRange(ver, upperStr)
		}
		return false, ""
	}

	if lt == "*" || lte == "*" {
		if isUnboundedLower(ver) {
			return true, "*"
		}
		if lowerBoundMatches(pkgVer, ver) {
			if strings.ContainsAny(ver, "<>=") {
				return true, ver
			}
			return true, ">= " + ver
		}
		return false, ""
	}

	if isPlaceholderVersion(ver) {
		return false, ""
	}
	if len(ve.Changes) > 0 {
		if isUnboundedLower(ver) {
			return true, "*"
		}
		if lowerBoundMatches(pkgVer, ver) {
			if strings.ContainsAny(ver, "<>=") {
				return true, ver
			}
			return true, ">= " + ver
		}
		return false, ""
	}
	if ver == "*" || strings.EqualFold(ver, "all") {
		return true, "*"
	}
	if ok, isExpr := matchInlineExpression(pkgVer, ver); isExpr {
		if ok {
			return true, ver
		}
		return false, ""
	}
	if isWildcardVersion(ver) {
		if matchVersionWildcard(pkgVer, ver) {
			return true, ver
		}
		return false, ""
	}
	if CompareVersions(pkgVer, ver) == 0 {
		return true, "= " + ver
	}
	return false, ""
}

func formatRange(lower, upper string) string {
	if isUnboundedLower(lower) {
		return upper
	}
	if strings.ContainsAny(lower, "<>=") {
		return fmt.Sprintf("%s, %s", lower, upper)
	}
	return fmt.Sprintf(">= %s, %s", lower, upper)
}

func statusAtVersion(pkgVer string, ve VersionEntry) (string, bool, string) {
	inRange, rng := versionEntryBoundsMatch(pkgVer, ve)
	if !inRange {
		return "", false, ""
	}
	status := strings.ToLower(strings.TrimSpace(ve.Status))
	if status == "" {
		status = "affected"
	}
	var latestAt string
	hasLatest := false
	for _, ch := range ve.Changes {
		at := strings.TrimSpace(ch.At)
		if at == "" {
			continue
		}
		if CompareVersions(pkgVer, at) >= 0 && (!hasLatest || CompareVersions(at, latestAt) >= 0) {
			if s := strings.ToLower(strings.TrimSpace(ch.Status)); s != "" {
				hasLatest = true
				latestAt = at
				status = s
				if status == "affected" {
					rng = ">= " + at
				}
			}
		}
	}
	return status, true, rng
}

// IsVersionAffected evaluates whether pkgVer is affected by aff under CVE JSON 5.0 rules.
func IsVersionAffected(pkgVer string, aff Affected) (bool, string) {
	defaultStatus := strings.ToLower(strings.TrimSpace(aff.DefaultStatus))

	if len(aff.Versions) == 0 {
		if defaultStatus == "affected" {
			return true, "all versions (defaultStatus=affected)"
		}
		return false, ""
	}

	var matchedAffected bool
	var affectedRange string
	var matchedUnaffected bool
	var hasUnaffectedFloor bool
	var minUnaffectedFloor string

	for _, ve := range aff.Versions {
		status, ok, rng := statusAtVersion(pkgVer, ve)
		if ok {
			switch status {
			case "unaffected":
				matchedUnaffected = true
			case "affected":
				matchedAffected = true
				if affectedRange == "" {
					affectedRange = rng
				}
			}
		}
		// Track fixed-in unaffected version entries when defaultStatus == "affected".
		veStatus := strings.ToLower(strings.TrimSpace(ve.Status))
		if veStatus == "unaffected" && ve.LessThan == "" && ve.LessThanOrEqual == "" {
			ver := strings.TrimSpace(ve.Version)
			if !isPlaceholderVersion(ver) && ver != "*" && !strings.ContainsAny(ver, "<>=") && !strings.HasSuffix(ver, ".*") {
				if CompareVersions(pkgVer, ver) >= 0 {
					hasUnaffectedFloor = true
					if minUnaffectedFloor == "" || CompareVersions(ver, minUnaffectedFloor) < 0 {
						minUnaffectedFloor = ver
					}
				}
			}
		}
	}

	if matchedUnaffected {
		return false, ""
	}
	if matchedAffected {
		return true, affectedRange
	}
	if defaultStatus == "affected" && !hasUnaffectedFloor {
		return true, "defaultStatus=affected"
	}
	_ = minUnaffectedFloor
	return false, ""
}
