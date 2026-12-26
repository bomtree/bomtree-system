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
	case "", "0", "*", "n/a", "unspecified", "all", "before", "unknown":
		return true
	default:
		return false
	}
}

func isUnboundedUpper(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "*", "n/a", "unspecified", "unknown":
		return true
	default:
		return false
	}
}

func isPlaceholderVersion(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "n/a", "unspecified", "unknown":
		return true
	default:
		return false
	}
}

// matchVersionWildcard checks patterns such as "3.3.*" or "1.2.x".
func matchVersionWildcard(pkgVer, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if len(p) >= 2 && (p[0] == 'v' || p[0] == 'V') && unicode.IsDigit(rune(p[1])) {
		p = p[1:]
	}
	if !strings.HasSuffix(p, ".*") && !strings.HasSuffix(p, ".x") && !strings.HasSuffix(p, ".X") {
		return false
	}
	prefix := p[:len(p)-1] // keep trailing "."
	v := strings.TrimSpace(pkgVer)
	if len(v) >= 2 && (v[0] == 'v' || v[0] == 'V') && unicode.IsDigit(rune(v[1])) {
		v = v[1:]
	}
	return strings.HasPrefix(v, prefix)
}

// matchInlineExpression handles version strings such as "< 8.10.0", "<= 1.2.3", ">= 1.0, < 2.0".
func matchInlineExpression(pkgVer, expr string) (bool, bool) {
	s := strings.TrimSpace(expr)
	if !strings.ContainsAny(s, "<>=") {
		return false, false
	}
	clauses := strings.Split(s, ",")
	matched := true
	for _, rawClause := range clauses {
		c := strings.TrimSpace(rawClause)
		if c == "" {
			continue
		}
		var op, bound string
		switch {
		case strings.HasPrefix(c, "<="):
			op, bound = "<=", strings.TrimSpace(c[2:])
		case strings.HasPrefix(c, ">="):
			op, bound = ">=", strings.TrimSpace(c[2:])
		case strings.HasPrefix(c, "=="):
			op, bound = "==", strings.TrimSpace(c[2:])
		case strings.HasPrefix(c, "<"):
			op, bound = "<", strings.TrimSpace(c[1:])
		case strings.HasPrefix(c, ">"):
			op, bound = ">", strings.TrimSpace(c[1:])
		case strings.HasPrefix(c, "="):
			op, bound = "==", strings.TrimSpace(c[1:])
		default:
			return false, false
		}
		if bound == "" {
			return false, false
		}
		cmp := CompareVersions(pkgVer, bound)
		ok := false
		switch op {
		case "<":
			ok = cmp < 0
		case "<=":
			ok = cmp <= 0
		case ">":
			ok = cmp > 0
		case ">=":
			ok = cmp >= 0
		case "==":
			ok = cmp == 0
		}
		if !ok {
			matched = false
		}
	}
	return matched, true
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
		if !isUnboundedLower(ver) && CompareVersions(pkgVer, ver) < 0 {
			return false, ""
		}
		if CompareVersions(pkgVer, lt) < 0 {
			return true, formatRange(ver, "< "+lt)
		}
		return false, ""
	}
	if lte != "" && !isUnboundedUpper(lte) {
		if !isUnboundedLower(ver) && CompareVersions(pkgVer, ver) < 0 {
			return false, ""
		}
		if CompareVersions(pkgVer, lte) <= 0 {
			return true, formatRange(ver, "<= "+lte)
		}
		return false, ""
	}

	if lt == "*" || lte == "*" {
		if isUnboundedLower(ver) {
			return true, "*"
		}
		if CompareVersions(pkgVer, ver) >= 0 {
			return true, ">= " + ver
		}
		return false, ""
	}

	if isPlaceholderVersion(ver) {
		return false, ""
	}
	if len(ve.Changes) > 0 {
		if isUnboundedLower(ver) || CompareVersions(pkgVer, ver) >= 0 {
			if isUnboundedLower(ver) {
				return true, "*"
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
	if strings.HasSuffix(ver, ".*") || strings.HasSuffix(ver, ".x") || strings.HasSuffix(ver, ".X") {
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
	for _, ch := range ve.Changes {
		at := strings.TrimSpace(ch.At)
		if at == "" {
			continue
		}
		if CompareVersions(pkgVer, at) >= 0 {
			if s := strings.ToLower(strings.TrimSpace(ch.Status)); s != "" {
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
