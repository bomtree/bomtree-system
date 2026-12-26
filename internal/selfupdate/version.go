package selfupdate

import (
	"fmt"
	"strconv"
	"strings"
)

// Semver represents a parsed semantic version (vMAJOR.MINOR.PATCH[-PRE][+BUILD]).
type Semver struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease []string
	Build      string
}

// ParseSemver parses a version string of the form [v]MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD].
func ParseSemver(s string) (Semver, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return Semver{}, fmt.Errorf("empty version string")
	}
	v := strings.TrimPrefix(raw, "v")
	var build string
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		build = v[idx+1:]
		v = v[:idx]
	}
	var pre []string
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		preStr := v[idx+1:]
		if preStr == "" {
			return Semver{}, fmt.Errorf("invalid semver %q: empty prerelease", raw)
		}
		pre = strings.Split(preStr, ".")
		for _, id := range pre {
			if id == "" {
				return Semver{}, fmt.Errorf("invalid semver %q: empty prerelease identifier", raw)
			}
		}
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("invalid semver %q: expected MAJOR.MINOR.PATCH", raw)
	}
	major, err := parseNonNegInt(parts[0])
	if err != nil {
		return Semver{}, fmt.Errorf("invalid semver %q: %w", raw, err)
	}
	minor, err := parseNonNegInt(parts[1])
	if err != nil {
		return Semver{}, fmt.Errorf("invalid semver %q: %w", raw, err)
	}
	patch, err := parseNonNegInt(parts[2])
	if err != nil {
		return Semver{}, fmt.Errorf("invalid semver %q: %w", raw, err)
	}
	return Semver{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		Prerelease: pre,
		Build:      build,
	}, nil
}

func parseNonNegInt(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty number")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-numeric component %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid number %q", s)
	}
	return n, nil
}

// CompareVersions compares two semantic version strings, returning -1 if a < b,
// 0 if a == b, and +1 if a > b.
func CompareVersions(a, b string) (int, error) {
	sa, err := ParseSemver(a)
	if err != nil {
		return 0, err
	}
	sb, err := ParseSemver(b)
	if err != nil {
		return 0, err
	}
	if sa.Major != sb.Major {
		return cmpInt(sa.Major, sb.Major), nil
	}
	if sa.Minor != sb.Minor {
		return cmpInt(sa.Minor, sb.Minor), nil
	}
	if sa.Patch != sb.Patch {
		return cmpInt(sa.Patch, sb.Patch), nil
	}
	// Release > prerelease.
	if len(sa.Prerelease) == 0 && len(sb.Prerelease) == 0 {
		return 0, nil
	}
	if len(sa.Prerelease) == 0 {
		return 1, nil
	}
	if len(sb.Prerelease) == 0 {
		return -1, nil
	}
	minLen := len(sa.Prerelease)
	if len(sb.Prerelease) < minLen {
		minLen = len(sb.Prerelease)
	}
	for i := 0; i < minLen; i++ {
		pa, pb := sa.Prerelease[i], sb.Prerelease[i]
		if pa == pb {
			continue
		}
		na, errA := parseNonNegInt(pa)
		nb, errB := parseNonNegInt(pb)
		if errA == nil && errB == nil {
			return cmpInt(na, nb), nil
		}
		if errA == nil {
			// Numeric identifiers have lower precedence than non-numeric.
			return -1, nil
		}
		if errB == nil {
			return 1, nil
		}
		return strings.Compare(pa, pb), nil
	}
	return cmpInt(len(sa.Prerelease), len(sb.Prerelease)), nil
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// IsNewer reports whether target should be considered an update over current.
// Dev builds or unparseable current versions always treat a release as newer.
func IsNewer(current, target string) bool {
	cur := strings.TrimSpace(current)
	tgt := strings.TrimSpace(target)
	if tgt == "" {
		return false
	}
	if cur == "" || cur == "dev" {
		return true
	}
	if _, err := ParseSemver(cur); err != nil {
		return true
	}
	cmp, err := CompareVersions(tgt, cur)
	if err == nil {
		return cmp > 0
	}
	return strings.TrimPrefix(cur, "v") != strings.TrimPrefix(tgt, "v")
}

// NormalizeTag normalizes a requested version string into either "latest" or a "v"-prefixed tag.
func NormalizeTag(ver string) string {
	v := strings.TrimSpace(ver)
	if v == "" || v == "latest" {
		return "latest"
	}
	if v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}
