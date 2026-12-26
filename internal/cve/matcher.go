package cve

import (
	"net/url"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
)

type pkgRule struct {
	products      []string
	vendors       []string
	requireVendor bool
	goStdlib      bool
}

var knownPackages = map[string]pkgRule{
	"bash":            {products: []string{"bash"}, vendors: []string{"gnu"}},
	"binutils":        {products: []string{"binutils"}, vendors: []string{"gnu"}},
	"bison":           {products: []string{"bison"}, vendors: []string{"gnu"}},
	"busybox":         {products: []string{"busybox"}, vendors: []string{"busybox"}},
	"ca-certificates": {products: []string{"ca-certificates"}, vendors: []string{"debian", "mozilla", "curl"}},
	"caddy":           {products: []string{"caddy"}, vendors: []string{"caddyserver", "caddy"}},
	"cmake":           {products: []string{"cmake"}, vendors: []string{"kitware"}},
	"coreutils":       {products: []string{"coreutils"}, vendors: []string{"gnu"}},
	"curl":            {products: []string{"curl", "libcurl"}, vendors: []string{"haxx", "curl"}},
	"gawk":            {products: []string{"gawk"}, vendors: []string{"gnu"}},
	"gcc":             {products: []string{"gcc", "gnu compiler collection"}, vendors: []string{"gnu", "gcc"}, requireVendor: true},
	"glibc":           {products: []string{"glibc", "gnu c library"}, vendors: []string{"gnu", "glibc"}},
	"go":              {products: []string{"go", "golang"}, vendors: []string{"golang", "go", "google", "go standard library", "go project"}, requireVendor: true, goStdlib: true},
	"libmaxminddb":    {products: []string{"libmaxminddb"}, vendors: []string{"maxmind"}},
	"m4":              {products: []string{"m4", "gnu m4"}, vendors: []string{"gnu"}, requireVendor: true},
	"make":            {products: []string{"make", "gnu make"}, vendors: []string{"gnu"}, requireVendor: true},
	"nginx":           {products: []string{"nginx"}, vendors: []string{"f5", "nginx"}},
	"openssl":         {products: []string{"openssl"}, vendors: []string{"openssl"}},
	"pcre2":           {products: []string{"pcre2"}, vendors: []string{"pcre", "pcre2"}},
	"perl":            {products: []string{"perl"}, vendors: []string{"perl"}},
	"pkg-config":      {products: []string{"pkg-config", "pkgconf"}, vendors: []string{"freedesktop", "pkg-config", "pkgconf"}},
	"python":          {products: []string{"python", "cpython"}, vendors: []string{"python", "python software foundation"}, requireVendor: true},
	"zlib":            {products: []string{"zlib"}, vendors: []string{"zlib", "madler", "gnu"}},
	"gmp":             {products: []string{"gmp", "gnu mp"}, vendors: []string{"gnu", "gmplib"}, requireVendor: true},
	"mpfr":            {products: []string{"mpfr"}, vendors: []string{"gnu", "mpfr"}, requireVendor: true},
	"mpc":             {products: []string{"mpc", "gnu mpc"}, vendors: []string{"gnu"}, requireVendor: true},
}

// Check evaluates all pkgs against feed and returns deterministic, deduplicated CVE matches.
func Check(pkgs []eval.PackageSummary, feed *Feed) []Match {
	if feed == nil || len(pkgs) == 0 || len(feed.Records) == 0 {
		return nil
	}

	type matchKey struct {
		cveID   string
		pkg     string
		version string
	}
	type rankedMatch struct {
		match Match
		rank  int
	}
	best := make(map[matchKey]rankedMatch)

	for _, pkg := range pkgs {
		rule, hasRule := knownPackages[lookupBaseName(pkg.Name)]
		for _, rec := range feed.Records {
			if rec.IsRejected() {
				continue
			}
			sev, score := rec.SeverityAndScore()
			summary := rec.Summary()
			refs := rec.ReferenceURLs()

			for _, aff := range rec.AllAffected() {
				matchedBy, rank := matchAffected(pkg, rule, hasRule, aff)
				if matchedBy == "" {
					continue
				}
				affected, rng := IsVersionAffected(pkg.Version, aff)
				if !affected {
					continue
				}

				m := Match{
					CVEID:          rec.ID(),
					State:          rec.CVEMetadata.State,
					DatePublished:  rec.CVEMetadata.DatePublished,
					DateUpdated:    rec.CVEMetadata.DateUpdated,
					Severity:       sev,
					Score:          score,
					Package:        pkg.Name,
					Version:        pkg.Version,
					Kind:           pkg.Kind,
					PURL:           pkg.PURL,
					Homepage:       pkg.Homepage,
					MatchedVendor:  aff.Vendor,
					MatchedProduct: firstNonEmpty(aff.PackageName, aff.Product),
					MatchedBy:      matchedBy,
					AffectedRange:  rng,
					Summary:        summary,
					References:     refs,
				}
				k := matchKey{cveID: m.CVEID, pkg: m.Package, version: m.Version}
				if prev, ok := best[k]; !ok || rank > prev.rank {
					best[k] = rankedMatch{match: m, rank: rank}
				}
			}
		}
	}

	out := make([]Match, 0, len(best))
	for _, rm := range best {
		out = append(out, rm.match)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].CVEID < out[j].CVEID
	})
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func lookupBaseName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(lower, "c/") {
		return strings.TrimPrefix(lower, "c/")
	}
	return lower
}

func normalizeToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.Join(strings.Fields(s), " ")
	return s
}

func normalizeRepoURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if host != "github.com" && host != "gitlab.com" {
		return ""
	}
	p := strings.Trim(u.Path, "/")
	p = strings.TrimSuffix(p, ".git")
	parts := strings.Split(p, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return host + "/" + strings.ToLower(parts[0]) + "/" + strings.ToLower(parts[1])
}

func parseEcosystemTarget(pkg eval.PackageSummary) (ecosystem, coord string) {
	if pkg.PURL != "" {
		p := pkg.PURL
		if strings.HasPrefix(p, "pkg:") {
			rest := strings.TrimPrefix(p, "pkg:")
			if idx := strings.IndexByte(rest, '?'); idx >= 0 {
				rest = rest[:idx]
			}
			if idx := strings.IndexByte(rest, '#'); idx >= 0 {
				rest = rest[:idx]
			}
			if idx := strings.IndexByte(rest, '@'); idx >= 0 {
				rest = rest[:idx]
			}
			eco, pathPart, ok := strings.Cut(rest, "/")
			if ok {
				eco = strings.ToLower(eco)
				if decoded, err := url.PathUnescape(pathPart); err == nil {
					pathPart = decoded
				}
				switch eco {
				case "golang", "cargo", "pypi":
					return eco, strings.ToLower(strings.Trim(pathPart, "/"))
				}
			}
		}
	}
	lowerName := strings.ToLower(pkg.Name)
	switch {
	case strings.HasPrefix(lowerName, "go-mod/"):
		return "golang", strings.TrimPrefix(lowerName, "go-mod/")
	case strings.HasPrefix(lowerName, "cargo/"):
		return "cargo", strings.TrimPrefix(lowerName, "cargo/")
	}
	return "", ""
}

func matchAffected(pkg eval.PackageSummary, rule pkgRule, hasRule bool, aff Affected) (string, int) {
	// 1. PURL / Ecosystem match (Go modules, Cargo crates, PyPI packages).
	if eco, coord := parseEcosystemTarget(pkg); eco != "" && coord != "" {
		if matchEcosystem(eco, coord, aff) {
			return "purl:" + eco, 4
		}
	}

	// 2. Homepage / affected.repo exact repository match (GitHub/GitLab).
	if homeRepo := normalizeRepoURL(pkg.Homepage); homeRepo != "" {
		if affRepo := normalizeRepoURL(aff.Repo); affRepo != "" && affRepo == homeRepo {
			return "repo", 3
		}
	}

	// 3. Go standard library special case.
	if hasRule && rule.goStdlib {
		if strings.EqualFold(strings.TrimSpace(aff.Vendor), "Go standard library") ||
			strings.EqualFold(strings.TrimSpace(aff.PackageName), "stdlib") {
			return "go-stdlib", 4
		}
	}

	// 4. CPE 2.3 match.
	if matchCPE(pkg, rule, hasRule, aff.CPEs) {
		return "cpe", 3
	}

	// 5. Vendor + product / packageName match.
	normVendor := normalizeToken(aff.Vendor)
	normProd := normalizeToken(aff.Product)
	normPkg := normalizeToken(aff.PackageName)

	if hasRule {
		prodMatch := containsToken(rule.products, normProd) || containsToken(rule.products, normPkg)
		if !prodMatch {
			return "", 0
		}
		vendorMatch := vendorMatches(rule.vendors, normVendor)
		if rule.requireVendor && !vendorMatch {
			return "", 0
		}
		if vendorMatch {
			return "vendor+product", 2
		}
		return "product", 1
	}

	// Generic fallback for packages not listed in knownPackages.
	base := normalizeToken(lookupBaseName(pkg.Name))
	if pkg.Kind == "source" && strings.Contains(base, "/") {
		return "", 0
	}
	if base == "" {
		return "", 0
	}
	if normProd == base || normPkg == base {
		// Avoid high false-positive rate on very short unknown names without vendor confirmation.
		if len(base) <= 3 {
			return "", 0
		}
		return "product", 1
	}
	return "", 0
}

func matchEcosystem(eco, coord string, aff Affected) bool {
	candidates := []string{
		strings.ToLower(strings.TrimSpace(aff.PackageName)),
		strings.ToLower(strings.TrimSpace(aff.Product)),
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if eco == "golang" {
			if c == coord || strings.HasPrefix(c, coord+"/") {
				return true
			}
		} else if c == coord {
			return true
		}
	}
	if affRepo := normalizeRepoURL(aff.Repo); affRepo != "" {
		if affRepo == coord || strings.HasPrefix(coord, affRepo+"/") {
			return true
		}
	}
	return false
}

func matchCPE(pkg eval.PackageSummary, rule pkgRule, hasRule bool, cpes []string) bool {
	for _, cpe := range cpes {
		parts := strings.Split(cpe, ":")
		if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
			continue
		}
		part := parts[2]
		if part != "a" && part != "o" && part != "*" {
			continue
		}
		vendor := normalizeToken(parts[3])
		product := normalizeToken(parts[4])
		if product == "" || product == "*" || product == "-" {
			continue
		}
		if hasRule {
			if !containsToken(rule.products, product) {
				continue
			}
			if rule.requireVendor && vendor != "*" && vendor != "-" && !vendorMatches(rule.vendors, vendor) {
				continue
			}
			return true
		}
		base := normalizeToken(lookupBaseName(pkg.Name))
		if len(base) > 3 && product == base {
			return true
		}
	}
	return false
}

func containsToken(list []string, target string) bool {
	if target == "" {
		return false
	}
	for _, item := range list {
		if normalizeToken(item) == target {
			return true
		}
	}
	return false
}

func vendorMatches(allowed []string, vendor string) bool {
	if vendor == "" || vendor == "n/a" || vendor == "unknown" {
		return false
	}
	for _, a := range allowed {
		na := normalizeToken(a)
		if vendor == na || (len(na) >= 3 && strings.Contains(vendor, na)) {
			return true
		}
	}
	return false
}
