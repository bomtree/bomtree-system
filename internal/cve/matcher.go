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
	"bind":            {products: []string{"bind", "bind 9", "bind9"}, vendors: []string{"isc", "internet systems consortium"}, requireVendor: true},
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
	"libpng":          {products: []string{"libpng"}, vendors: []string{"libpng", "png", "glennrp"}},
	"m4":              {products: []string{"m4", "gnu m4"}, vendors: []string{"gnu"}, requireVendor: true},
	"make":            {products: []string{"make", "gnu make"}, vendors: []string{"gnu"}, requireVendor: true},
	"nginx":           {products: []string{"nginx"}, vendors: []string{"f5", "nginx"}},
	"openssl":         {products: []string{"openssl"}, vendors: []string{"openssl"}},
	"pcre2":           {products: []string{"pcre2"}, vendors: []string{"pcre", "pcre2"}},
	"perl":            {products: []string{"perl"}, vendors: []string{"perl"}},
	"pkg-config":      {products: []string{"pkg-config", "pkgconf"}, vendors: []string{"freedesktop", "pkg-config", "pkgconf"}},
	"python":          {products: []string{"python", "cpython"}, vendors: []string{"python", "python software foundation"}, requireVendor: true},
	"sqlite":          {products: []string{"sqlite", "sqlite3"}, vendors: []string{"sqlite"}},
	"zlib":            {products: []string{"zlib"}, vendors: []string{"zlib", "madler", "gnu"}},
	"gmp":             {products: []string{"gmp", "gnu mp"}, vendors: []string{"gnu", "gmplib"}, requireVendor: true},
	"mpfr":            {products: []string{"mpfr"}, vendors: []string{"gnu", "mpfr"}, requireVendor: true},
	"mpc":             {products: []string{"mpc", "gnu mpc"}, vendors: []string{"gnu"}, requireVendor: true},
}

type indexedPkg struct {
	pkg         eval.PackageSummary
	rule        pkgRule
	hasRule     bool
	eco         string
	coord       string
	homeRepo    string
	base        string
	patchedCVEs map[string]bool
	ignoredCVEs map[string]string
}

// Matcher pre-indexes Bomtree packages so scanning hundreds of thousands of CVEs is fast.
type Matcher struct {
	pkgs         []indexedPkg
	goStdlibPkgs []int
	byRepo       map[string][]int
	byEco        map[string][]int
	byProduct    map[string][]int
}

// NewMatcher builds an indexed Matcher for pkgs.
func NewMatcher(pkgs []eval.PackageSummary) *Matcher {
	m := &Matcher{
		pkgs:      make([]indexedPkg, len(pkgs)),
		byRepo:    make(map[string][]int),
		byEco:     make(map[string][]int),
		byProduct: make(map[string][]int),
	}
	for i, pkg := range pkgs {
		if pkg.Kind == "meta" {
			continue
		}
		base := normalizeToken(lookupBaseName(pkg.Name))
		rule, hasRule := knownPackages[lookupBaseName(pkg.Name)]
		eco, coord := parseEcosystemTarget(pkg)
		homeRepo := normalizeRepoURL(pkg.Homepage)

		var patchedCVEs map[string]bool
		for _, id := range pkg.PatchedCVEs {
			norm := strings.ToUpper(strings.TrimSpace(id))
			if norm == "" {
				continue
			}
			if patchedCVEs == nil {
				patchedCVEs = make(map[string]bool, len(pkg.PatchedCVEs))
			}
			patchedCVEs[norm] = true
		}

		var ignoredCVEs map[string]string
		for id, reason := range pkg.IgnoredCVEs {
			norm := strings.ToUpper(strings.TrimSpace(id))
			trimmed := strings.TrimSpace(reason)
			if norm == "" || trimmed == "" {
				continue
			}
			if ignoredCVEs == nil {
				ignoredCVEs = make(map[string]string, len(pkg.IgnoredCVEs))
			}
			ignoredCVEs[norm] = trimmed
		}

		m.pkgs[i] = indexedPkg{
			pkg:         pkg,
			rule:        rule,
			hasRule:     hasRule,
			eco:         eco,
			coord:       coord,
			homeRepo:    homeRepo,
			base:        base,
			patchedCVEs: patchedCVEs,
			ignoredCVEs: ignoredCVEs,
		}

		if hasRule && rule.goStdlib {
			m.goStdlibPkgs = append(m.goStdlibPkgs, i)
		}
		if homeRepo != "" {
			m.byRepo[homeRepo] = append(m.byRepo[homeRepo], i)
		}
		if eco != "" && coord != "" {
			key := eco + ":" + coord
			m.byEco[key] = append(m.byEco[key], i)
		}
		if hasRule {
			seen := make(map[string]bool, len(rule.products))
			for _, p := range rule.products {
				np := normalizeToken(p)
				if np != "" && !seen[np] {
					seen[np] = true
					m.byProduct[np] = append(m.byProduct[np], i)
				}
			}
		} else if !(pkg.Kind == "source" && strings.Contains(base, "/")) && len(base) > 3 {
			m.byProduct[base] = append(m.byProduct[base], i)
		}
	}
	return m
}

// MatchRecord evaluates a single CVE record against the indexed packages.
func (m *Matcher) MatchRecord(rec *Record) []Match {
	if m == nil || rec == nil || rec.IsRejected() || len(m.pkgs) == 0 {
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

	var best map[matchKey]rankedMatch
	var sev string
	var score float64
	var summary string
	var refs []string
	metaLoaded := false
	recIDUpper := strings.ToUpper(rec.ID())

	for _, aff := range rec.AllAffected() {
		if isDistroPackageAffected(aff) {
			continue
		}
		candidates := m.candidateIndices(aff)
		if len(candidates) == 0 {
			continue
		}
		for _, idx := range candidates {
			ip := m.pkgs[idx]
			if len(ip.patchedCVEs) > 0 && ip.patchedCVEs[recIDUpper] {
				continue
			}
			matchedBy, rank := matchAffected(ip.pkg, ip.rule, ip.hasRule, aff)
			if matchedBy == "" {
				continue
			}
			affected, rng := IsVersionAffected(ip.pkg.Version, aff)
			if !affected {
				continue
			}
			if !metaLoaded {
				sev, score = rec.SeverityAndScore()
				summary = rec.Summary()
				refs = rec.ReferenceURLs()
				metaLoaded = true
			}
			if best == nil {
				best = make(map[matchKey]rankedMatch)
			}
			ignoreReason := ""
			if len(ip.ignoredCVEs) > 0 {
				ignoreReason = ip.ignoredCVEs[recIDUpper]
			}
			match := Match{
				CVEID:          rec.ID(),
				State:          rec.CVEMetadata.State,
				DatePublished:  rec.CVEMetadata.DatePublished,
				DateUpdated:    rec.CVEMetadata.DateUpdated,
				Severity:       sev,
				Score:          score,
				Package:        ip.pkg.Name,
				Version:        ip.pkg.Version,
				Kind:           ip.pkg.Kind,
				PURL:           ip.pkg.PURL,
				Homepage:       ip.pkg.Homepage,
				MatchedVendor:  aff.Vendor,
				MatchedProduct: firstNonEmpty(aff.PackageName, aff.Product),
				MatchedBy:      matchedBy,
				AffectedRange:  rng,
				Summary:        summary,
				References:     refs,
				IgnoreReason:   ignoreReason,
			}
			k := matchKey{cveID: match.CVEID, pkg: match.Package, version: match.Version}
			if prev, ok := best[k]; !ok || rank > prev.rank {
				best[k] = rankedMatch{match: match, rank: rank}
			}
		}
	}

	if len(best) == 0 {
		return nil
	}
	out := make([]Match, 0, len(best))
	for _, rm := range best {
		out = append(out, rm.match)
	}
	return out
}

func (m *Matcher) candidateIndices(aff Affected) []int {
	var out []int
	var seen map[int]bool
	addSlice := func(idxs []int) {
		if len(idxs) == 0 {
			return
		}
		if len(out) == 0 && len(idxs) == 1 {
			out = append(out, idxs[0])
			return
		}
		if seen == nil {
			seen = make(map[int]bool, len(out)+len(idxs))
			for _, existing := range out {
				seen[existing] = true
			}
		}
		for _, idx := range idxs {
			if !seen[idx] {
				seen[idx] = true
				out = append(out, idx)
			}
		}
	}

	// Go stdlib candidates.
	if len(m.goStdlibPkgs) > 0 &&
		(strings.EqualFold(strings.TrimSpace(aff.Vendor), "Go standard library") ||
			strings.EqualFold(strings.TrimSpace(aff.PackageName), "stdlib")) {
		addSlice(m.goStdlibPkgs)
	}

	// Repo URL candidates.
	if len(m.byRepo) > 0 || len(m.byEco) > 0 {
		if affRepo := normalizeRepoURL(aff.Repo); affRepo != "" {
			if idxs, ok := m.byRepo[affRepo]; ok {
				addSlice(idxs)
			}
			if len(m.byEco) > 0 {
				addSlice(m.byEco["golang:"+affRepo])
				addSlice(m.byEco["cargo:"+affRepo])
				addSlice(m.byEco["pypi:"+affRepo])
				for i := strings.IndexByte(affRepo, '/'); i >= 0; {
					prefix := affRepo[:i]
					addSlice(m.byEco["golang:"+prefix])
					next := strings.IndexByte(affRepo[i+1:], '/')
					if next < 0 {
						break
					}
					i = i + 1 + next
				}
			}
		}
	}

	// Ecosystem (PURL) candidates.
	if len(m.byEco) > 0 {
		for _, raw := range [2]string{aff.PackageName, aff.Product} {
			c := strings.ToLower(strings.TrimSpace(raw))
			if c == "" {
				continue
			}
			addSlice(m.byEco["cargo:"+c])
			addSlice(m.byEco["pypi:"+c])
			addSlice(m.byEco["golang:"+c])
			// Go subpackages like golang.org/x/crypto/ssh match parent module golang.org/x/crypto.
			for slash := strings.LastIndexByte(c, '/'); slash > 0; slash = strings.LastIndexByte(c[:slash], '/') {
				addSlice(m.byEco["golang:"+c[:slash]])
			}
		}
		// Match golang modules whose coord is a subpath of affRepo (handled above via prefix) or vice versa.
		if affRepo := normalizeRepoURL(aff.Repo); affRepo != "" {
			for key, idxs := range m.byEco {
				if strings.HasPrefix(key, "golang:") {
					coord := strings.TrimPrefix(key, "golang:")
					if coord == affRepo || strings.HasPrefix(coord, affRepo+"/") {
						addSlice(idxs)
					}
				}
			}
		}
	}

	// Normalized product / packageName candidates.
	if normProd := normalizeToken(aff.Product); normProd != "" {
		addSlice(m.byProduct[normProd])
	}
	if normPkg := normalizeToken(aff.PackageName); normPkg != "" {
		addSlice(m.byProduct[normPkg])
	}

	// CPE 2.3 product candidates.
	for _, cpe := range aff.CPEs {
		parts := strings.Split(cpe, ":")
		if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
			continue
		}
		part := parts[2]
		if part != "a" && part != "o" && part != "*" {
			continue
		}
		product := normalizeToken(parts[4])
		if product != "" && product != "*" && product != "-" {
			addSlice(m.byProduct[product])
		}
	}

	return out
}

// SortMatches orders matches by severity descending, score descending, package, version, and CVE ID.
func SortMatches(matches []Match) {
	sort.Slice(matches, func(i, j int) bool {
		ri, rj := SeverityRank(matches[i].Severity), SeverityRank(matches[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		if matches[i].Package != matches[j].Package {
			return matches[i].Package < matches[j].Package
		}
		if matches[i].Version != matches[j].Version {
			return matches[i].Version < matches[j].Version
		}
		return matches[i].CVEID < matches[j].CVEID
	})
}

// Check evaluates all pkgs against feed and returns deterministic, deduplicated active CVE matches
// sorted by severity descending, score descending, package, version, and CVE ID.
// CVEs listed in a package's IgnoredCVEs map are excluded.
func Check(pkgs []eval.PackageSummary, feed *Feed) []Match {
	active, _ := CheckWithIgnored(pkgs, feed)
	return active
}

// CheckWithIgnored evaluates all pkgs against feed and returns deterministic, deduplicated
// active CVE matches alongside matches suppressed by a package's IgnoredCVEs map.
func CheckWithIgnored(pkgs []eval.PackageSummary, feed *Feed) ([]Match, []Match) {
	if feed == nil || len(pkgs) == 0 || len(feed.Records) == 0 {
		return nil, nil
	}

	matcher := NewMatcher(pkgs)

	type matchKey struct {
		cveID   string
		pkg     string
		version string
	}
	best := make(map[matchKey]Match)
	for _, rec := range feed.Records {
		for _, match := range matcher.MatchRecord(rec) {
			k := matchKey{cveID: match.CVEID, pkg: match.Package, version: match.Version}
			best[k] = match
		}
	}

	if len(best) == 0 {
		return nil, nil
	}
	var active, ignored []Match
	for _, match := range best {
		if match.IgnoreReason != "" {
			ignored = append(ignored, match)
		} else {
			active = append(active, match)
		}
	}
	if len(active) > 0 {
		SortMatches(active)
	}
	if len(ignored) > 0 {
		SortMatches(ignored)
	}
	return active, ignored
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
				coordVal := strings.ToLower(strings.Trim(pathPart, "/"))
				switch eco {
				case "golang":
					// Exclude bootstrap/toolchain PURLs like pkg:golang/go@1.22.6.
					if strings.Contains(coordVal, ".") {
						return eco, coordVal
					}
				case "cargo", "pypi":
					return eco, coordVal
				}
			}
		}
	}
	lowerName := strings.ToLower(pkg.Name)
	switch {
	case strings.HasPrefix(lowerName, "go-mod/"):
		coordVal := strings.TrimPrefix(lowerName, "go-mod/")
		if strings.Contains(coordVal, ".") {
			return "golang", coordVal
		}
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
	if hasConflictingEcosystemSource(eco, aff) {
		return false
	}
	if eco == "cargo" && !isEcosystemCollectionURL("cargo", aff.CollectionURL) {
		if rule, ok := knownPackages[coord]; ok {
			normVendor := normalizeToken(aff.Vendor)
			if !strings.Contains(normVendor, "rust") && vendorMatches(rule.vendors, normVendor) {
				return false
			}
		}
	}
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

func ecosystemForCollectionHost(host string) string {
	host = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(host)), "www.")
	switch host {
	case "crates.io", "static.crates.io", "docs.rs":
		return "cargo"
	case "pkg.go.dev", "proxy.golang.org", "sum.golang.org", "golang.org":
		return "golang"
	case "pypi.org", "pypi.python.org", "files.pythonhosted.org":
		return "pypi"
	case "drupal.org",
		"npmjs.com", "registry.npmjs.org", "yarnpkg.com",
		"rubygems.org",
		"packagist.org",
		"wordpress.org", "plugins.svn.wordpress.org",
		"search.maven.org", "central.sonatype.com", "repo.maven.apache.org", "repo1.maven.org",
		"nuget.org",
		"hex.pm",
		"cran.r-project.org",
		"metacpan.org", "cpan.org",
		"pub.dev",
		"cocoapods.org",
		"hackage.haskell.org",
		"extensions.joomla.org",
		"extensions.typo3.org":
		return "other"
	default:
		return ""
	}
}

func isEcosystemCollectionURL(eco, rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return ecosystemForCollectionHost(u.Hostname()) == eco
}

func hasConflictingEcosystemSource(eco string, aff Affected) bool {
	if rawURL := strings.TrimSpace(aff.CollectionURL); rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			if owner := ecosystemForCollectionHost(u.Hostname()); owner != "" && owner != eco {
				return true
			}
		}
	}
	if rawRepo := strings.TrimSpace(aff.Repo); rawRepo != "" {
		if u, err := url.Parse(rawRepo); err == nil {
			host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
			if host == "git.drupalcode.org" {
				return true
			}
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

// isDistroPackageAffected reports whether aff describes a downstream Linux distro
// package (e.g. Red Hat SADP RPM or Debian deb entries) rather than an upstream
// software release. Distro version strings (epochs, "+really" re-versioning,
// "~" pre-releases, package revisions) are not comparable with upstream versions.
func isDistroPackageAffected(aff Affected) bool {
	if len(aff.Versions) > 0 {
		allDistro := true
		for _, ve := range aff.Versions {
			switch strings.ToLower(strings.TrimSpace(ve.VersionType)) {
			case "rpm", "deb", "dpkg", "debian", "apk", "ebuild":
			default:
				allDistro = false
			}
			if !allDistro {
				break
			}
		}
		if allDistro {
			return true
		}
	}

	if rawURL := strings.TrimSpace(aff.CollectionURL); rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			switch strings.ToLower(u.Hostname()) {
			case "access.redhat.com",
				"packages.fedoraproject.org",
				"dl.fedoraproject.org",
				"src.fedoraproject.org",
				"security.suse.com",
				"build.opensuse.org",
				"packages.debian.org",
				"security-tracker.debian.org",
				"tracker.debian.org",
				"packages.ubuntu.com",
				"launchpad.net",
				"pkgs.alpinelinux.org",
				"packages.gentoo.org":
				return true
			}
		}
	}

	normVendor := normalizeToken(aff.Vendor)
	if (normVendor == "red hat" || normVendor == "redhat") &&
		strings.TrimSpace(aff.PackageName) != "" &&
		strings.TrimSpace(aff.Product) != "" {
		prodLower := strings.ToLower(aff.Product)
		if strings.Contains(prodLower, "red hat") ||
			strings.Contains(prodLower, "rhel") ||
			strings.Contains(prodLower, "openshift") ||
			strings.Contains(prodLower, "fedora") {
			return true
		}
	}

	return false
}
