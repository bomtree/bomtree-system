package cve

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/lockfile"
)

// Record models the subset of CVE JSON 5.0/5.1 fields used for matching and reporting.
type Record struct {
	DataType    string     `json:"dataType,omitempty"`
	DataVersion string     `json:"dataVersion,omitempty"`
	CVEMetadata Metadata   `json:"cveMetadata"`
	Containers  Containers `json:"containers"`
}

// Metadata identifies a CVE entry and its lifecycle state/timestamps.
type Metadata struct {
	CVEID         string `json:"cveId"`
	State         string `json:"state"`
	DatePublished string `json:"datePublished,omitempty"`
	DateUpdated   string `json:"dateUpdated,omitempty"`
}

// Containers wraps CNA and ADP containers in a CVE JSON 5.0 record.
type Containers struct {
	CNA CNAContainer   `json:"cna"`
	ADP []ADPContainer `json:"adp,omitempty"`
}

// CNAContainer holds the primary CNA advisory data.
type CNAContainer struct {
	Title        string      `json:"title,omitempty"`
	Descriptions []LangValue `json:"descriptions,omitempty"`
	Affected     []Affected  `json:"affected,omitempty"`
	Metrics      []Metric    `json:"metrics,omitempty"`
	References   []Reference `json:"references,omitempty"`
}

// ADPContainer holds additional data provider enrichments (e.g., CISA Vulnrichment CVSS/affected).
type ADPContainer struct {
	Affected []Affected `json:"affected,omitempty"`
	Metrics  []Metric   `json:"metrics,omitempty"`
}

// Affected describes an affected product/package and its version ranges.
type Affected struct {
	Vendor        string         `json:"vendor,omitempty"`
	Product       string         `json:"product,omitempty"`
	PackageName   string         `json:"packageName,omitempty"`
	CollectionURL string         `json:"collectionURL,omitempty"`
	Repo          string         `json:"repo,omitempty"`
	CPEs          []string       `json:"cpes,omitempty"`
	DefaultStatus string         `json:"defaultStatus,omitempty"`
	Versions      []VersionEntry `json:"versions,omitempty"`
}

// VersionEntry describes an affected or unaffected version or version range.
type VersionEntry struct {
	Version         string          `json:"version,omitempty"`
	Status          string          `json:"status,omitempty"`
	LessThan        string          `json:"lessThan,omitempty"`
	LessThanOrEqual string          `json:"lessThanOrEqual,omitempty"`
	VersionType     string          `json:"versionType,omitempty"`
	Changes         []VersionChange `json:"changes,omitempty"`
}

// VersionChange records a status transition at a specific version.
type VersionChange struct {
	At     string `json:"at"`
	Status string `json:"status"`
}

// LangValue stores a localized string entry.
type LangValue struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// Metric captures CVSS metrics inside CNA or ADP containers.
type Metric struct {
	CVSSV4_0 *CVSSData `json:"cvssV4_0,omitempty"`
	CVSSV3_1 *CVSSData `json:"cvssV3_1,omitempty"`
	CVSSV3_0 *CVSSData `json:"cvssV3_0,omitempty"`
	CVSSV2_0 *CVSSData `json:"cvssV2_0,omitempty"`
}

// CVSSData holds score and severity from a CVSS metric block.
type CVSSData struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity,omitempty"`
}

// Reference points to an external advisory, patch, or issue URL.
type Reference struct {
	URL  string `json:"url"`
	Name string `json:"name,omitempty"`
}

// ID returns the CVE identifier.
func (r *Record) ID() string {
	return strings.TrimSpace(r.CVEMetadata.CVEID)
}

// IsRejected reports whether the CVE has been rejected.
func (r *Record) IsRejected() bool {
	return strings.EqualFold(strings.TrimSpace(r.CVEMetadata.State), "REJECTED")
}

// Summary returns the preferred English description, falling back to title or the first description.
func (r *Record) Summary() string {
	for _, d := range r.Containers.CNA.Descriptions {
		lang := strings.ToLower(strings.TrimSpace(d.Lang))
		if (lang == "en" || strings.HasPrefix(lang, "en-")) && strings.TrimSpace(d.Value) != "" {
			return strings.TrimSpace(d.Value)
		}
	}
	if t := strings.TrimSpace(r.Containers.CNA.Title); t != "" {
		return t
	}
	for _, d := range r.Containers.CNA.Descriptions {
		if strings.TrimSpace(d.Value) != "" {
			return strings.TrimSpace(d.Value)
		}
	}
	return ""
}

// SeverityAndScore scans CNA and ADP metrics and returns the highest CVSS severity and score.
func (r *Record) SeverityAndScore() (string, float64) {
	var bestScore float64
	var bestSev string
	consider := func(c *CVSSData) {
		if c == nil {
			return
		}
		sev := strings.ToUpper(strings.TrimSpace(c.BaseSeverity))
		if sev == "" && c.BaseScore > 0 {
			sev = deriveSeverity(c.BaseScore)
		}
		if c.BaseScore > bestScore || (c.BaseScore == bestScore && bestSev == "" && sev != "") {
			bestScore = c.BaseScore
			bestSev = sev
		}
	}
	for _, m := range r.Containers.CNA.Metrics {
		consider(m.CVSSV4_0)
		consider(m.CVSSV3_1)
		consider(m.CVSSV3_0)
		consider(m.CVSSV2_0)
	}
	for _, adp := range r.Containers.ADP {
		for _, m := range adp.Metrics {
			consider(m.CVSSV4_0)
			consider(m.CVSSV3_1)
			consider(m.CVSSV3_0)
			consider(m.CVSSV2_0)
		}
	}
	return bestSev, bestScore
}

func deriveSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return ""
	}
}

// ReferenceURLs returns deduplicated non-empty reference URLs preserving order.
func (r *Record) ReferenceURLs() []string {
	seen := make(map[string]bool, len(r.Containers.CNA.References))
	var out []string
	for _, ref := range r.Containers.CNA.References {
		u := strings.TrimSpace(ref.URL)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// AllAffected returns CNA affected entries followed by any ADP affected entries.
func (r *Record) AllAffected() []Affected {
	total := len(r.Containers.CNA.Affected)
	for _, adp := range r.Containers.ADP {
		total += len(adp.Affected)
	}
	if total == 0 {
		return nil
	}
	out := make([]Affected, 0, total)
	out = append(out, r.Containers.CNA.Affected...)
	for _, adp := range r.Containers.ADP {
		out = append(out, adp.Affected...)
	}
	return out
}

// Match represents a single CVE matching a declared Bomtree package version.
type Match struct {
	CVEID          string   `json:"cve_id"`
	State          string   `json:"state,omitempty"`
	DatePublished  string   `json:"date_published,omitempty"`
	DateUpdated    string   `json:"date_updated,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	Score          float64  `json:"score,omitempty"`
	Package        string   `json:"package"`
	Version        string   `json:"version"`
	Kind           string   `json:"kind,omitempty"`
	PURL           string   `json:"purl,omitempty"`
	Homepage       string   `json:"homepage,omitempty"`
	MatchedVendor  string   `json:"matched_vendor,omitempty"`
	MatchedProduct string   `json:"matched_product,omitempty"`
	MatchedBy      string   `json:"matched_by"`
	AffectedRange  string   `json:"affected_range,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	References     []string `json:"references,omitempty"`
	IgnoreReason   string   `json:"ignore_reason,omitempty"`
}

// SeveritySummary counts CVE matches grouped by severity.
type SeveritySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Total    int `json:"total"`
}

// Report is the structured result returned by bomtree cve-check.
type Report struct {
	CheckedAt       time.Time       `json:"checked_at"`
	FeedSources     []string        `json:"feed_sources"`
	RepoURL         string          `json:"repo_url,omitempty"`
	CommitSHA       string          `json:"commit_sha,omitempty"`
	PackagesChecked int             `json:"packages_checked"`
	CVEsScanned     int             `json:"cves_scanned"`
	Summary         SeveritySummary `json:"summary"`
	Matches         []Match         `json:"matches"`
	Ignored         []Match         `json:"ignored,omitempty"`
}

// SeverityRank maps a severity label to a numeric rank for sorting (higher is more severe).
func SeverityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

// ComputeSeveritySummary aggregates match counts by severity.
func ComputeSeveritySummary(matches []Match) SeveritySummary {
	var s SeveritySummary
	s.Total = len(matches)
	for _, m := range matches {
		switch strings.ToUpper(strings.TrimSpace(m.Severity)) {
		case "CRITICAL":
			s.Critical++
		case "HIGH":
			s.High++
		case "MEDIUM":
			s.Medium++
		case "LOW":
			s.Low++
		default:
			s.Unknown++
		}
	}
	return s
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-3]) + "..."
}

// FormatMarkdownSummary renders report as a GitHub-Flavored Markdown overview.
func FormatMarkdownSummary(report Report) string {
	summary := report.Summary
	if summary.Total == 0 && len(report.Matches) > 0 {
		summary = ComputeSeveritySummary(report.Matches)
	}

	var b strings.Builder
	b.WriteString("# Bomtree CVE Report\n\n")
	fmt.Fprintf(&b, "- **Checked at:** %s\n", report.CheckedAt.UTC().Format(time.RFC3339))
	if report.RepoURL != "" {
		repoLabel := report.RepoURL
		if report.CommitSHA != "" && report.CommitSHA != "working-tree" {
			short := report.CommitSHA
			if len(short) > 12 {
				short = short[:12]
			}
			repoLabel = fmt.Sprintf("%s@%s", report.RepoURL, short)
		}
		fmt.Fprintf(&b, "- **Repository:** `%s`\n", repoLabel)
	}
	fmt.Fprintf(&b, "- **Packages checked:** %d\n", report.PackagesChecked)
	fmt.Fprintf(&b, "- **CVEs scanned:** %d\n", report.CVEsScanned)
	if len(report.FeedSources) > 0 {
		fmt.Fprintf(&b, "- **Feed sources:** %s\n", strings.Join(report.FeedSources, ", "))
	}

	b.WriteString("\n## Severity Overview\n\n")
	b.WriteString("| Critical | High | Medium | Low | Unknown | Total |\n")
	b.WriteString("| ---: | ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d |\n",
		summary.Critical, summary.High, summary.Medium, summary.Low, summary.Unknown, summary.Total)

	if len(report.Matches) == 0 {
		b.WriteString("\nNo matching CVEs found.\n")
		return b.String()
	}

	type pkgKey struct {
		pkg  string
		ver  string
		kind string
	}
	type pkgRow struct {
		key    pkgKey
		counts SeveritySummary
		maxSev int
	}
	pkgMap := make(map[pkgKey]*pkgRow)
	for _, m := range report.Matches {
		k := pkgKey{pkg: m.Package, ver: m.Version, kind: m.Kind}
		row, ok := pkgMap[k]
		if !ok {
			row = &pkgRow{key: k}
			pkgMap[k] = row
		}
		row.counts.Total++
		rank := SeverityRank(m.Severity)
		if rank > row.maxSev {
			row.maxSev = rank
		}
		switch rank {
		case 4:
			row.counts.Critical++
		case 3:
			row.counts.High++
		case 2:
			row.counts.Medium++
		case 1:
			row.counts.Low++
		default:
			row.counts.Unknown++
		}
	}
	rows := make([]*pkgRow, 0, len(pkgMap))
	for _, r := range pkgMap {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].maxSev != rows[j].maxSev {
			return rows[i].maxSev > rows[j].maxSev
		}
		if rows[i].counts.Total != rows[j].counts.Total {
			return rows[i].counts.Total > rows[j].counts.Total
		}
		if rows[i].key.pkg != rows[j].key.pkg {
			return rows[i].key.pkg < rows[j].key.pkg
		}
		if rows[i].key.ver != rows[j].key.ver {
			return rows[i].key.ver < rows[j].key.ver
		}
		return rows[i].key.kind < rows[j].key.kind
	})

	b.WriteString("\n## Affected Packages\n\n")
	b.WriteString("| Package | Version | Kind | Critical | High | Medium | Low | Unknown | Total |\n")
	b.WriteString("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | %d | %d | %d | %d | %d | %d |\n",
			escapeMarkdownCell(r.key.pkg),
			escapeMarkdownCell(r.key.ver),
			escapeMarkdownCell(r.key.kind),
			r.counts.Critical,
			r.counts.High,
			r.counts.Medium,
			r.counts.Low,
			r.counts.Unknown,
			r.counts.Total,
		)
	}

	const maxDetailRows = 300
	sorted := append([]Match(nil), report.Matches...)
	SortMatches(sorted)

	b.WriteString("\n## Matched CVEs\n\n")
	b.WriteString("| Severity | Score | CVE | Package | Version | Affected Range | Summary |\n")
	b.WriteString("| :--- | ---: | :--- | :--- | :--- | :--- | :--- |\n")
	limit := len(sorted)
	if limit > maxDetailRows {
		limit = maxDetailRows
	}
	for _, m := range sorted[:limit] {
		sev := strings.ToUpper(strings.TrimSpace(m.Severity))
		if sev == "" {
			sev = "UNKNOWN"
		}
		scoreStr := "-"
		if m.Score > 0 {
			scoreStr = fmt.Sprintf("%.1f", m.Score)
		}
		rng := escapeMarkdownCell(m.AffectedRange)
		if rng == "" {
			rng = "-"
		}
		desc := escapeMarkdownCell(truncateRunes(m.Summary, 160))
		if desc == "" {
			desc = "-"
		}
		fmt.Fprintf(&b, "| %s | %s | [%s](https://www.cve.org/CVERecord?id=%s) | `%s` | `%s` | %s | %s |\n",
			sev,
			scoreStr,
			m.CVEID, m.CVEID,
			escapeMarkdownCell(m.Package),
			escapeMarkdownCell(m.Version),
			rng,
			desc,
		)
	}
	if len(sorted) > maxDetailRows {
		fmt.Fprintf(&b, "\n*Showing top %d of %d matches; see the full JSON report artifact for the remaining %d entries.*\n",
			maxDetailRows, len(sorted), len(sorted)-maxDetailRows)
	}
	return b.String()
}

// ToAdvisories converts CVE matches into lockfile.Advisory records compatible with bomtree audit.
func ToAdvisories(matches []Match) []lockfile.Advisory {
	type key struct {
		cveID string
		pkg   string
	}
	type entry struct {
		adv      lockfile.Advisory
		versions map[string]bool
	}
	grouped := make(map[key]*entry)
	for _, m := range matches {
		k := key{cveID: m.CVEID, pkg: m.Package}
		e, ok := grouped[k]
		if !ok {
			e = &entry{
				adv: lockfile.Advisory{
					ID:       m.CVEID,
					Package:  m.Package,
					Severity: m.Severity,
					Summary:  m.Summary,
				},
				versions: make(map[string]bool),
			}
			grouped[k] = e
		}
		if m.Version != "" {
			e.versions[m.Version] = true
		}
	}

	keys := make([]key, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].cveID != keys[j].cveID {
			return keys[i].cveID < keys[j].cveID
		}
		return keys[i].pkg < keys[j].pkg
	})

	out := make([]lockfile.Advisory, 0, len(keys))
	for _, k := range keys {
		e := grouped[k]
		vers := make([]string, 0, len(e.versions))
		for v := range e.versions {
			vers = append(vers, v)
		}
		sort.Strings(vers)
		e.adv.AffectedVersions = vers
		out = append(out, e.adv)
	}
	return out
}
