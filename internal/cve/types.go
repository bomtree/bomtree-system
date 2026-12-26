package cve

import (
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
}

// Report is the structured result returned by bomtree cve-check.
type Report struct {
	CheckedAt       time.Time `json:"checked_at"`
	FeedSources     []string  `json:"feed_sources"`
	RepoURL         string    `json:"repo_url,omitempty"`
	CommitSHA       string    `json:"commit_sha,omitempty"`
	PackagesChecked int       `json:"packages_checked"`
	CVEsScanned     int       `json:"cves_scanned"`
	Matches         []Match   `json:"matches"`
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
