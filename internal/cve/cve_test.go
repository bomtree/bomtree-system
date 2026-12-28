package cve

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/lockfile"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.40", "2.40.0", 0},
		{"3.3", "3.3.2", -1},
		{"v1.24.3", "1.24.3", 0},
		{"1.24.0-0", "1.24.0", -1},
		{"1.24.0", "1.24.3", -1},
		{"1.1.1k", "1.1.1w", -1},
		{"1.1.1", "1.1.1a", -1},
		{"20241126", "20250101", -1},
		{"8.24.0", "8.10.0", 1},
		{"1.3.1+build.1", "1.3.1", 0},
	}
	for _, tc := range cases {
		got := CompareVersions(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestIsVersionAffected(t *testing.T) {
	cases := []struct {
		name string
		ver  string
		aff  Affected
		want bool
	}{
		{
			name: "lessThan match",
			ver:  "3.3.2",
			aff: Affected{
				Versions: []VersionEntry{{Version: "3.3.0", LessThan: "3.3.3", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "lessThan fixed",
			ver:  "3.3.3",
			aff: Affected{
				Versions: []VersionEntry{{Version: "3.3.0", LessThan: "3.3.3", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "lessThanOrEqual inclusive",
			ver:  "1.27.3",
			aff: Affected{
				Versions: []VersionEntry{{Version: "0", LessThanOrEqual: "1.27.3", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "wildcard match",
			ver:  "3.3.2",
			aff: Affected{
				Versions: []VersionEntry{{Version: "3.3.*", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "inline expression match",
			ver:  "8.9.1",
			aff: Affected{
				Versions: []VersionEntry{{Version: "< 8.10.0", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "inline compound expression no match",
			ver:  "0.9.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0, < 2.0", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "changes transition to unaffected",
			ver:  "1.23.5",
			aff: Affected{
				Versions: []VersionEntry{{
					Version: "1.23.0",
					Status:  "affected",
					Changes: []VersionChange{{At: "1.23.5", Status: "unaffected"}},
				}},
			},
			want: false,
		},
		{
			name: "changes transition still affected",
			ver:  "1.23.2",
			aff: Affected{
				Versions: []VersionEntry{{
					Version: "1.23.0",
					Status:  "affected",
					Changes: []VersionChange{{At: "1.23.5", Status: "unaffected"}},
				}},
			},
			want: true,
		},
		{
			name: "explicit unaffected overrides affected",
			ver:  "3.3.2",
			aff: Affected{
				Versions: []VersionEntry{
					{Version: "3.3.0", LessThan: "3.4.0", Status: "affected"},
					{Version: "3.3.2", Status: "unaffected"},
				},
			},
			want: false,
		},
		{
			name: "defaultStatus affected with newer fixed version",
			ver:  "1.3.1",
			aff: Affected{
				DefaultStatus: "affected",
				Versions: []VersionEntry{
					{Version: "1.3.0", Status: "unaffected"},
				},
			},
			want: false,
		},
		{
			name: "defaultStatus affected before fixed version",
			ver:  "1.2.9",
			aff: Affected{
				DefaultStatus: "affected",
				Versions: []VersionEntry{
					{Version: "1.3.0", Status: "unaffected"},
				},
			},
			want: true,
		},
		{
			name: "git commit sha range ignored for numeric version",
			ver:  "8.24.0",
			aff: Affected{
				Versions: []VersionEntry{
					{
						Version:     "6c6035532383e300c712e4c1cd9fdd749ed5cf59",
						LessThan:    "7103a93b05bc69ea98ed9d05d02fa9eeba533f2f",
						VersionType: "git",
						Status:      "affected",
					},
				},
			},
			want: false,
		},
		// CVE-2026-86036 exact range: ">= 4.3.0 < 4.9.4"
		{
			name: "space separated inline range below",
			ver:  "4.2.9",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 < 4.9.4", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "space separated inline range lower bound inclusive",
			ver:  "4.3.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 < 4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "space separated inline range inside upper",
			ver:  "4.9.3",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 < 4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "space separated inline range upper bound exclusive",
			ver:  "4.9.4",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 < 4.9.4", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "space separated inline range above (weechat 4.10.6)",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 < 4.9.4", Status: "affected"}},
			},
			want: false,
		},
		// Compact / no-space compound ranges
		{
			name: "compact range with space match",
			ver:  "4.5.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">=4.3.0 <4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "compact range with space above",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">=4.3.0 <4.9.4", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "compact range no space match",
			ver:  "4.5.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">=4.3.0<4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "compact range no space above",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">=4.3.0<4.9.4", Status: "affected"}},
			},
			want: false,
		},
		// && and `and` conjunctions
		{
			name: "ampersand conjunction match",
			ver:  "4.5.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 && < 4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "ampersand conjunction above",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 && < 4.9.4", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "and keyword conjunction match",
			ver:  "4.5.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 and < 4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "and keyword conjunction above",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 AND < 4.9.4", Status: "affected"}},
			},
			want: false,
		},
		// || union ranges
		{
			name: "union range branch 1 match",
			ver:  "1.2.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0.0 < 1.5.0 || >= 2.0.0 < 2.5.0", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "union range gap",
			ver:  "1.7.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0.0 < 1.5.0 || >= 2.0.0 < 2.5.0", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "union range branch 2 match",
			ver:  "2.1.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0.0 < 1.5.0 || >= 2.0.0 < 2.5.0", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "union range above",
			ver:  "2.5.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0.0 < 1.5.0 || >= 2.0.0 < 2.5.0", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "union range with exact version branch",
			ver:  "3.0.1",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0.0 < 1.5.0 || 3.0.1", Status: "affected"}},
			},
			want: true,
		},
		// != operator
		{
			name: "not equal excludes version",
			ver:  "1.2.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0.0 != 1.2.0 < 2.0.0", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "not equal allows other version in range",
			ver:  "1.3.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 1.0.0 != 1.2.0 < 2.0.0", Status: "affected"}},
			},
			want: true,
		},
		// Hyphen range and prerelease non-regression
		{
			name: "hyphen range below",
			ver:  "4.2.9",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0 - 4.9.3", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "hyphen range lower inclusive",
			ver:  "4.3.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0 - 4.9.3", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "hyphen range upper inclusive",
			ver:  "4.9.3",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0 - 4.9.3", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "hyphen range above upper",
			ver:  "4.9.4",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0 - 4.9.3", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "hyphen range far above",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0 - 4.9.3", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "prerelease exact version not treated as hyphen range",
			ver:  "1.24.0-0",
			aff: Affected{
				Versions: []VersionEntry{{Version: "1.24.0-0", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "prerelease exact version does not match different version",
			ver:  "1.24.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: "1.24.0-0", Status: "affected"}},
			},
			want: false,
		},
		// Malformed expressions
		{
			name: "malformed comma only",
			ver:  "1.0.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ",", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "malformed missing bound",
			ver:  "1.0.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">=", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "malformed trailing token",
			ver:  "4.5.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 foo", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "malformed dangling conjunction",
			ver:  "4.5.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0 &&", Status: "affected"}},
			},
			want: false,
		},
		// Inline operator in Version with LessThan
		{
			name: "inline gte in Version with LessThan matches inside",
			ver:  "4.3.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0", LessThan: "4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "inline gte in Version with LessThan rejects above",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: ">= 4.3.0", LessThan: "4.9.4", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "inline gt in Version with LessThan excludes lower",
			ver:  "4.3.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: "> 4.3.0", LessThan: "4.9.4", Status: "affected"}},
			},
			want: false,
		},
		{
			name: "inline gt in Version with LessThan includes higher",
			ver:  "4.3.1",
			aff: Affected{
				Versions: []VersionEntry{{Version: "> 4.3.0", LessThan: "4.9.4", Status: "affected"}},
			},
			want: true,
		},
		// Redundant operator in LessThan
		{
			name: "redundant operator in LessThan match",
			ver:  "4.9.3",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0", LessThan: "< 4.9.4", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "redundant operator in LessThan excluded",
			ver:  "4.9.4",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0", LessThan: "< 4.9.4", Status: "affected"}},
			},
			want: false,
		},
		// Wildcard in LessThanOrEqual
		{
			name: "wildcard lte numeric patch match",
			ver:  "4.9.3",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0", LessThanOrEqual: "4.9.*", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "wildcard lte alpha suffix match",
			ver:  "4.9a",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0", LessThanOrEqual: "4.9.*", Status: "affected"}},
			},
			want: true,
		},
		{
			name: "wildcard lte next minor excluded",
			ver:  "4.10.0",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0", LessThanOrEqual: "4.9.*", Status: "affected"}},
			},
			want: false,
		},
		// Placeholder upper bound
		{
			name: "placeholder upper bound none ignored",
			ver:  "4.10.6",
			aff: Affected{
				Versions: []VersionEntry{{Version: "4.3.0", LessThan: "none", Status: "affected"}},
			},
			want: false,
		},
		// Out-of-order Changes
		{
			name: "out of order changes unaffected at latest",
			ver:  "2.1.0",
			aff: Affected{
				Versions: []VersionEntry{{
					Version: "1.0.0",
					Status:  "affected",
					Changes: []VersionChange{
						{At: "2.0.0", Status: "unaffected"},
						{At: "1.5.0", Status: "affected"},
					},
				}},
			},
			want: false,
		},
		{
			name: "out of order changes affected between transitions",
			ver:  "1.6.0",
			aff: Affected{
				Versions: []VersionEntry{{
					Version: "1.0.0",
					Status:  "affected",
					Changes: []VersionChange{
						{At: "2.0.0", Status: "unaffected"},
						{At: "1.5.0", Status: "affected"},
					},
				}},
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := IsVersionAffected(tc.ver, tc.aff)
			if got != tc.want {
				t.Errorf("IsVersionAffected(%q, %+v) = %v, want %v", tc.ver, tc.aff, got, tc.want)
			}
		})
	}
}

func TestCVE202686036WeechatRange(t *testing.T) {
	pkgs := []eval.PackageSummary{
		{Name: "weechat", Version: "4.2.9", Kind: "binary"},
		{Name: "weechat", Version: "4.3.0", Kind: "binary"},
		{Name: "weechat", Version: "4.9.3", Kind: "binary"},
		{Name: "weechat", Version: "4.9.4", Kind: "binary"},
		{Name: "weechat", Version: "4.10.6", Kind: "binary"},
	}
	feed := &Feed{
		Records: []*Record{
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-86036", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:  "weechat",
							Product: "weechat",
							Versions: []VersionEntry{
								{Version: ">= 4.3.0 < 4.9.4", Status: "affected"},
							},
						}},
					},
				},
			},
		},
	}

	matches := Check(pkgs, feed)
	if len(matches) != 2 {
		t.Fatalf("expected 2 matches (4.3.0 and 4.9.3), got %d: %+v", len(matches), matches)
	}
	if matches[0].Version != "4.3.0" || matches[1].Version != "4.9.3" {
		t.Errorf("got matched versions [%s, %s], want [4.3.0, 4.9.3]", matches[0].Version, matches[1].Version)
	}
}

func TestCheckMatcher(t *testing.T) {
	pkgs := []eval.PackageSummary{
		{Name: "openssl", Version: "3.3.2", Kind: "binary", PURL: "pkg:bomtree/openssl@3.3.2"},
		{Name: "openssl", Version: "3.4.0", Kind: "binary", PURL: "pkg:bomtree/openssl@3.4.0"},
		{Name: "go", Version: "1.23.2", Kind: "binary", PURL: "pkg:bomtree/go@1.23.2"},
		{Name: "go", Version: "1.24.3", Kind: "binary", PURL: "pkg:bomtree/go@1.24.3"},
		{Name: "go-mod/golang.org/x/crypto", Version: "0.28.0", Kind: "source", PURL: "pkg:golang/golang.org/x/crypto@v0.28.0"},
		{Name: "make", Version: "4.4.1", Kind: "binary", PURL: "pkg:bomtree/make@4.4.1"},
		{Name: "m4", Version: "1.4.19", Kind: "binary", PURL: "pkg:bomtree/m4@1.4.19"},
		{Name: "mycustomapp", Version: "1.2.0", Kind: "binary", Homepage: "https://github.com/acme/custom-tool"},
	}

	feed := &Feed{
		Records: []*Record{
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-0001", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Descriptions: []LangValue{{Lang: "en", Value: "OpenSSL 3.3 issue"}},
						Metrics:      []Metric{{CVSSV3_1: &CVSSData{BaseScore: 7.5, BaseSeverity: "HIGH"}}},
						Affected: []Affected{{
							Vendor:  "OpenSSL",
							Product: "OpenSSL",
							CPEs:    []string{"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"},
							Versions: []VersionEntry{
								{Version: "3.3.0", LessThan: "3.3.3", Status: "affected"},
							},
						}},
						References: []Reference{{URL: "https://openssl.org/news/secadv/"}},
					},
				},
			},
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-0002", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Descriptions: []LangValue{{Lang: "en", Value: "Go net/http flaw"}},
						Affected: []Affected{{
							Vendor:      "Go standard library",
							Product:     "net/http",
							PackageName: "net/http",
							Versions: []VersionEntry{
								{Version: "1.23.0-0", LessThan: "1.23.5", Status: "affected"},
							},
						}},
					},
				},
			},
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-0003", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Descriptions: []LangValue{{Lang: "en", Value: "x/crypto ssh issue"}},
						Affected: []Affected{{
							Vendor:      "Go",
							Product:     "golang.org/x/crypto",
							PackageName: "golang.org/x/crypto/ssh",
							Versions: []VersionEntry{
								{Version: "0", LessThan: "0.31.0", Status: "affected"},
							},
						}},
					},
				},
			},
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-0004", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Descriptions: []LangValue{{Lang: "en", Value: "Celonis Make issue"}},
						Affected: []Affected{{
							Vendor:   "Celonis",
							Product:  "Make",
							Versions: []VersionEntry{{Version: "0", LessThan: "9.9.9", Status: "affected"}},
						}},
					},
				},
			},
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-0005", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Descriptions: []LangValue{{Lang: "en", Value: "TP-Link M4 router"}},
						Affected: []Affected{{
							Vendor:   "TP-Link",
							Product:  "M4",
							Versions: []VersionEntry{{Version: "0", LessThan: "9.9.9", Status: "affected"}},
						}},
					},
				},
			},
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-0006", State: "REJECTED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:   "OpenSSL",
							Product:  "OpenSSL",
							Versions: []VersionEntry{{Version: "0", LessThan: "9.9.9", Status: "affected"}},
						}},
					},
				},
			},
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-0007", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Descriptions: []LangValue{{Lang: "en", Value: "Custom tool bug"}},
						Affected: []Affected{{
							Vendor:   "Acme",
							Product:  "DifferentDisplayName",
							Repo:     "https://github.com/acme/custom-tool.git",
							Versions: []VersionEntry{{Version: "1.0.0", LessThan: "1.3.0", Status: "affected"}},
						}},
					},
				},
			},
		},
	}

	matches := Check(pkgs, feed)
	if len(matches) != 4 {
		t.Fatalf("expected 4 matches, got %d: %+v", len(matches), matches)
	}

	want := []struct {
		pkg   string
		ver   string
		cveID string
		by    string
	}{
		{"openssl", "3.3.2", "CVE-2026-0001", "cpe"},
		{"go", "1.23.2", "CVE-2026-0002", "go-stdlib"},
		{"go-mod/golang.org/x/crypto", "0.28.0", "CVE-2026-0003", "purl:golang"},
		{"mycustomapp", "1.2.0", "CVE-2026-0007", "repo"},
	}
	for i, w := range want {
		m := matches[i]
		if m.Package != w.pkg || m.Version != w.ver || m.CVEID != w.cveID || m.MatchedBy != w.by {
			t.Errorf("match[%d] = (%s:%s %s by=%s), want (%s:%s %s by=%s)",
				i, m.Package, m.Version, m.CVEID, m.MatchedBy, w.pkg, w.ver, w.cveID, w.by)
		}
	}

	// Verify ToAdvisories round-trip with lockfile.Audit.
	advs := ToAdvisories(matches)
	lf := &lockfile.Lockfile{
		System: []string{"n1"},
		Packages: map[string]*eval.Node{
			"n1": {ID: "n1", Package: "openssl", Version: "3.3.2"},
			"n2": {ID: "n2", Package: "openssl", Version: "3.4.0"},
		},
	}
	findings := lockfile.Audit(lf, advs)
	if len(findings) != 1 || findings[0].AdvisoryID != "CVE-2026-0001" || findings[0].TargetVersion != "3.3.2" {
		t.Fatalf("unexpected lockfile.Audit findings: %+v", findings)
	}
}

func makeZipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestLoadFeedZipAndNestedZip(t *testing.T) {
	rec1, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-1001", State: "PUBLISHED", DateUpdated: "2026-12-25T10:00:00Z"},
		Containers:  Containers{CNA: CNAContainer{Title: "old"}},
	})
	rec1New, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-1001", State: "PUBLISHED", DateUpdated: "2026-12-26T08:00:00Z"},
		Containers:  Containers{CNA: CNAContainer{Title: "new"}},
	})
	rejected, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-1002", State: "REJECTED"},
	})
	meta := []byte(`{"numberOfChanges": 2}`)

	inner := makeZipBytes(t, map[string][]byte{
		"deltaCves/CVE-2026-1001.json": rec1,
		"deltaCves/CVE-2026-1002.json": rejected,
		"delta.json":                   meta,
	})
	outer := makeZipBytes(t, map[string][]byte{
		"inner.zip":                  inner,
		"updates/CVE-2026-1001.json": rec1New,
	})

	zipPath := filepath.Join(t.TempDir(), "test.zip")
	if err := os.WriteFile(zipPath, outer, 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}

	feed, err := LoadFeed(context.Background(), FeedOptions{FeedZip: zipPath})
	if err != nil {
		t.Fatalf("LoadFeed(FeedZip): %v", err)
	}
	if len(feed.Records) != 1 {
		t.Fatalf("expected 1 active record, got %d", len(feed.Records))
	}
	if feed.Records[0].Containers.CNA.Title != "new" {
		t.Errorf("expected newer CVE-2026-1001 title 'new', got %q", feed.Records[0].Containers.CNA.Title)
	}
	if feed.RejectedSkipped != 1 {
		t.Errorf("expected RejectedSkipped=1, got %d", feed.RejectedSkipped)
	}
}

func TestLoadFeedDailyAPIAndFallback(t *testing.T) {
	eodRec, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-2001", State: "PUBLISHED", DateUpdated: "2026-12-25T20:00:00Z"},
		Containers:  Containers{CNA: CNAContainer{Title: "eod"}},
	})
	hourlyRec1, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-2001", State: "PUBLISHED", DateUpdated: "2026-12-26T09:00:00Z"},
		Containers:  Containers{CNA: CNAContainer{Title: "hourly-updated"}},
	})
	hourlyRec2, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-2002", State: "PUBLISHED", DateUpdated: "2026-12-26T09:00:00Z"},
		Containers:  Containers{CNA: CNAContainer{Title: "hourly-new"}},
	})
	eodZip := makeZipBytes(t, map[string][]byte{"CVE-2026-2001.json": eodRec})
	hourlyZip := makeZipBytes(t, map[string][]byte{
		"CVE-2026-2001.json": hourlyRec1,
		"CVE-2026-2002.json": hourlyRec2,
	})

	var apiRateLimited bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/CVEProject/cvelistV5/releases":
			if apiRateLimited {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("rate limit exceeded"))
				return
			}
			base := "http://" + r.Host
			rels := []githubRelease{
				{
					TagName: "cve_2026-12-26_1100Z",
					Assets:  []githubAsset{{Name: "2026-12-26_delta_CVEs_at_1100Z.zip", BrowserDownloadURL: base + "/dl/hourly.zip"}},
				},
				{
					TagName: "cve_2026-12-25_at_end_of_day",
					Assets:  []githubAsset{{Name: "2026-12-25_delta_CVEs_at_end_of_day.zip", BrowserDownloadURL: base + "/dl/eod.zip"}},
				},
			}
			_ = json.NewEncoder(w).Encode(rels)
		case "/dl/eod.zip", "/CVEProject/cvelistV5/releases/download/cve_2026-12-25_at_end_of_day/2026-12-25_delta_CVEs_at_end_of_day.zip":
			_, _ = w.Write(eodZip)
		case "/dl/hourly.zip":
			_, _ = w.Write(hourlyZip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Normal API merge: EOD + newer day's hourly delta.
	feed, err := LoadFeed(context.Background(), FeedOptions{
		DeltaOnly:    true,
		APIBase:      srv.URL,
		DownloadBase: srv.URL,
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("LoadFeed(API): %v", err)
	}
	if len(feed.Sources) != 2 {
		t.Errorf("expected 2 feed sources, got %v", feed.Sources)
	}
	if len(feed.Records) != 2 {
		t.Fatalf("expected 2 merged records, got %d", len(feed.Records))
	}
	if feed.Records[0].Containers.CNA.Title != "hourly-updated" {
		t.Errorf("expected CVE-2026-2001 updated by hourly delta, got %q", feed.Records[0].Containers.CNA.Title)
	}

	// Rate-limited fallback to direct yesterday EOD download.
	apiRateLimited = true
	fbFeed, err := LoadFeed(context.Background(), FeedOptions{
		DeltaOnly:    true,
		APIBase:      srv.URL,
		DownloadBase: srv.URL,
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("LoadFeed(fallback): %v", err)
	}
	if len(fbFeed.Records) != 1 || fbFeed.Records[0].ID() != "CVE-2026-2001" {
		t.Fatalf("unexpected fallback records: %+v", fbFeed.Records)
	}
}

func TestScanFeedFullArchiveWithDeltaOverride(t *testing.T) {
	midnightLow, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-3001", State: "PUBLISHED", DateUpdated: "2026-12-26T00:00:00Z"},
		Containers: Containers{CNA: CNAContainer{
			Descriptions: []LangValue{{Lang: "en", Value: "sqlite low issue"}},
			Metrics:      []Metric{{CVSSV3_1: &CVSSData{BaseScore: 3.3, BaseSeverity: "LOW"}}},
			Affected: []Affected{{
				Vendor:   "SQLite",
				Product:  "SQLite",
				Versions: []VersionEntry{{Version: "3.0.0", LessThan: "3.56.0", Status: "affected"}},
			}},
		}},
	})
	midnightWillReject, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-3002", State: "PUBLISHED", DateUpdated: "2026-12-26T00:00:00Z"},
		Containers: Containers{CNA: CNAContainer{
			Descriptions: []LangValue{{Lang: "en", Value: "will be rejected"}},
			Metrics:      []Metric{{CVSSV3_1: &CVSSData{BaseScore: 9.8, BaseSeverity: "CRITICAL"}}},
			Affected: []Affected{{
				Vendor:   "libpng",
				Product:  "libpng",
				Versions: []VersionEntry{{Version: "1.0.0", LessThan: "2.0.0", Status: "affected"}},
			}},
		}},
	})
	deltaReject, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-3002", State: "REJECTED", DateUpdated: "2026-12-26T12:00:00Z"},
	})
	deltaCrit, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-3003", State: "PUBLISHED", DateUpdated: "2026-12-26T12:00:00Z"},
		Containers: Containers{CNA: CNAContainer{
			Descriptions: []LangValue{{Lang: "en", Value: "libpng critical issue"}},
			Metrics:      []Metric{{CVSSV3_1: &CVSSData{BaseScore: 9.8, BaseSeverity: "CRITICAL"}}},
			Affected: []Affected{{
				Vendor:   "libpng",
				Product:  "libpng",
				Versions: []VersionEntry{{Version: "1.6.0", LessThan: "1.6.60", Status: "affected"}},
			}},
		}},
	})

	innerFull := makeZipBytes(t, map[string][]byte{
		"cves/2026/3xxx/CVE-2026-3001.json": midnightLow,
		"cves/2026/3xxx/CVE-2026-3002.json": midnightWillReject,
	})
	outerFull := makeZipBytes(t, map[string][]byte{
		"cves.zip": innerFull,
	})
	deltaZip := makeZipBytes(t, map[string][]byte{
		"deltaCves/CVE-2026-3002.json": deltaReject,
		"deltaCves/CVE-2026-3003.json": deltaCrit,
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/CVEProject/cvelistV5/releases":
			base := "http://" + r.Host
			rels := []githubRelease{
				{
					TagName: "cve_2026-12-26_1200Z",
					Assets: []githubAsset{
						{Name: "2026-12-26_all_CVEs_at_midnight.zip.zip", BrowserDownloadURL: base + "/dl/full.zip.zip"},
						{Name: "2026-12-26_delta_CVEs_at_1200Z.zip", BrowserDownloadURL: base + "/dl/delta.zip"},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(rels)
		case "/dl/full.zip.zip":
			_, _ = w.Write(outerFull)
		case "/dl/delta.zip":
			_, _ = w.Write(deltaZip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	pkgs := []eval.PackageSummary{
		{Name: "sqlite", Version: "3.55.0", Kind: "binary"},
		{Name: "libpng", Version: "1.6.59", Kind: "binary"},
	}

	res, err := ScanFeed(context.Background(), pkgs, FeedOptions{
		APIBase:      srv.URL,
		DownloadBase: srv.URL,
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("ScanFeed(full): %v", err)
	}
	if len(res.Sources) != 2 {
		t.Fatalf("expected 2 sources (delta + full), got %v", res.Sources)
	}
	if res.CVEsScanned != 2 {
		t.Errorf("expected CVEsScanned=2 (3001 + 3003; 3002 rejected in delta), got %d", res.CVEsScanned)
	}
	if res.RejectedSkipped != 1 {
		t.Errorf("expected RejectedSkipped=1, got %d", res.RejectedSkipped)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("expected 2 matches, got %d: %+v", len(res.Matches), res.Matches)
	}
	// Sorted by severity desc: CRITICAL (3003) before LOW (3001).
	if res.Matches[0].CVEID != "CVE-2026-3003" || res.Matches[0].Severity != "CRITICAL" {
		t.Errorf("expected first match CVE-2026-3003 CRITICAL, got %+v", res.Matches[0])
	}
	if res.Matches[1].CVEID != "CVE-2026-3001" || res.Matches[1].Severity != "LOW" {
		t.Errorf("expected second match CVE-2026-3001 LOW, got %+v", res.Matches[1])
	}

	sum := ComputeSeveritySummary(res.Matches)
	if sum.Critical != 1 || sum.Low != 1 || sum.Total != 2 {
		t.Errorf("unexpected SeveritySummary: %+v", sum)
	}

	md := FormatMarkdownSummary(Report{
		CheckedAt:       time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC),
		FeedSources:     res.Sources,
		RepoURL:         "https://github.com/bomtree/bomtree",
		CommitSHA:       "22fea5f000000000",
		PackagesChecked: len(pkgs),
		CVEsScanned:     res.CVEsScanned,
		Summary:         sum,
		Matches:         res.Matches,
	})
	for _, wantSub := range []string{
		"## Severity Overview",
		"## Affected Packages",
		"## Matched CVEs",
		"[CVE-2026-3003](https://www.cve.org/CVERecord?id=CVE-2026-3003)",
		"`libpng`",
		"`sqlite`",
	} {
		if !bytes.Contains([]byte(md), []byte(wantSub)) {
			t.Errorf("markdown summary missing %q:\n%s", wantSub, md)
		}
	}
}

func TestScanFeedFullArchiveAPIFallback(t *testing.T) {
	rec, _ := json.Marshal(Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-4001", State: "PUBLISHED"},
		Containers: Containers{CNA: CNAContainer{
			Affected: []Affected{{
				Vendor:   "SQLite",
				Product:  "SQLite",
				Versions: []VersionEntry{{Version: "3.0.0", LessThan: "3.56.0", Status: "affected"}},
			}},
		}},
	})
	fullZip := makeZipBytes(t, map[string][]byte{"CVE-2026-4001.json": rec})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/CVEProject/cvelistV5/releases":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("rate limit exceeded"))
		case "/CVEProject/cvelistV5/releases/download/cve_2026-12-26_0000Z/2026-12-26_all_CVEs_at_midnight.zip.zip":
			_, _ = w.Write(fullZip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := ScanFeed(context.Background(), []eval.PackageSummary{
		{Name: "sqlite", Version: "3.55.0", Kind: "binary"},
	}, FeedOptions{
		APIBase:      srv.URL,
		DownloadBase: srv.URL,
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("ScanFeed(fallback): %v", err)
	}
	if len(res.Matches) != 1 || res.Matches[0].CVEID != "CVE-2026-4001" {
		t.Fatalf("unexpected fallback matches: %+v", res.Matches)
	}
}

func TestMatcherSuppressesPatchedCVEs(t *testing.T) {
	pkgs := []eval.PackageSummary{
		{
			Name:        "libpng",
			Version:     "1.6.59",
			Kind:        "binary",
			Patches:     []string{"fix-bounds.patch", "revert-cve-2026-9999-regression.patch"},
			PatchedCVEs: []string{"CVE-2026-1234", "cve-2026-5678"},
		},
	}
	m := NewMatcher(pkgs)

	makeRec := func(id string) *Record {
		return &Record{
			CVEMetadata: Metadata{CVEID: id, State: "PUBLISHED"},
			Containers: Containers{CNA: CNAContainer{
				Affected: []Affected{{
					Vendor:   "libpng",
					Product:  "libpng",
					Versions: []VersionEntry{{Version: "1.6.0", LessThan: "1.6.60", Status: "affected"}},
				}},
			}},
		}
	}

	if got := m.MatchRecord(makeRec("CVE-2026-1234")); len(got) != 0 {
		t.Fatalf("expected CVE-2026-1234 to be suppressed by explicit patched_cves, got %+v", got)
	}
	if got := m.MatchRecord(makeRec("CVE-2026-5678")); len(got) != 0 {
		t.Fatalf("expected CVE-2026-5678 to be suppressed case-insensitively, got %+v", got)
	}
	if got := m.MatchRecord(makeRec("CVE-2026-9999")); len(got) != 1 || got[0].CVEID != "CVE-2026-9999" {
		t.Fatalf("expected filename-only CVE-2026-9999 NOT to be suppressed, got %+v", got)
	}
}

func TestMatcherIgnoresRedHatDistroADPEntries(t *testing.T) {
	pkgs := []eval.PackageSummary{
		{Name: "bind", Version: "9.18.48", Kind: "binary"},
		{Name: "bind", Version: "9.18.50", Kind: "binary"},
		{Name: "bind", Version: "9.20.22", Kind: "binary"},
		{Name: "bind", Version: "9.20.32", Kind: "binary"},
		{Name: "libfoo", Version: "2.0.0", Kind: "binary"},
	}
	m := NewMatcher(pkgs)

	bindRec := &Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-5946", State: "PUBLISHED"},
		Containers: Containers{
			CNA: CNAContainer{
				Affected: []Affected{{
					Vendor:        "ISC",
					Product:       "BIND 9",
					DefaultStatus: "unaffected",
					Versions: []VersionEntry{
						{Version: "9.18.0", LessThanOrEqual: "9.18.48", Status: "affected", VersionType: "custom"},
						{Version: "9.20.0", LessThanOrEqual: "9.20.22", Status: "affected", VersionType: "custom"},
					},
				}},
			},
			ADP: []ADPContainer{{
				Affected: []Affected{
					{
						CollectionURL: "https://access.redhat.com/downloads/content/package-browser/",
						CPEs:          []string{"cpe:/o:redhat:enterprise_linux:10.2"},
						DefaultStatus: "affected",
						PackageName:   "bind",
						Product:       "Red Hat Enterprise Linux 10",
						Vendor:        "Red Hat",
						Versions: []VersionEntry{{
							LessThan:    "*",
							Status:      "unaffected",
							Version:     "32:9.18.33-15.el10_2.2",
							VersionType: "rpm",
						}},
					},
					{
						CollectionURL: "https://access.redhat.com/downloads/content/package-browser/",
						CPEs:          []string{"cpe:/o:redhat:enterprise_linux:6"},
						DefaultStatus: "affected",
						PackageName:   "bind",
						Product:       "Red Hat Enterprise Linux 6",
						Vendor:        "Red Hat",
					},
				},
			}},
		},
	}

	got := m.MatchRecord(bindRec)
	gotVersions := make(map[string]bool)
	for _, match := range got {
		gotVersions[match.Package+":"+match.Version] = true
	}
	for _, want := range []string{"bind:9.18.48", "bind:9.20.22"} {
		if !gotVersions[want] {
			t.Errorf("expected %s to match via ISC CNA, got %+v", want, got)
		}
	}
	for _, unwant := range []string{"bind:9.18.50", "bind:9.20.32"} {
		if gotVersions[unwant] {
			t.Errorf("expected %s NOT to match Red Hat distro ADP entries, got %+v", unwant, got)
		}
	}

	libfooRec := &Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-9001", State: "PUBLISHED"},
		Containers: Containers{
			ADP: []ADPContainer{{
				Affected: []Affected{
					{
						CollectionURL: "https://access.redhat.com/downloads/content/package-browser/",
						DefaultStatus: "affected",
						PackageName:   "libfoo",
						Product:       "Red Hat Enterprise Linux 9",
						Vendor:        "Red Hat",
						Versions: []VersionEntry{{
							LessThan:    "*",
							Status:      "unaffected",
							Version:     "1.0.0-3.el9",
							VersionType: "rpm",
						}},
					},
					{
						CollectionURL: "https://access.redhat.com/downloads/content/package-browser/",
						DefaultStatus: "affected",
						PackageName:   "libfoo",
						Product:       "Red Hat Enterprise Linux 8",
						Vendor:        "Red Hat",
					},
				},
			}},
		},
	}
	if matches := m.MatchRecord(libfooRec); len(matches) != 0 {
		t.Fatalf("expected generic libfoo NOT to match Red Hat distro ADP entries, got %+v", matches)
	}
}

func TestCheckWithIgnored(t *testing.T) {
	feed := &Feed{
		Records: []*Record{
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-152877", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Title: "lighttpd mod_webdav_lock DoS",
						Affected: []Affected{
							{
								Vendor:  "lighttpd",
								Product: "lighttpd",
								Versions: []VersionEntry{
									{Version: "0", LessThanOrEqual: "1.4.85", Status: "affected", VersionType: "semver"},
								},
							},
						},
					},
				},
			},
			{
				CVEMetadata: Metadata{CVEID: "CVE-2026-999999", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Title: "lighttpd other issue",
						Affected: []Affected{
							{
								Vendor:  "lighttpd",
								Product: "lighttpd",
								Versions: []VersionEntry{
									{Version: "0", LessThanOrEqual: "1.4.85", Status: "affected", VersionType: "semver"},
								},
							},
						},
					},
				},
			},
		},
	}

	pkgs := []eval.PackageSummary{
		{
			Name:     "lighttpd",
			Version:  "1.4.85",
			Kind:     "binary",
			Homepage: "https://www.lighttpd.net/",
			IgnoredCVEs: map[string]string{
				"CVE-2026-152877": "mod_webdav_lock() is disabled at build time",
			},
		},
	}

	active, ignored := CheckWithIgnored(pkgs, feed)
	if len(active) != 1 || active[0].CVEID != "CVE-2026-999999" {
		t.Fatalf("expected only CVE-2026-999999 active, got %+v", active)
	}
	if len(ignored) != 1 || ignored[0].CVEID != "CVE-2026-152877" || ignored[0].IgnoreReason != "mod_webdav_lock() is disabled at build time" {
		t.Fatalf("expected CVE-2026-152877 ignored with reason, got %+v", ignored)
	}
}

func TestMatcherIgnoresDebianAndEPELDistroEntries(t *testing.T) {
	pkgs := []eval.PackageSummary{
		{Name: "graphicsmagick", Version: "1.3.47", Kind: "binary"},
		{Name: "graphicsmagick", Version: "1.3.50", Kind: "binary"},
	}
	m := NewMatcher(pkgs)

	// Shape of CVE-2026-77118: upstream fixed in 1.3.48, plus Debian ("+really"
	// re-versioned deb) and Fedora EPEL rpm entries.
	rec := &Record{
		CVEMetadata: Metadata{CVEID: "CVE-2026-77118", State: "PUBLISHED"},
		Containers: Containers{
			CNA: CNAContainer{
				Affected: []Affected{
					{
						Vendor:        "GraphicsMagick Group",
						Product:       "GraphicsMagick",
						DefaultStatus: "unaffected",
						CPEs:          []string{"cpe:2.3:a:graphicsmagick:graphicsmagick:*:*:*:*:*:*:*:*"},
						Versions: []VersionEntry{
							{Version: "1.0.0", LessThan: "1.3.48", Status: "affected", VersionType: "semver"},
						},
					},
					{
						Vendor:        "Debian",
						Product:       "graphicsmagick",
						PackageName:   "graphicsmagick",
						CollectionURL: "https://packages.debian.org",
						DefaultStatus: "unaffected",
						Versions: []VersionEntry{
							{Version: "0", LessThan: "1.4+really1.3.48-1", Status: "affected", VersionType: "deb"},
						},
					},
					{
						Vendor:        "Fedora Project",
						Product:       "GraphicsMagick",
						PackageName:   "GraphicsMagick",
						CollectionURL: "https://dl.fedoraproject.org/pub/epel",
						DefaultStatus: "unaffected",
						Versions: []VersionEntry{
							{Version: "0", LessThan: "1.3.48", Status: "affected", VersionType: "rpm"},
						},
					},
				},
			},
		},
	}

	got := m.MatchRecord(rec)
	gotVersions := make(map[string]Match)
	for _, match := range got {
		gotVersions[match.Version] = match
	}
	if match, ok := gotVersions["1.3.47"]; !ok {
		t.Errorf("expected graphicsmagick 1.3.47 to match upstream entry, got %+v", got)
	} else if match.MatchedVendor != "GraphicsMagick Group" {
		t.Errorf("expected 1.3.47 match via upstream vendor, got %q", match.MatchedVendor)
	}
	if _, ok := gotVersions["1.3.50"]; ok {
		t.Errorf("expected graphicsmagick 1.3.50 NOT to match Debian '+really' distro entry, got %+v", got)
	}

	for _, aff := range rec.Containers.CNA.Affected[1:] {
		if !isDistroPackageAffected(aff) {
			t.Errorf("expected %s entry to be classified as distro package", aff.Vendor)
		}
	}
	if isDistroPackageAffected(rec.Containers.CNA.Affected[0]) {
		t.Errorf("upstream entry must not be classified as distro package")
	}
}

func TestMatcherEcosystemGuards(t *testing.T) {
	pkgs := []eval.PackageSummary{
		{Name: "cargo/diff", Version: "0.1.13", Kind: "source", PURL: "pkg:cargo/diff@0.1.13"},
		{Name: "cargo/pcre2", Version: "0.2.11", Kind: "source", PURL: "pkg:cargo/pcre2@0.2.11"},
		{Name: "cargo/tracing", Version: "0.1.41", Kind: "source", PURL: "pkg:cargo/tracing@0.1.41"},
		{Name: "cargo/bytes", Version: "1.10.1", Kind: "source", PURL: "pkg:cargo/bytes@1.10.1"},
		{Name: "cargo/smallvec", Version: "1.15.1", Kind: "source", PURL: "pkg:cargo/smallvec@1.15.1"},
		{Name: "cargo/rustls", Version: "0.23.1", Kind: "source", PURL: "pkg:cargo/rustls@0.23.1"},
		{Name: "go-mod/golang.org/x/text", Version: "0.28.0", Kind: "source", PURL: "pkg:golang/golang.org/x/text@v0.28.0"},
	}
	m := NewMatcher(pkgs)

	cases := []struct {
		name    string
		rec     *Record
		wantID  string
		wantPkg string
		wantHit bool
	}{
		{
			name: "drupal diff does not match cargo/diff",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2024-13278", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:        "Drupal",
							Product:       "Diff",
							CollectionURL: "https://www.drupal.org/project/diff",
							Repo:          "https://git.drupalcode.org/project/diff",
							Versions:      []VersionEntry{{Version: "0.0.0", LessThan: "2.0.1", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2024-13278",
			wantPkg: "cargo/diff",
			wantHit: false,
		},
		{
			name: "C PCRE2 does not match cargo/pcre2",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2026-103111", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:   "PCRE",
							Product:  "PCRE2",
							Versions: []VersionEntry{{Version: "0", LessThan: "10.49", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2026-103111",
			wantPkg: "cargo/pcre2",
			wantHit: false,
		},
		{
			name: "crates.io collectionURL still matches cargo/pcre2",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2026-99999", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:        "PCRE",
							Product:       "pcre2",
							CollectionURL: "https://crates.io/crates/pcre2",
							Versions:      []VersionEntry{{Version: "0", LessThan: "0.3.0", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2026-99999",
			wantPkg: "cargo/pcre2",
			wantHit: true,
		},
		{
			name: "minimal-metadata tokio-rs/tracing still matches cargo/tracing",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2025-58160", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:   "tokio-rs",
							Product:  "tracing",
							Versions: []VersionEntry{{Version: "0", LessThan: "0.3.20", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2025-58160",
			wantPkg: "cargo/tracing",
			wantHit: true,
		},
		{
			name: "minimal-metadata tokio-rs/bytes still matches cargo/bytes",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2026-25541", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:   "tokio-rs",
							Product:  "bytes",
							Versions: []VersionEntry{{Version: "1.2.1", LessThan: "1.11.1", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2026-25541",
			wantPkg: "cargo/bytes",
			wantHit: true,
		},
		{
			name: "smallvec advisory still matches cargo/smallvec",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2026-158950", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:   "smallvec",
							Product:  "smallvec",
							Repo:     "https://github.com/smallvec/smallvec",
							Versions: []VersionEntry{{Version: "1.15.0", LessThan: "1.16.7", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2026-158950",
			wantPkg: "cargo/smallvec",
			wantHit: true,
		},
		{
			name: "minimal-metadata rustls advisory still matches cargo/rustls",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2024-32650", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:   "rustls",
							Product:  "rustls",
							Versions: []VersionEntry{{Version: "0.23.0", LessThan: "0.23.5", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2024-32650",
			wantPkg: "cargo/rustls",
			wantHit: true,
		},
		{
			name: "go module with pkg.go.dev collectionURL still matches",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2026-56851", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:        "golang.org/x/text",
							Product:       "golang.org/x/text/secure/precis",
							PackageName:   "golang.org/x/text/secure/precis",
							CollectionURL: "https://pkg.go.dev",
							Versions:      []VersionEntry{{Version: "0", LessThan: "0.30.0", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2026-56851",
			wantPkg: "go-mod/golang.org/x/text",
			wantHit: true,
		},
		{
			name: "pkg.go.dev collectionURL does not match cargo crate",
			rec: &Record{
				CVEMetadata: Metadata{CVEID: "CVE-2026-88888", State: "PUBLISHED"},
				Containers: Containers{
					CNA: CNAContainer{
						Affected: []Affected{{
							Vendor:        "example",
							Product:       "bytes",
							PackageName:   "bytes",
							CollectionURL: "https://pkg.go.dev",
							Versions:      []VersionEntry{{Version: "0", LessThan: "2.0.0", Status: "affected"}},
						}},
					},
				},
			},
			wantID:  "CVE-2026-88888",
			wantPkg: "cargo/bytes",
			wantHit: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := m.MatchRecord(tc.rec)
			found := false
			for _, match := range matches {
				if match.CVEID == tc.wantID && match.Package == tc.wantPkg {
					found = true
					break
				}
			}
			if found != tc.wantHit {
				t.Errorf("MatchRecord(%s) for %s: found=%v, want %v (matches=%+v)", tc.wantID, tc.wantPkg, found, tc.wantHit, matches)
			}
		})
	}
}

