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
		{"go", "1.23.2", "CVE-2026-0002", "go-stdlib"},
		{"go-mod/golang.org/x/crypto", "0.28.0", "CVE-2026-0003", "purl:golang"},
		{"mycustomapp", "1.2.0", "CVE-2026-0007", "repo"},
		{"openssl", "3.3.2", "CVE-2026-0001", "cpe"},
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
		"inner.zip":                   inner,
		"updates/CVE-2026-1001.json":  rec1New,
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
