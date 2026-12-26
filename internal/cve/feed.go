package cve

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultAPIBase      = "https://api.github.com"
	DefaultDownloadBase = "https://github.com"
	DefaultCVERepo      = "CVEProject/cvelistV5"
)

var errHTTPNotFound = errors.New("HTTP 404 Not Found")

// FeedOptions configures how LoadFeed obtains CVE JSON 5.0 records.
// Precedence: FeedDir -> FeedZip -> FeedURL -> CVEProject/cvelistV5 daily release.
type FeedOptions struct {
	Date         string // Optional UTC date in YYYY-MM-DD format.
	FeedURL      string
	FeedZip      string
	FeedDir      string
	APIBase      string
	DownloadBase string
	HTTPClient   *http.Client
	Now          func() time.Time
}

// Feed holds deduplicated, non-rejected CVE records loaded from one or more sources.
type Feed struct {
	Sources         []string
	Records         []*Record
	TotalFiles      int
	RejectedSkipped int
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type feedBuilder struct {
	sources         []string
	byID            map[string]*Record
	totalFiles      int
	rejectedSkipped int
}

func newFeedBuilder() *feedBuilder {
	return &feedBuilder{
		byID: make(map[string]*Record),
	}
}

func (b *feedBuilder) addSource(src string) {
	b.sources = append(b.sources, src)
}

func (b *feedBuilder) addJSON(data []byte) error {
	b.totalFiles++
	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		return err
	}
	id := rec.ID()
	if id == "" {
		// Ignore non-CVE JSON metadata files such as delta.json / deltaLog.json.
		return nil
	}
	if rec.IsRejected() {
		b.rejectedSkipped++
		delete(b.byID, id)
		return nil
	}
	if prev, ok := b.byID[id]; ok {
		prevUpdated := strings.TrimSpace(prev.CVEMetadata.DateUpdated)
		newUpdated := strings.TrimSpace(rec.CVEMetadata.DateUpdated)
		if prevUpdated != "" && newUpdated != "" && newUpdated < prevUpdated {
			return nil
		}
	}
	b.byID[id] = &rec
	return nil
}

func (b *feedBuilder) build() *Feed {
	recs := make([]*Record, 0, len(b.byID))
	for _, r := range b.byID {
		recs = append(recs, r)
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].ID() < recs[j].ID()
	})
	return &Feed{
		Sources:         b.sources,
		Records:         recs,
		TotalFiles:      b.totalFiles,
		RejectedSkipped: b.rejectedSkipped,
	}
}

// LoadFeed downloads or reads CVE JSON 5.0 records according to opts.
func LoadFeed(ctx context.Context, opts FeedOptions) (*Feed, error) {
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	apiBase := strings.TrimRight(opts.APIBase, "/")
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	dlBase := strings.TrimRight(opts.DownloadBase, "/")
	if dlBase == "" {
		dlBase = DefaultDownloadBase
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	b := newFeedBuilder()

	switch {
	case opts.FeedDir != "":
		if err := loadDir(b, opts.FeedDir); err != nil {
			return nil, err
		}
	case opts.FeedZip != "":
		data, err := os.ReadFile(opts.FeedZip)
		if err != nil {
			return nil, fmt.Errorf("reading feed zip %s: %w", opts.FeedZip, err)
		}
		b.addSource(opts.FeedZip)
		if err := loadZipBytes(b, data, 0); err != nil {
			return nil, fmt.Errorf("parsing feed zip %s: %w", opts.FeedZip, err)
		}
	case opts.FeedURL != "":
		if err := loadZipURL(ctx, client, b, opts.FeedURL); err != nil {
			return nil, err
		}
	case opts.Date != "":
		if err := loadDateFeed(ctx, client, b, apiBase, dlBase, opts.Date); err != nil {
			return nil, err
		}
	default:
		if err := loadDailyFeed(ctx, client, b, apiBase, dlBase, nowFn().UTC()); err != nil {
			return nil, err
		}
	}

	return b.build(), nil
}

func loadDir(b *feedBuilder, dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("feed dir is not a directory: %s", dir)
	}
	b.addSource(dir)
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := b.addJSON(data); err != nil {
			return fmt.Errorf("parsing %s: %w", p, err)
		}
		return nil
	})
}

func loadZipBytes(b *feedBuilder, data []byte, depth int) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	// Sort entries deterministically so duplicate resolution order is stable.
	files := append([]*zip.File(nil), zr.File...)
	sort.Slice(files, func(i, j int) bool {
		return files[i].Name < files[j].Name
	})
	for _, f := range files {
		if f.FileInfo().IsDir() {
			continue
		}
		lower := strings.ToLower(f.Name)
		if strings.HasSuffix(lower, ".json") {
			rc, err := f.Open()
			if err != nil {
				return fmt.Errorf("opening %s: %w", f.Name, err)
			}
			body, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil {
				return fmt.Errorf("reading %s: %w", f.Name, readErr)
			}
			if err := b.addJSON(body); err != nil {
				return fmt.Errorf("parsing %s: %w", f.Name, err)
			}
		} else if depth < 1 && strings.HasSuffix(lower, ".zip") {
			rc, err := f.Open()
			if err != nil {
				return fmt.Errorf("opening nested zip %s: %w", f.Name, err)
			}
			nested, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil {
				return fmt.Errorf("reading nested zip %s: %w", f.Name, readErr)
			}
			if err := loadZipBytes(b, nested, depth+1); err != nil {
				return fmt.Errorf("parsing nested zip %s: %w", f.Name, err)
			}
		}
	}
	return nil
}

func httpGet(ctx context.Context, client *http.Client, rawURL string, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "bomtree-cve-check")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" && strings.Contains(rawURL, "github") {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", rawURL, errHTTPNotFound)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("GET %s returned HTTP %d: %s", rawURL, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return io.ReadAll(resp.Body)
}

func loadZipURL(ctx context.Context, client *http.Client, b *feedBuilder, rawURL string) error {
	data, err := httpGet(ctx, client, rawURL, "")
	if err != nil {
		return err
	}
	b.addSource(rawURL)
	if err := loadZipBytes(b, data, 0); err != nil {
		return fmt.Errorf("parsing feed zip from %s: %w", rawURL, err)
	}
	return nil
}

func loadDateFeed(ctx context.Context, client *http.Client, b *feedBuilder, apiBase, dlBase, date string) error {
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return fmt.Errorf("invalid --date %q (expected YYYY-MM-DD): %w", date, err)
	}
	eodURL := fmt.Sprintf("%s/%s/releases/download/cve_%s_at_end_of_day/%s_delta_CVEs_at_end_of_day.zip", dlBase, DefaultCVERepo, date, date)
	err := loadZipURL(ctx, client, b, eodURL)
	if err == nil {
		return nil
	}
	if !errors.Is(err, errHTTPNotFound) {
		return err
	}

	// If no end-of-day release exists yet for date (e.g., today), check latest release.
	latestURL := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, DefaultCVERepo)
	body, apiErr := httpGet(ctx, client, latestURL, "application/vnd.github+json")
	if apiErr != nil {
		return fmt.Errorf("no end-of-day CVE release for %s and failed to inspect latest release: %w", date, apiErr)
	}
	var rel githubRelease
	if jsonErr := json.Unmarshal(body, &rel); jsonErr != nil {
		return fmt.Errorf("parsing latest release JSON: %w", jsonErr)
	}
	if !strings.HasPrefix(rel.TagName, "cve_"+date+"_") {
		return fmt.Errorf("no CVE release found for date %s (latest release is %s)", date, rel.TagName)
	}
	assetURL := findDeltaAssetURL(rel)
	if assetURL == "" {
		return fmt.Errorf("release %s contains no delta CVE zip asset", rel.TagName)
	}
	return loadZipURL(ctx, client, b, assetURL)
}

func loadDailyFeed(ctx context.Context, client *http.Client, b *feedBuilder, apiBase, dlBase string, nowUTC time.Time) error {
	listURL := fmt.Sprintf("%s/repos/%s/releases?per_page=30", apiBase, DefaultCVERepo)
	body, err := httpGet(ctx, client, listURL, "application/vnd.github+json")
	if err == nil {
		var releases []githubRelease
		if jsonErr := json.Unmarshal(body, &releases); jsonErr != nil {
			return fmt.Errorf("parsing releases list: %w", jsonErr)
		}
		var eodRel *githubRelease
		var eodDate string
		for i := range releases {
			tag := releases[i].TagName
			if strings.HasSuffix(tag, "_at_end_of_day") && findDeltaAssetURL(releases[i]) != "" {
				eodRel = &releases[i]
				eodDate = releaseTagDate(tag)
				break
			}
		}

		var urls []string
		if eodRel != nil {
			urls = append(urls, findDeltaAssetURL(*eodRel))
		}
		if len(releases) > 0 {
			newest := releases[0]
			newestURL := findDeltaAssetURL(newest)
			newestDate := releaseTagDate(newest.TagName)
			if newestURL != "" && (eodRel == nil || (newest.TagName != eodRel.TagName && newestDate > eodDate)) {
				urls = append(urls, newestURL)
			}
		}
		if len(urls) == 0 {
			return fmt.Errorf("no delta CVE zip assets found in recent %s releases", DefaultCVERepo)
		}
		for _, u := range urls {
			if err := loadZipURL(ctx, client, b, u); err != nil {
				return err
			}
		}
		return nil
	}

	// Fallback when GitHub API is rate-limited or unreachable: try direct download for yesterday, then 2 days ago.
	var lastErr error = err
	for daysAgo := 1; daysAgo <= 2; daysAgo++ {
		date := nowUTC.AddDate(0, 0, -daysAgo).Format("2006-01-02")
		fallbackURL := fmt.Sprintf("%s/%s/releases/download/cve_%s_at_end_of_day/%s_delta_CVEs_at_end_of_day.zip", dlBase, DefaultCVERepo, date, date)
		dlErr := loadZipURL(ctx, client, b, fallbackURL)
		if dlErr == nil {
			return nil
		}
		lastErr = dlErr
		if !errors.Is(dlErr, errHTTPNotFound) {
			break
		}
	}
	return fmt.Errorf("loading daily CVE feed failed (API error: %v): %w", err, lastErr)
}

func findDeltaAssetURL(rel githubRelease) string {
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if strings.Contains(lower, "_delta_cves_at_") && strings.HasSuffix(lower, ".zip") && a.BrowserDownloadURL != "" {
			return a.BrowserDownloadURL
		}
	}
	return ""
}

func releaseTagDate(tag string) string {
	// Tags follow cve_YYYY-MM-DD_HHMMZ or cve_YYYY-MM-DD_at_end_of_day.
	if !strings.HasPrefix(tag, "cve_") || len(tag) < 14 {
		return ""
	}
	return tag[4:14]
}
