package cve

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bomtree/bomtree-system/internal/eval"
)

const (
	DefaultAPIBase      = "https://api.github.com"
	DefaultDownloadBase = "https://github.com"
	DefaultCVERepo      = "CVEProject/cvelistV5"
)

var errHTTPNotFound = errors.New("HTTP 404 Not Found")

// FeedOptions configures how LoadFeed / ScanFeed obtains CVE JSON 5.0 records.
// Precedence: FeedDir -> FeedZip -> FeedURL -> CVEProject/cvelistV5 full archive (or delta when DeltaOnly is true).
type FeedOptions struct {
	DeltaOnly    bool   // If true, fetch only the daily delta instead of the full CVE archive.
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

// ScanResult holds the matches and counters produced by streaming ScanFeed.
type ScanResult struct {
	Sources         []string
	CVEsScanned     int
	RejectedSkipped int
	Matches         []Match
	Ignored         []Match
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type feedSource struct {
	label  string
	path   string
	isDir  bool
	remove bool
}

func defaultHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Minute,
	}
}

func normalizeFeedConfig(opts FeedOptions) (client *http.Client, apiBase, dlBase string, nowUTC time.Time) {
	client = opts.HTTPClient
	if client == nil {
		client = defaultHTTPClient()
	}
	apiBase = strings.TrimRight(opts.APIBase, "/")
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	dlBase = strings.TrimRight(opts.DownloadBase, "/")
	if dlBase == "" {
		dlBase = DefaultDownloadBase
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return client, apiBase, dlBase, nowFn().UTC()
}

func resolveSources(ctx context.Context, opts FeedOptions) ([]feedSource, func(), error) {
	client, apiBase, dlBase, nowUTC := normalizeFeedConfig(opts)

	var sources []feedSource
	cleanup := func() {
		for _, s := range sources {
			if s.remove && s.path != "" {
				_ = os.Remove(s.path)
			}
		}
	}

	download := func(rawURL string) error {
		tmpPath, err := downloadToTempFile(ctx, client, rawURL)
		if err != nil {
			return err
		}
		sources = append(sources, feedSource{
			label:  rawURL,
			path:   tmpPath,
			remove: true,
		})
		return nil
	}

	switch {
	case opts.FeedDir != "":
		info, err := os.Stat(opts.FeedDir)
		if err != nil {
			return nil, cleanup, err
		}
		if !info.IsDir() {
			return nil, cleanup, fmt.Errorf("feed dir is not a directory: %s", opts.FeedDir)
		}
		sources = append(sources, feedSource{label: opts.FeedDir, path: opts.FeedDir, isDir: true})
		return sources, cleanup, nil

	case opts.FeedZip != "":
		if _, err := os.Stat(opts.FeedZip); err != nil {
			return nil, cleanup, fmt.Errorf("stat feed zip %s: %w", opts.FeedZip, err)
		}
		sources = append(sources, feedSource{label: opts.FeedZip, path: opts.FeedZip})
		return sources, cleanup, nil

	case opts.FeedURL != "":
		if err := download(opts.FeedURL); err != nil {
			cleanup()
			return nil, func() {}, err
		}
		return sources, cleanup, nil

	case opts.Date != "":
		urls, err := resolveDateURLs(ctx, client, apiBase, dlBase, opts.Date, opts.DeltaOnly)
		if err != nil {
			return nil, cleanup, err
		}
		for _, u := range urls {
			if err := download(u); err != nil {
				if errors.Is(err, errHTTPNotFound) && len(urls) > 1 {
					// Keep going if optional delta URL returned 404.
					continue
				}
				cleanup()
				return nil, func() {}, err
			}
		}
		if len(sources) == 0 {
			return nil, cleanup, fmt.Errorf("no CVE archives downloaded for date %s", opts.Date)
		}
		return sources, cleanup, nil

	default:
		if opts.DeltaOnly {
			urls, err := resolveDailyDeltaURLs(ctx, client, apiBase, dlBase, nowUTC)
			if err != nil {
				return nil, cleanup, err
			}
			for _, u := range urls {
				if err := download(u); err != nil {
					if errors.Is(err, errHTTPNotFound) && len(urls) == 1 {
						break
					}
					cleanup()
					return nil, func() {}, err
				}
			}
			if len(sources) > 0 {
				return sources, cleanup, nil
			}
			// Fallback when resolved URL returned 404.
			return downloadFallbackDelta(ctx, client, dlBase, nowUTC)
		}

		urls, apiErr := resolveDailyFullURLs(ctx, client, apiBase)
		if apiErr == nil && len(urls) > 0 {
			for _, u := range urls {
				if err := download(u); err != nil {
					cleanup()
					return nil, func() {}, err
				}
			}
			return sources, cleanup, nil
		}

		// Fallback when GitHub API is rate-limited or unreachable: try direct full archive for today, then yesterday.
		var lastErr error = apiErr
		for daysAgo := 0; daysAgo <= 1; daysAgo++ {
			date := nowUTC.AddDate(0, 0, -daysAgo).Format("2006-01-02")
			fullURL := fmt.Sprintf("%s/%s/releases/download/cve_%s_0000Z/%s_all_CVEs_at_midnight.zip.zip",
				dlBase, DefaultCVERepo, date, date)
			err := download(fullURL)
			if err == nil {
				return sources, cleanup, nil
			}
			lastErr = err
			if !errors.Is(err, errHTTPNotFound) {
				break
			}
		}
		cleanup()
		return nil, func() {}, fmt.Errorf("loading full CVE feed failed (API error: %v): %w", apiErr, lastErr)
	}
}

func downloadFallbackDelta(ctx context.Context, client *http.Client, dlBase string, nowUTC time.Time) ([]feedSource, func(), error) {
	var lastErr error
	for daysAgo := 1; daysAgo <= 2; daysAgo++ {
		date := nowUTC.AddDate(0, 0, -daysAgo).Format("2006-01-02")
		fallbackURL := fmt.Sprintf("%s/%s/releases/download/cve_%s_at_end_of_day/%s_delta_CVEs_at_end_of_day.zip",
			dlBase, DefaultCVERepo, date, date)
		tmpPath, dlErr := downloadToTempFile(ctx, client, fallbackURL)
		if dlErr == nil {
			src := []feedSource{{label: fallbackURL, path: tmpPath, remove: true}}
			return src, func() { _ = os.Remove(tmpPath) }, nil
		}
		lastErr = dlErr
		if !errors.Is(dlErr, errHTTPNotFound) {
			break
		}
	}
	return nil, func() {}, fmt.Errorf("loading daily delta CVE feed failed: %w", lastErr)
}

func resolveDateURLs(ctx context.Context, client *http.Client, apiBase, dlBase, date string, deltaOnly bool) ([]string, error) {
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return nil, fmt.Errorf("invalid --date %q (expected YYYY-MM-DD): %w", date, err)
	}

	if !deltaOnly {
		fullURL := fmt.Sprintf("%s/%s/releases/download/cve_%s_0000Z/%s_all_CVEs_at_midnight.zip.zip",
			dlBase, DefaultCVERepo, date, date)
		var urls []string
		// Check latest release so same-day delta updates override the midnight snapshot when available.
		latestURL := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, DefaultCVERepo)
		if body, err := httpGet(ctx, client, latestURL, "application/vnd.github+json"); err == nil {
			var rel githubRelease
			if json.Unmarshal(body, &rel) == nil && strings.HasPrefix(rel.TagName, "cve_"+date+"_") {
				if deltaURL := findDeltaAssetURL(rel); deltaURL != "" {
					urls = append(urls, deltaURL)
				}
				if relFull := findFullAssetURL(rel); relFull != "" {
					fullURL = relFull
				}
			}
		}
		urls = append(urls, fullURL)
		return urls, nil
	}

	eodURL := fmt.Sprintf("%s/%s/releases/download/cve_%s_at_end_of_day/%s_delta_CVEs_at_end_of_day.zip",
		dlBase, DefaultCVERepo, date, date)
	// Probe latest release only if EOD is missing during download? Prefer returning EOD if found via API, else direct.
	latestURL := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, DefaultCVERepo)
	if body, err := httpGet(ctx, client, latestURL, "application/vnd.github+json"); err == nil {
		var rel githubRelease
		if json.Unmarshal(body, &rel) == nil && strings.HasPrefix(rel.TagName, "cve_"+date+"_") {
			if deltaURL := findDeltaAssetURL(rel); deltaURL != "" {
				return []string{deltaURL}, nil
			}
		}
	}
	return []string{eodURL}, nil
}

func resolveDailyFullURLs(ctx context.Context, client *http.Client, apiBase string) ([]string, error) {
	listURL := fmt.Sprintf("%s/repos/%s/releases?per_page=30", apiBase, DefaultCVERepo)
	body, err := httpGet(ctx, client, listURL, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var releases []githubRelease
	if err := json.Unmarshal(body, &releases); err != nil {
		return nil, fmt.Errorf("parsing releases list: %w", err)
	}

	var fullURL, fullDate string
	var deltaURL, deltaDate string
	for _, rel := range releases {
		d := releaseTagDate(rel.TagName)
		if fullURL == "" {
			if u := findFullAssetURL(rel); u != "" {
				fullURL = u
				fullDate = d
			}
		}
		if deltaURL == "" {
			if u := findDeltaAssetURL(rel); u != "" {
				deltaURL = u
				deltaDate = d
			}
		}
		if fullURL != "" && deltaURL != "" {
			break
		}
	}
	if fullURL == "" {
		return nil, fmt.Errorf("no full CVE archive asset found in recent %s releases", DefaultCVERepo)
	}

	var urls []string
	// Put delta FIRST so updates and rejections in the delta override the midnight snapshot during ScanFeed.
	if deltaURL != "" && deltaDate >= fullDate {
		urls = append(urls, deltaURL)
	}
	urls = append(urls, fullURL)
	return urls, nil
}

func resolveDailyDeltaURLs(ctx context.Context, client *http.Client, apiBase, dlBase string, nowUTC time.Time) ([]string, error) {
	listURL := fmt.Sprintf("%s/repos/%s/releases?per_page=30", apiBase, DefaultCVERepo)
	body, err := httpGet(ctx, client, listURL, "application/vnd.github+json")
	if err != nil {
		// Fallback to direct yesterday / 2-days-ago EOD delta URLs.
		for daysAgo := 1; daysAgo <= 2; daysAgo++ {
			date := nowUTC.AddDate(0, 0, -daysAgo).Format("2006-01-02")
			return []string{fmt.Sprintf("%s/%s/releases/download/cve_%s_at_end_of_day/%s_delta_CVEs_at_end_of_day.zip",
				dlBase, DefaultCVERepo, date, date)}, nil
		}
		return nil, err
	}
	var releases []githubRelease
	if err := json.Unmarshal(body, &releases); err != nil {
		return nil, fmt.Errorf("parsing releases list: %w", err)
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
		return nil, fmt.Errorf("no delta CVE zip assets found in recent %s releases", DefaultCVERepo)
	}
	return urls, nil
}

// ScanFeed streams CVE JSON 5.0 records from disk-backed archives and matches them against pkgs
// without loading the full archive or all records into memory.
func ScanFeed(ctx context.Context, pkgs []eval.PackageSummary, opts FeedOptions) (*ScanResult, error) {
	sources, cleanup, err := resolveSources(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	matcher := NewMatcher(pkgs)
	res := &ScanResult{
		Sources: make([]string, 0, len(sources)),
	}

	type matchKey struct {
		cveID   string
		pkg     string
		version string
	}
	finalMatches := make(map[matchKey]Match)
	priorSeen := make(map[string]bool)

	for i, src := range sources {
		res.Sources = append(res.Sources, src.label)
		recordSeen := i < len(sources)-1
		var currentSeen map[string]bool
		if recordSeen {
			currentSeen = make(map[string]bool)
		}

		var scanned, rejected int
		var matches []Match
		if src.isDir {
			scanned, rejected, matches, err = scanDir(src.path, matcher, priorSeen, currentSeen)
		} else {
			scanned, rejected, matches, err = scanZipFile(src.path, matcher, priorSeen, currentSeen, 0)
		}
		if err != nil {
			return nil, fmt.Errorf("scanning %s: %w", src.label, err)
		}
		res.CVEsScanned += scanned
		res.RejectedSkipped += rejected
		for _, m := range matches {
			k := matchKey{cveID: m.CVEID, pkg: m.Package, version: m.Version}
			// Earlier sources (e.g. today's delta) take precedence over later sources (midnight snapshot).
			if _, exists := finalMatches[k]; !exists {
				finalMatches[k] = m
			}
		}
		for id := range currentSeen {
			priorSeen[id] = true
		}
	}

	if len(finalMatches) > 0 {
		for _, m := range finalMatches {
			if m.IgnoreReason != "" {
				res.Ignored = append(res.Ignored, m)
			} else {
				res.Matches = append(res.Matches, m)
			}
		}
		if len(res.Matches) > 0 {
			SortMatches(res.Matches)
		}
		if len(res.Ignored) > 0 {
			SortMatches(res.Ignored)
		}
	}
	return res, nil
}

func scanDir(dir string, matcher *Matcher, priorSeen, currentSeen map[string]bool) (scanned, rejected int, matches []Match, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			return nil
		}
		data, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		var rec Record
		if unmarshalErr := json.Unmarshal(data, &rec); unmarshalErr != nil {
			return fmt.Errorf("parsing %s: %w", p, unmarshalErr)
		}
		id := rec.ID()
		if id == "" || priorSeen[id] {
			return nil
		}
		if currentSeen != nil {
			currentSeen[id] = true
		}
		if rec.IsRejected() {
			rejected++
			return nil
		}
		scanned++
		matches = append(matches, matcher.MatchRecord(&rec)...)
		return nil
	})
	return scanned, rejected, matches, err
}

func scanZipFile(zipPath string, matcher *Matcher, priorSeen, currentSeen map[string]bool, depth int) (scanned, rejected int, matches []Match, err error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, 0, nil, err
	}
	defer zr.Close()

	var jsonFiles []*zip.File
	var nestedZips []*zip.File
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		lower := strings.ToLower(f.Name)
		if strings.HasSuffix(lower, ".json") {
			jsonFiles = append(jsonFiles, f)
		} else if depth < 1 && strings.HasSuffix(lower, ".zip") {
			nestedZips = append(nestedZips, f)
		}
	}

	sort.Slice(nestedZips, func(i, j int) bool {
		return nestedZips[i].Name < nestedZips[j].Name
	})

	if len(jsonFiles) > 0 {
		workers := runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
		if workers > 8 {
			workers = 8
		}
		if workers > len(jsonFiles) {
			workers = len(jsonFiles)
		}

		type workerResult struct {
			scanned  int
			rejected int
			matches  []Match
			seenIDs  []string
			err      error
		}

		jobs := make(chan *zip.File, len(jsonFiles))
		for _, f := range jsonFiles {
			jobs <- f
		}
		close(jobs)

		results := make([]workerResult, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func(idx int) {
				defer wg.Done()
				var wr workerResult
				for f := range jobs {
					rc, openErr := f.Open()
					if openErr != nil {
						wr.err = fmt.Errorf("opening %s: %w", f.Name, openErr)
						return
					}
					var rec Record
					decErr := json.NewDecoder(rc).Decode(&rec)
					_ = rc.Close()
					if decErr != nil {
						wr.err = fmt.Errorf("parsing %s: %w", f.Name, decErr)
						return
					}
					id := rec.ID()
					if id == "" || priorSeen[id] {
						continue
					}
					if currentSeen != nil {
						wr.seenIDs = append(wr.seenIDs, id)
					}
					if rec.IsRejected() {
						wr.rejected++
						continue
					}
					wr.scanned++
					if ms := matcher.MatchRecord(&rec); len(ms) > 0 {
						wr.matches = append(wr.matches, ms...)
					}
				}
				results[idx] = wr
			}(w)
		}
		wg.Wait()

		for _, wr := range results {
			if wr.err != nil {
				return 0, 0, nil, wr.err
			}
			scanned += wr.scanned
			rejected += wr.rejected
			matches = append(matches, wr.matches...)
			if currentSeen != nil {
				for _, id := range wr.seenIDs {
					currentSeen[id] = true
				}
			}
		}
	}

	for _, nf := range nestedZips {
		tmpNested, extractErr := extractZipEntryToTemp(nf)
		if extractErr != nil {
			return 0, 0, nil, fmt.Errorf("extracting nested zip %s: %w", nf.Name, extractErr)
		}
		ns, nr, nm, scanErr := scanZipFile(tmpNested, matcher, priorSeen, currentSeen, depth+1)
		_ = os.Remove(tmpNested)
		if scanErr != nil {
			return 0, 0, nil, fmt.Errorf("scanning nested zip %s: %w", nf.Name, scanErr)
		}
		scanned += ns
		rejected += nr
		matches = append(matches, nm...)
	}

	return scanned, rejected, matches, nil
}

// LoadFeed downloads or reads CVE JSON 5.0 records into memory according to opts.
// For scanning the full archive with low memory usage, prefer ScanFeed.
func LoadFeed(ctx context.Context, opts FeedOptions) (*Feed, error) {
	sources, cleanup, err := resolveSources(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	b := newFeedBuilder()
	for _, src := range sources {
		b.addSource(src.label)
		if src.isDir {
			if err := loadDir(b, src.path); err != nil {
				return nil, err
			}
		} else {
			if err := loadZipFile(b, src.path, 0); err != nil {
				return nil, fmt.Errorf("parsing feed zip %s: %w", src.label, err)
			}
		}
	}
	return b.build(), nil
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

func loadDir(b *feedBuilder, dir string) error {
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

func loadZipFile(b *feedBuilder, zipPath string, depth int) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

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
			tmpNested, err := extractZipEntryToTemp(f)
			if err != nil {
				return fmt.Errorf("opening nested zip %s: %w", f.Name, err)
			}
			nestedErr := loadZipFile(b, tmpNested, depth+1)
			_ = os.Remove(tmpNested)
			if nestedErr != nil {
				return fmt.Errorf("parsing nested zip %s: %w", f.Name, nestedErr)
			}
		}
	}
	return nil
}

func extractZipEntryToTemp(f *zip.File) (string, error) {
	rc, err := f.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()

	tmp, err := os.CreateTemp("", "bomtree-cve-nested-*.zip")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, rc); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func newGETRequest(ctx context.Context, rawURL, accept string) (*http.Request, error) {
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
	return req, nil
}

func httpGet(ctx context.Context, client *http.Client, rawURL string, accept string) ([]byte, error) {
	req, err := newGETRequest(ctx, rawURL, accept)
	if err != nil {
		return nil, err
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

func downloadToTempFile(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := newGETRequest(ctx, rawURL, "")
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("%s: %w", rawURL, errHTTPNotFound)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("GET %s returned HTTP %d: %s", rawURL, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	tmp, err := os.CreateTemp("", "bomtree-cve-*.zip")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func findFullAssetURL(rel githubRelease) string {
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if strings.Contains(lower, "_all_cves_at_midnight") && strings.HasSuffix(lower, ".zip") && a.BrowserDownloadURL != "" {
			return a.BrowserDownloadURL
		}
	}
	return ""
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
