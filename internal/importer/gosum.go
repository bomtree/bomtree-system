package importer

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/bomtree/bomtree-system/internal/store"
)

// GoSumOptions configures go.sum importing.
type GoSumOptions struct {
	RepoDir    string
	GoProxyURL string
	Store      *store.Store
}

// ImportReport summarizes an importer run.
type ImportReport struct {
	FilesUpdated  int `json:"files_updated"`
	VersionsAdded int `json:"versions_added"`
	Preserved     int `json:"preserved"`
	Skipped       int `json:"skipped"`
}

// ImportGoSum parses a go.sum file, downloads each deduplicated module zip from
// GoProxyURL (escaping uppercase module letters as !lower), hashes it with SHA-256,
// and AST-merges entries into <RepoDir>/sources/go-mod/<module>.star.
func ImportGoSum(ctx context.Context, path string, opts GoSumOptions) (*ImportReport, error) {
	if opts.RepoDir == "" {
		return nil, fmt.Errorf("RepoDir is required")
	}
	proxyURL := strings.TrimRight(opts.GoProxyURL, "/")
	if proxyURL == "" {
		proxyURL = "https://proxy.golang.org"
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	type modKey struct{ mod, rawVer string }
	seen := make(map[modKey]bool)
	var entries []modKey

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mod, rawVer := fields[0], fields[1]
		if strings.HasSuffix(rawVer, "/go.mod") {
			continue
		}
		k := modKey{mod: mod, rawVer: rawVer}
		if seen[k] {
			continue
		}
		seen[k] = true
		entries = append(entries, k)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	byMod := make(map[string]map[string]VersionSpec)
	for _, e := range entries {
		escapedMod := escapeGoPath(e.mod)
		escapedVer := escapeGoPath(e.rawVer)
		zipURL := fmt.Sprintf("%s/%s/@v/%s.zip", proxyURL, escapedMod, escapedVer)

		hashHex, err := fetchAndHash(ctx, zipURL, opts.Store)
		if err != nil {
			return nil, fmt.Errorf("fetching %s@%s: %w", e.mod, e.rawVer, err)
		}

		cleanVer := strings.TrimPrefix(e.rawVer, "v")
		if byMod[e.mod] == nil {
			byMod[e.mod] = make(map[string]VersionSpec)
		}
		byMod[e.mod][cleanVer] = VersionSpec{
			Handler: "https",
			URL:     zipURL,
			Hash:    "sha256:" + hashHex,
		}
	}

	var mods []string
	for m := range byMod {
		mods = append(mods, m)
	}
	sort.Strings(mods)

	rep := &ImportReport{}
	for _, mod := range mods {
		dst := filepath.Join(opts.RepoDir, "sources", "go-mod", filepath.FromSlash(mod)+".star")
		added, preserved, err := MergeAndWriteSourceFile(dst, SourceFile{
			HelperModule: "//lib/go.star",
			HelperFunc:   "go_module_versions",
			Name:         "go-mod/" + mod,
			License:      "NOASSERTION",
			Versions:     byMod[mod],
		})
		if err != nil {
			return nil, err
		}
		rep.FilesUpdated++
		rep.VersionsAdded += added
		rep.Preserved += preserved
	}
	return rep, nil
}

// escapeGoPath implements Go module proxy case-encoding: uppercase letters become '!' + lowercase.
func escapeGoPath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func fetchAndHash(ctx context.Context, rawURL string, st *store.Store) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: HTTP %s", rawURL, resp.Status)
	}
	if st != nil {
		digest, _, err := st.PutBlob(resp.Body)
		return digest, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, resp.Body); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
