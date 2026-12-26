package selfupdate

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bomtree/bomtree-system/internal/version"
)

const (
	DefaultRepo    = "bomtree/bomtree-system"
	DefaultAPIBase = "https://api.github.com"
)

// Asset represents a GitHub Release asset.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// ReleaseInfo describes a resolved GitHub Release matching the current platform.
type ReleaseInfo struct {
	TagName      string
	HTMLURL      string
	TarballName  string
	TarballURL   string
	ChecksumsURL string
}

type githubRelease struct {
	TagName string  `json:"tag_name"`
	HTMLURL string  `json:"html_url"`
	Assets  []Asset `json:"assets"`
}

// TarballName returns the release tarball filename for the given GOOS/GOARCH.
func TarballName(goos, goarch string) (string, error) {
	switch goos + "/" + goarch {
	case "linux/amd64":
		return "bomtree-linux-amd64.tar.gz", nil
	case "linux/arm64":
		return "bomtree-linux-arm64.tar.gz", nil
	case "darwin/arm64":
		return "bomtree-darwin-arm64.tar.gz", nil
	default:
		return "", fmt.Errorf("unsupported platform %s/%s (supported: linux/amd64, linux/arm64, darwin/arm64)", goos, goarch)
	}
}

// FetchRelease queries the GitHub Releases API for the target version ("latest" or a tag).
func FetchRelease(ctx context.Context, client *http.Client, apiBase, repo, targetVersion, goos, goarch string) (*ReleaseInfo, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")
	if repo == "" {
		repo = DefaultRepo
	}
	tarball, err := TarballName(goos, goarch)
	if err != nil {
		return nil, err
	}

	tag := NormalizeTag(targetVersion)
	var apiURL string
	if tag == "latest" {
		apiURL = fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	} else {
		apiURL = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, tag)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "bomtree/"+version.Version)
	if tok := firstNonEmptyEnv("GITHUB_TOKEN", "GH_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("querying release metadata (%s): %w", apiURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("release %q not found in %s", tag, repo)
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("GitHub API returned 403 for %s (rate limit? set GITHUB_TOKEN to raise limits)", apiURL)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("GitHub API returned %s for %s: %s", resp.Status, apiURL, strings.TrimSpace(string(body)))
	}

	var rel githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decoding release JSON from %s: %w", apiURL, err)
	}
	if rel.TagName == "" {
		return nil, fmt.Errorf("release JSON from %s missing tag_name", apiURL)
	}

	info := &ReleaseInfo{
		TagName:     rel.TagName,
		HTMLURL:     rel.HTMLURL,
		TarballName: tarball,
	}
	for _, a := range rel.Assets {
		switch a.Name {
		case tarball:
			info.TarballURL = a.BrowserDownloadURL
		case "SHA256SUMS":
			info.ChecksumsURL = a.BrowserDownloadURL
		}
	}
	if info.TarballURL == "" {
		return nil, fmt.Errorf("release %s does not contain asset %s", rel.TagName, tarball)
	}
	if info.ChecksumsURL == "" {
		return nil, fmt.Errorf("release %s does not contain SHA256SUMS", rel.TagName)
	}
	return info, nil
}

// ParseSHA256Sums parses a sha256sum output file and returns the lowercase hex digest
// for filename. Supports both "<hex>  <name>" and "<hex> *<name>" formats.
func ParseSHA256Sums(content, filename string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name != filename {
			continue
		}
		if len(sum) != 64 {
			return "", fmt.Errorf("invalid SHA-256 digest length for %s: %q", filename, fields[0])
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return "", fmt.Errorf("invalid SHA-256 digest hex for %s: %q", filename, fields[0])
		}
		return sum, nil
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("SHA256SUMS does not contain an entry for %s", filename)
}

// DownloadAndVerify downloads SHA256SUMS and the release tarball into destDir,
// strictly verifies the tarball SHA-256 before extracting, and returns the paths
// to the extracted bomtree (and bomtreed when wantDaemon is true) temp binaries.
func DownloadAndVerify(ctx context.Context, client *http.Client, rel *ReleaseInfo, destDir string, wantDaemon bool) (bomtreeTmp, bomtreedTmp string, err error) {
	if client == nil {
		client = http.DefaultClient
	}

	sumsBytes, err := downloadBytes(ctx, client, rel.ChecksumsURL)
	if err != nil {
		return "", "", fmt.Errorf("downloading SHA256SUMS: %w", err)
	}
	expectedSum, err := ParseSHA256Sums(string(sumsBytes), rel.TarballName)
	if err != nil {
		return "", "", err
	}

	tarPath := filepath.Join(destDir, rel.TarballName)
	gotSum, err := downloadToFileSHA256(ctx, client, rel.TarballURL, tarPath)
	if err != nil {
		return "", "", fmt.Errorf("downloading %s: %w", rel.TarballName, err)
	}
	if gotSum != expectedSum {
		_ = os.Remove(tarPath)
		return "", "", fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", rel.TarballName, expectedSum, gotSum)
	}

	f, err := os.Open(tarPath)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return "", "", fmt.Errorf("opening gzip archive %s: %w", rel.TarballName, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("reading tarball %s: %w", rel.TarballName, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		cleanName := strings.TrimPrefix(path.Clean(hdr.Name), "./")
		if cleanName == ".." || strings.HasPrefix(cleanName, "../") || strings.HasPrefix(cleanName, "/") {
			continue
		}
		switch cleanName {
		case "bomtree":
			dst := filepath.Join(destDir, "bomtree")
			if err := writeStreamToFile(dst, tr, 0o755); err != nil {
				return "", "", err
			}
			bomtreeTmp = dst
		case "bomtreed":
			if !wantDaemon {
				continue
			}
			dst := filepath.Join(destDir, "bomtreed")
			if err := writeStreamToFile(dst, tr, 0o755); err != nil {
				return "", "", err
			}
			bomtreedTmp = dst
		}
	}

	if bomtreeTmp == "" {
		return "", "", fmt.Errorf("release archive %s did not contain bomtree binary", rel.TarballName)
	}
	if wantDaemon && bomtreedTmp == "" {
		return "", "", fmt.Errorf("release archive %s did not contain bomtreed binary", rel.TarballName)
	}
	return bomtreeTmp, bomtreedTmp, nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "bomtree/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s for %s", resp.Status, rawURL)
	}
	return io.ReadAll(resp.Body)
}

func downloadToFileSHA256(ctx context.Context, client *http.Client, rawURL, destPath string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "bomtree/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %s for %s", resp.Status, rawURL)
	}

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), resp.Body); err != nil {
		_ = out.Close()
		_ = os.Remove(destPath)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(destPath)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeStreamToFile(destPath string, r io.Reader, mode os.FileMode) error {
	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, r); err != nil {
		_ = out.Close()
		_ = os.Remove(destPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(destPath)
		return err
	}
	return nil
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}
