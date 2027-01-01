package cache

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	emptySHA256           = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	maxServerErrorRetries = 3
)

var retryBaseDelay = 250 * time.Millisecond

func isServerError(statusCode int) bool {
	return statusCode >= 500 && statusCode <= 599
}

func drainAndClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	_ = body.Close()
}

func sleepRetry(ctx context.Context, attempt int) error {
	d := retryBaseDelay << attempt
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Backend abstracts static object storage for a Bomtree binary cache.
type Backend interface {
	Get(ctx context.Context, relPath string) ([]byte, error)
	Head(ctx context.Context, relPath string) (bool, error)
	Put(ctx context.Context, relPath string, data []byte, contentType string) error
}

// OpenBackend parses rawURL and returns the appropriate Backend:
//   - file://<path> or local absolute path -> DirBackend
//   - http://... or https://... -> HTTPBackend
//   - s3://<bucket>[/<prefix>] -> S3Backend (pure-Go AWS SigV4)
func OpenBackend(rawURL string) (Backend, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, fmt.Errorf("empty cache URL")
	}
	if filepath.IsAbs(rawURL) {
		return &DirBackend{Root: filepath.Clean(rawURL)}, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid cache URL %q: %w", rawURL, err)
	}
	switch u.Scheme {
	case "file":
		if u.Path == "" {
			return nil, fmt.Errorf("file:// cache URL %q missing path", rawURL)
		}
		return &DirBackend{Root: filepath.Clean(u.Path)}, nil
	case "http", "https":
		if u.Host == "" {
			return nil, fmt.Errorf("HTTP cache URL %q missing host", rawURL)
		}
		return &HTTPBackend{
			BaseURL: strings.TrimRight(rawURL, "/"),
			Token:   os.Getenv("BOMTREE_CACHE_TOKEN"),
			Client:  http.DefaultClient,
		}, nil
	case "s3":
		if u.Host == "" {
			return nil, fmt.Errorf("s3:// cache URL %q missing bucket", rawURL)
		}
		region := os.Getenv("AWS_REGION")
		if region == "" {
			region = os.Getenv("AWS_DEFAULT_REGION")
		}
		if region == "" {
			region = "us-east-1"
		}
		return &S3Backend{
			Bucket:       u.Host,
			Prefix:       strings.Trim(u.Path, "/"),
			Region:       region,
			Endpoint:     strings.TrimRight(os.Getenv("BOMTREE_S3_ENDPOINT"), "/"),
			AccessKey:    os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretKey:    os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken: os.Getenv("AWS_SESSION_TOKEN"),
			Client:       http.DefaultClient,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported cache URL scheme %q in %q (allowed: file, http, https, s3)", u.Scheme, rawURL)
	}
}

func cleanRelPath(relPath string) (string, error) {
	p := path.Clean(strings.TrimLeft(relPath, "/"))
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return "", fmt.Errorf("unsafe cache object path %q", relPath)
	}
	return p, nil
}

// DirBackend stores cache objects on a local filesystem directory (file://).
type DirBackend struct {
	Root string
}

func (b *DirBackend) resolve(relPath string) (string, error) {
	clean, err := cleanRelPath(relPath)
	if err != nil {
		return "", err
	}
	return filepath.Join(b.Root, filepath.FromSlash(clean)), nil
}

func (b *DirBackend) Get(_ context.Context, relPath string) ([]byte, error) {
	p, err := b.resolve(relPath)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func (b *DirBackend) Head(_ context.Context, relPath string) (bool, error) {
	p, err := b.resolve(relPath)
	if err != nil {
		return false, err
	}
	info, err := os.Stat(p)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

func (b *DirBackend) Put(_ context.Context, relPath string, data []byte, _ string) error {
	dst, err := b.resolve(relPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cache-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// HTTPBackend accesses a static HTTP(S) cache via GET, HEAD, and PUT.
type HTTPBackend struct {
	BaseURL string
	Token   string
	Client  *http.Client
}

func (b *HTTPBackend) httpClient() *http.Client {
	if b.Client != nil {
		return b.Client
	}
	return http.DefaultClient
}

func (b *HTTPBackend) objectURL(relPath string) (string, error) {
	clean, err := cleanRelPath(relPath)
	if err != nil {
		return "", err
	}
	return b.BaseURL + "/" + clean, nil
}

func (b *HTTPBackend) Get(ctx context.Context, relPath string) ([]byte, error) {
	u, err := b.objectURL(relPath)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt <= maxServerErrorRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		if b.Token != "" {
			req.Header.Set("Authorization", "Bearer "+b.Token)
		}
		resp, err := b.httpClient().Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusNotFound {
			drainAndClose(resp.Body)
			return nil, os.ErrNotExist
		}
		if isServerError(resp.StatusCode) {
			drainAndClose(resp.Body)
			if attempt < maxServerErrorRetries {
				if err := sleepRetry(ctx, attempt); err != nil {
					return nil, err
				}
				continue
			}
			return nil, os.ErrNotExist
		}
		if resp.StatusCode != http.StatusOK {
			drainAndClose(resp.Body)
			return nil, fmt.Errorf("GET %s: HTTP %s", u, resp.Status)
		}
		data, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return data, readErr
	}
	return nil, os.ErrNotExist
}

func (b *HTTPBackend) Head(ctx context.Context, relPath string) (bool, error) {
	u, err := b.objectURL(relPath)
	if err != nil {
		return false, err
	}
	for attempt := 0; attempt <= maxServerErrorRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
		if err != nil {
			return false, err
		}
		if b.Token != "" {
			req.Header.Set("Authorization", "Bearer "+b.Token)
		}
		resp, err := b.httpClient().Do(req)
		if err != nil {
			return false, err
		}
		drainAndClose(resp.Body)
		if resp.StatusCode == http.StatusNotFound {
			return false, nil
		}
		if isServerError(resp.StatusCode) {
			if attempt < maxServerErrorRetries {
				if err := sleepRetry(ctx, attempt); err != nil {
					return false, err
				}
				continue
			}
			return false, nil
		}
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("HEAD %s: HTTP %s", u, resp.Status)
		}
		return true, nil
	}
	return false, nil
}

func (b *HTTPBackend) Put(ctx context.Context, relPath string, data []byte, contentType string) error {
	u, err := b.objectURL(relPath)
	if err != nil {
		return err
	}
	for attempt := 0; attempt <= maxServerErrorRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.ContentLength = int64(len(data))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if b.Token != "" {
			req.Header.Set("Authorization", "Bearer "+b.Token)
		}
		resp, err := b.httpClient().Do(req)
		if err != nil {
			return err
		}
		drainAndClose(resp.Body)
		if isServerError(resp.StatusCode) {
			if attempt < maxServerErrorRetries {
				if err := sleepRetry(ctx, attempt); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("PUT %s: HTTP %s", u, resp.Status)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("PUT %s: HTTP %s", u, resp.Status)
		}
		return nil
	}
	return fmt.Errorf("PUT %s: retry loop exhausted", u)
}

// S3Backend accesses an S3-compatible bucket using pure-Go AWS Signature Version 4.
type S3Backend struct {
	Bucket       string
	Prefix       string
	Region       string
	Endpoint     string // optional custom endpoint (uses path-style when set)
	AccessKey    string
	SecretKey    string
	SessionToken string
	Client       *http.Client
	Now          func() time.Time
}

func (b *S3Backend) httpClient() *http.Client {
	if b.Client != nil {
		return b.Client
	}
	return http.DefaultClient
}

func (b *S3Backend) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

func (b *S3Backend) buildRequest(ctx context.Context, method, relPath string, body []byte, contentType string) (*http.Request, error) {
	clean, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	key := clean
	if b.Prefix != "" {
		key = b.Prefix + "/" + clean
	}

	var fullURL string
	if b.Endpoint != "" {
		// Path-style for custom S3-compatible endpoints (MinIO, R2, local tests).
		fullURL = fmt.Sprintf("%s/%s/%s", b.Endpoint, b.Bucket, key)
	} else {
		region := b.Region
		if region == "" {
			region = "us-east-1"
		}
		fullURL = fmt.Sprintf("https://%s.s3.%s.amazonaws.com/%s", b.Bucket, region, key)
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if err := b.signV4(req, body); err != nil {
		return nil, err
	}
	return req, nil
}

func (b *S3Backend) signV4(req *http.Request, body []byte) error {
	if b.AccessKey == "" || b.SecretKey == "" {
		return fmt.Errorf("s3 backend requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
	}
	region := b.Region
	if region == "" {
		region = "us-east-1"
	}

	payloadHash := emptySHA256
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}

	t := b.now()
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if b.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", b.SessionToken)
	}

	// Build canonical headers (sorted lowercase).
	headerKeys := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if b.SessionToken != "" {
		headerKeys = append(headerKeys, "x-amz-security-token")
	}
	sort.Strings(headerKeys)

	var canonHeaders strings.Builder
	for _, k := range headerKeys {
		val := req.Header.Get(k)
		if k == "host" {
			val = strings.ToLower(req.URL.Host)
		}
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(val))
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerKeys, ";")

	canonURI := awsEncodePath(req.URL.EscapedPath())
	if canonURI == "" {
		canonURI = "/"
	}
	canonicalReq := strings.Join([]string{
		req.Method,
		canonURI,
		req.URL.Query().Encode(),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+b.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		b.AccessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func awsEncodePath(p string) string {
	var b strings.Builder
	for i, seg := range strings.Split(p, "/") {
		if i > 0 {
			b.WriteByte('/')
		}
		for j := 0; j < len(seg); j++ {
			c := seg[j]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
				c == '-' || c == '_' || c == '.' || c == '~' || c == '%' {
				b.WriteByte(c)
			} else {
				fmt.Fprintf(&b, "%%%02X", c)
			}
		}
	}
	return b.String()
}

func readErrorSnippet(r io.Reader) string {
	raw, _ := io.ReadAll(io.LimitReader(r, 512))
	return strings.Join(strings.Fields(string(raw)), " ")
}

func (b *S3Backend) Get(ctx context.Context, relPath string) ([]byte, error) {
	for attempt := 0; attempt <= maxServerErrorRetries; attempt++ {
		req, err := b.buildRequest(ctx, http.MethodGet, relPath, nil, "")
		if err != nil {
			return nil, err
		}
		resp, err := b.httpClient().Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusNotFound {
			drainAndClose(resp.Body)
			return nil, os.ErrNotExist
		}
		if isServerError(resp.StatusCode) {
			drainAndClose(resp.Body)
			if attempt < maxServerErrorRetries {
				if err := sleepRetry(ctx, attempt); err != nil {
					return nil, err
				}
				continue
			}
			return nil, os.ErrNotExist
		}
		if resp.StatusCode != http.StatusOK {
			snippet := readErrorSnippet(resp.Body)
			_ = resp.Body.Close()
			if snippet != "" {
				return nil, fmt.Errorf("S3 GET %s: HTTP %s: %s", relPath, resp.Status, snippet)
			}
			return nil, fmt.Errorf("S3 GET %s: HTTP %s", relPath, resp.Status)
		}
		data, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return data, readErr
	}
	return nil, os.ErrNotExist
}

func (b *S3Backend) Head(ctx context.Context, relPath string) (bool, error) {
	for attempt := 0; attempt <= maxServerErrorRetries; attempt++ {
		req, err := b.buildRequest(ctx, http.MethodHead, relPath, nil, "")
		if err != nil {
			return false, err
		}
		resp, err := b.httpClient().Do(req)
		if err != nil {
			return false, err
		}
		drainAndClose(resp.Body)
		if resp.StatusCode == http.StatusNotFound {
			return false, nil
		}
		if isServerError(resp.StatusCode) {
			if attempt < maxServerErrorRetries {
				if err := sleepRetry(ctx, attempt); err != nil {
					return false, err
				}
				continue
			}
			return false, nil
		}
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("S3 HEAD %s: HTTP %s", relPath, resp.Status)
		}
		return true, nil
	}
	return false, nil
}

func (b *S3Backend) Put(ctx context.Context, relPath string, data []byte, contentType string) error {
	for attempt := 0; attempt <= maxServerErrorRetries; attempt++ {
		req, err := b.buildRequest(ctx, http.MethodPut, relPath, data, contentType)
		if err != nil {
			return err
		}
		resp, err := b.httpClient().Do(req)
		if err != nil {
			return err
		}
		if isServerError(resp.StatusCode) {
			if attempt < maxServerErrorRetries {
				drainAndClose(resp.Body)
				if err := sleepRetry(ctx, attempt); err != nil {
					return err
				}
				continue
			}
			snippet := readErrorSnippet(resp.Body)
			_ = resp.Body.Close()
			if snippet != "" {
				return fmt.Errorf("S3 PUT %s: HTTP %s: %s", relPath, resp.Status, snippet)
			}
			return fmt.Errorf("S3 PUT %s: HTTP %s", relPath, resp.Status)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet := readErrorSnippet(resp.Body)
			_ = resp.Body.Close()
			if snippet != "" {
				return fmt.Errorf("S3 PUT %s: HTTP %s: %s", relPath, resp.Status, snippet)
			}
			return fmt.Errorf("S3 PUT %s: HTTP %s", relPath, resp.Status)
		}
		drainAndClose(resp.Body)
		return nil
	}
	return fmt.Errorf("S3 PUT %s: retry loop exhausted", relPath)
}
