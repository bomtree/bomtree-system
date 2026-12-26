package selfupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersionsAndIsNewer(t *testing.T) {
	tests := []struct {
		current string
		target  string
		newer   bool
	}{
		{"v0.1.0", "v0.2.0", true},
		{"0.1.0", "v0.2.0", true},
		{"v0.2.0", "v0.2.0", false},
		{"v0.2.0-rc1", "v0.2.0", true},
		{"v0.2.0-rc.1", "v0.2.0-rc.2", true},
		{"v0.2.0-rc.2", "v0.2.0-rc.10", true},
		{"v0.3.0", "v0.2.0", false},
		{"dev", "v0.1.0", true},
		{"", "v0.1.0", true},
		{"custom-build", "v0.1.0", true},
	}
	for _, tc := range tests {
		got := IsNewer(tc.current, tc.target)
		if got != tc.newer {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.current, tc.target, got, tc.newer)
		}
	}
}

func TestParseSHA256Sums(t *testing.T) {
	validHex := strings.Repeat("a", 64)
	otherHex := strings.Repeat("b", 64)
	content := fmt.Sprintf("# comment\n%s  bomtree-linux-amd64.tar.gz\n%s *bomtree-darwin-arm64.tar.gz\n",
		validHex, strings.ToUpper(otherHex))

	sum, err := ParseSHA256Sums(content, "bomtree-linux-amd64.tar.gz")
	if err != nil || sum != validHex {
		t.Fatalf("expected %s, got %q (err=%v)", validHex, sum, err)
	}
	sum, err = ParseSHA256Sums(content, "bomtree-darwin-arm64.tar.gz")
	if err != nil || sum != otherHex {
		t.Fatalf("expected %s, got %q (err=%v)", otherHex, sum, err)
	}
	if _, err := ParseSHA256Sums(content, "missing.tar.gz"); err == nil {
		t.Fatal("expected error for missing entry")
	}
	if _, err := ParseSHA256Sums("not-a-hex  bomtree-linux-amd64.tar.gz\n", "bomtree-linux-amd64.tar.gz"); err == nil {
		t.Fatal("expected error for invalid hex length")
	}
}

func TestPromptConfirm(t *testing.T) {
	plan := &Plan{
		CurrentVersion:    "v0.1.0",
		TargetVersion:     "v0.2.0",
		BomtreePath:       "/usr/local/bin/bomtree",
		UpdateDaemon:      true,
		BomtreedPath:      "/usr/local/bin/bomtreed",
		WillRestartDaemon: true,
		Release:           &ReleaseInfo{HTMLURL: "https://example.com/releases/v0.2.0"},
	}

	cases := []struct {
		input string
		want  bool
	}{
		{"y\n", true},
		{"YES\n", true},
		{"yes\n", true},
		{"n\n", false},
		{"\n", false},
		{"", false}, // EOF
	}
	for _, tc := range cases {
		var out bytes.Buffer
		got, err := PromptConfirm(strings.NewReader(tc.input), &out, plan)
		if err != nil {
			t.Fatalf("PromptConfirm(%q) unexpected error: %v", tc.input, err)
		}
		if got != tc.want {
			t.Errorf("PromptConfirm(%q) = %v, want %v", tc.input, got, tc.want)
		}
		if !strings.Contains(out.String(), "bomtreed.service") {
			t.Errorf("expected prompt summary to mention bomtreed.service, got:\n%s", out.String())
		}
	}
}

type tarEntry struct {
	name    string
	content string
}

func buildTestTarball(t *testing.T, entries []tarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o755,
			Size:     int64(len(e.content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	h := sha256.Sum256(data)
	return data, hex.EncodeToString(h[:])
}

func newMockReleaseServer(t *testing.T, tag, tarballName string, tarball []byte, checksumLine string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/bomtree/bomtree-system/releases/latest",
			"/repos/bomtree/bomtree-system/releases/tags/" + tag:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: tag,
				HTMLURL: srv.URL + "/releases/" + tag,
				Assets: []Asset{
					{Name: tarballName, BrowserDownloadURL: srv.URL + "/dl/" + tarballName},
					{Name: "SHA256SUMS", BrowserDownloadURL: srv.URL + "/dl/SHA256SUMS"},
				},
			})
		case "/dl/" + tarballName:
			_, _ = w.Write(tarball)
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(checksumLine))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCheckAndApplyUserInstall(t *testing.T) {
	tarName := "bomtree-linux-amd64.tar.gz"
	tb, sum := buildTestTarball(t, []tarEntry{
		{name: "bomtree", content: "new-bomtree-v0.2.0"},
		{name: "bomtreed", content: "new-bomtreed-v0.2.0"},
		{name: "systemd/bomtreed.service", content: "[Unit]\n"},
		{name: "../evil", content: "should-be-ignored"},
	})
	srv := newMockReleaseServer(t, "v0.2.0", tarName, tb, fmt.Sprintf("%s  %s\n", sum, tarName))

	binDir := t.TempDir()
	bomtreeBin := filepath.Join(binDir, "bomtree")
	if err := os.WriteFile(bomtreeBin, []byte("old-bomtree"), 0o755); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		CurrentVersion: "v0.1.0",
		APIBase:        srv.URL,
		GOOS:           "linux",
		GOARCH:         "amd64",
		BinDir:         binDir,
	}
	plan, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !plan.UpdateAvailable || plan.UpdateDaemon {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	res, err := Apply(context.Background(), plan, opts)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if res.DaemonUpdated || res.DaemonRestarted {
		t.Fatalf("expected user-only update, got %+v", res)
	}
	got, _ := os.ReadFile(bomtreeBin)
	if string(got) != "new-bomtree-v0.2.0" {
		t.Fatalf("unexpected bomtree contents: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(binDir, "bomtreed")); !os.IsNotExist(err) {
		t.Fatalf("did not expect bomtreed to be created for user install")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(binDir), "evil")); !os.IsNotExist(err) {
		t.Fatalf("path traversal entry should not have been extracted")
	}
}

func TestCheckAndApplyDaemonInstall(t *testing.T) {
	tarName := "bomtree-linux-amd64.tar.gz"
	tb, sum := buildTestTarball(t, []tarEntry{
		{name: "./bomtree", content: "new-bomtree-v0.2.0"},
		{name: "./bomtreed", content: "new-bomtreed-v0.2.0"},
	})
	srv := newMockReleaseServer(t, "v0.2.0", tarName, tb, fmt.Sprintf("%s  %s\n", sum, tarName))

	binDir := t.TempDir()
	bomtreeBin := filepath.Join(binDir, "bomtree")
	bomtreedBin := filepath.Join(binDir, "bomtreed")
	if err := os.WriteFile(bomtreeBin, []byte("old-bomtree"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bomtreedBin, []byte("old-bomtreed"), 0o755); err != nil {
		t.Fatal(err)
	}

	restartCalled := false
	opts := Options{
		CurrentVersion: "v0.1.0",
		APIBase:        srv.URL,
		GOOS:           "linux",
		GOARCH:         "amd64",
		BinDir:         binDir,
		RestartDaemon: func(ctx context.Context) (bool, string, error) {
			restartCalled = true
			return true, "restarted bomtreed.service (mock)", nil
		},
	}
	plan, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !plan.UpdateAvailable || !plan.UpdateDaemon || !plan.WillRestartDaemon {
		t.Fatalf("unexpected daemon plan: %+v", plan)
	}

	res, err := Apply(context.Background(), plan, opts)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !res.DaemonUpdated || !res.DaemonRestarted || !restartCalled {
		t.Fatalf("expected daemon update and restart, got res=%+v restartCalled=%v", res, restartCalled)
	}
	if got, _ := os.ReadFile(bomtreeBin); string(got) != "new-bomtree-v0.2.0" {
		t.Fatalf("unexpected bomtree: %q", string(got))
	}
	if got, _ := os.ReadFile(bomtreedBin); string(got) != "new-bomtreed-v0.2.0" {
		t.Fatalf("unexpected bomtreed: %q", string(got))
	}
}

func TestCheckAndApplyDarwinArm64(t *testing.T) {
	tarName := "bomtree-darwin-arm64.tar.gz"
	tb, sum := buildTestTarball(t, []tarEntry{
		{name: "bomtree", content: "new-darwin-bomtree"},
	})
	srv := newMockReleaseServer(t, "v0.2.0", tarName, tb, fmt.Sprintf("%s  %s\n", sum, tarName))

	binDir := t.TempDir()
	bomtreeBin := filepath.Join(binDir, "bomtree")
	if err := os.WriteFile(bomtreeBin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		CurrentVersion: "v0.1.0",
		APIBase:        srv.URL,
		GOOS:           "darwin",
		GOARCH:         "arm64",
		BinDir:         binDir,
	}
	plan, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if plan.UpdateDaemon {
		t.Fatalf("did not expect daemon update on darwin")
	}
	if _, err := Apply(context.Background(), plan, opts); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if got, _ := os.ReadFile(bomtreeBin); string(got) != "new-darwin-bomtree" {
		t.Fatalf("unexpected darwin binary: %q", string(got))
	}
}

func TestApplyRejectsChecksumMismatch(t *testing.T) {
	tarName := "bomtree-linux-amd64.tar.gz"
	tb, _ := buildTestTarball(t, []tarEntry{
		{name: "bomtree", content: "corrupted"},
	})
	badSum := strings.Repeat("0", 64)
	srv := newMockReleaseServer(t, "v0.2.0", tarName, tb, fmt.Sprintf("%s  %s\n", badSum, tarName))

	binDir := t.TempDir()
	bomtreeBin := filepath.Join(binDir, "bomtree")
	if err := os.WriteFile(bomtreeBin, []byte("original"), 0o755); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		CurrentVersion: "v0.1.0",
		APIBase:        srv.URL,
		GOOS:           "linux",
		GOARCH:         "amd64",
		BinDir:         binDir,
	}
	plan, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	err = func() error { _, e := Apply(context.Background(), plan, opts); return e }()
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	if got, _ := os.ReadFile(bomtreeBin); string(got) != "original" {
		t.Fatalf("binary must remain untouched on checksum failure, got %q", string(got))
	}
}

func TestApplyPreflightReadOnlyDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root ignores directory write permissions")
	}
	binDir := t.TempDir()
	bomtreeBin := filepath.Join(binDir, "bomtree")
	if err := os.WriteFile(bomtreeBin, []byte("original"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(binDir, 0o755) })

	plan := &Plan{
		CurrentVersion:  "v0.1.0",
		TargetVersion:   "v0.2.0",
		UpdateAvailable: true,
		BomtreePath:     bomtreeBin,
		Release:         &ReleaseInfo{TagName: "v0.2.0", TarballName: "bomtree-linux-amd64.tar.gz"},
	}
	_, err := Apply(context.Background(), plan, Options{GOOS: "linux", GOARCH: "amd64"})
	if err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("expected permission error mentioning sudo, got %v", err)
	}
}
