package main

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

	"github.com/bomtree/bomtree-system/internal/selfupdate"
)

func mockUpgradeReleaseServer(t *testing.T, tag, tarName, content string) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	hdr := &tar.Header{
		Name:     "bomtree",
		Mode:     0o755,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	tb := buf.Bytes()
	h := sha256.Sum256(tb)
	sums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(h[:]), tarName)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/bomtree/bomtree-system/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": tag,
				"html_url": srv.URL + "/releases/" + tag,
				"assets": []map[string]string{
					{"name": tarName, "browser_download_url": srv.URL + "/dl/" + tarName},
					{"name": "SHA256SUMS", "browser_download_url": srv.URL + "/dl/SHA256SUMS"},
				},
			})
		case "/dl/" + tarName:
			_, _ = w.Write(tb)
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(sums))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMaybeSelfUpdateBeforeUpgrade(t *testing.T) {
	tarName, err := selfupdate.TarballName("linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	srv := mockUpgradeReleaseServer(t, "v0.2.0", tarName, "bomtree-v0.2.0")

	t.Run("declined keeps existing binary", func(t *testing.T) {
		binDir := t.TempDir()
		binPath := filepath.Join(binDir, "bomtree")
		if err := os.WriteFile(binPath, []byte("bomtree-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		updated, err := maybeSelfUpdateBeforeUpgrade(context.Background(), strings.NewReader("n\n"), &out, false, selfupdate.Options{
			CurrentVersion: "v0.1.0",
			APIBase:        srv.URL,
			GOOS:           "linux",
			GOARCH:         "amd64",
			BinDir:         binDir,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated != "" {
			t.Fatalf("expected empty updated path, got %q", updated)
		}
		if got, _ := os.ReadFile(binPath); string(got) != "bomtree-v0.1.0" {
			t.Fatalf("binary changed despite decline: %q", string(got))
		}
		if !strings.Contains(out.String(), "Skipping Bomtree binary update.") {
			t.Fatalf("unexpected output: %s", out.String())
		}
	})

	t.Run("accepted installs new binary", func(t *testing.T) {
		binDir := t.TempDir()
		binPath := filepath.Join(binDir, "bomtree")
		if err := os.WriteFile(binPath, []byte("bomtree-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		updated, err := maybeSelfUpdateBeforeUpgrade(context.Background(), strings.NewReader("y\n"), &out, false, selfupdate.Options{
			CurrentVersion: "v0.1.0",
			APIBase:        srv.URL,
			GOOS:           "linux",
			GOARCH:         "amd64",
			BinDir:         binDir,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated != binPath {
			t.Fatalf("expected updated path %q, got %q", binPath, updated)
		}
		if got, _ := os.ReadFile(binPath); string(got) != "bomtree-v0.2.0" {
			t.Fatalf("binary not updated: %q", string(got))
		}
	})

	t.Run("yes skips prompt", func(t *testing.T) {
		binDir := t.TempDir()
		binPath := filepath.Join(binDir, "bomtree")
		if err := os.WriteFile(binPath, []byte("bomtree-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		updated, err := maybeSelfUpdateBeforeUpgrade(context.Background(), strings.NewReader(""), &out, true, selfupdate.Options{
			CurrentVersion: "v0.1.0",
			APIBase:        srv.URL,
			GOOS:           "linux",
			GOARCH:         "amd64",
			BinDir:         binDir,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if updated != binPath {
			t.Fatalf("expected updated path %q, got %q", binPath, updated)
		}
	})

	t.Run("network error warns and continues", func(t *testing.T) {
		badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer badSrv.Close()

		var out bytes.Buffer
		updated, err := maybeSelfUpdateBeforeUpgrade(context.Background(), strings.NewReader(""), &out, false, selfupdate.Options{
			CurrentVersion: "v0.1.0",
			APIBase:        badSrv.URL,
			GOOS:           "linux",
			GOARCH:         "amd64",
			BinDir:         t.TempDir(),
		})
		if err != nil {
			t.Fatalf("expected warning without error, got %v", err)
		}
		if updated != "" {
			t.Fatalf("expected empty updated path, got %q", updated)
		}
		if !strings.Contains(out.String(), "warning: could not check for Bomtree updates:") {
			t.Fatalf("expected warning message, got %s", out.String())
		}
	})
}
