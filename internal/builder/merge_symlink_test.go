package builder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMergeCopyDirBlocksSymlinkEscape(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(tmp, "dst")
	if err := os.MkdirAll(filepath.Join(dst, "usr"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Simulate depA planting a symlink dir escaping dst.
	if err := os.Symlink(outside, filepath.Join(dst, "usr", "escape")); err != nil {
		t.Fatal(err)
	}

	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(filepath.Join(src, "usr", "escape"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "usr", "escape", "pwned"), []byte("bad"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := mergeCopyDir(src, dst)
	if err == nil || !strings.Contains(err.Error(), "symlink escape") {
		t.Fatalf("expected symlink escape error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outside, "pwned")); !os.IsNotExist(statErr) {
		t.Fatalf("file escaped outside dst: %v", statErr)
	}
}

func TestMergeCopyDirAllowsInternalRelativeSymlink(t *testing.T) {
	tmp := t.TempDir()
	dst := filepath.Join(tmp, "dst")
	if err := os.MkdirAll(filepath.Join(dst, "usr", "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("lib", filepath.Join(dst, "usr", "lib64")); err != nil {
		t.Fatal(err)
	}

	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(filepath.Join(src, "usr", "lib64"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "usr", "lib64", "ok.so"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := mergeCopyDir(src, dst); err != nil {
		t.Fatalf("expected internal relative symlink to be allowed, got %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "usr", "lib", "ok.so"))
	if err != nil || string(got) != "ok" {
		t.Fatalf("expected ok.so in dst/usr/lib, got %q err=%v", string(got), err)
	}
}
