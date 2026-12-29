package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveAllWritable(t *testing.T) {
	root := filepath.Join(t.TempDir(), "readonly-tree")
	modDir := filepath.Join(root, "gomodcache", "example.com", "mod@v1.0.0")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(modDir, "mod.go")
	if err := os.WriteFile(filePath, []byte("package mod\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(modDir, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(modDir), 0o555); err != nil {
		t.Fatal(err)
	}

	if err := RemoveAllWritable(root); err != nil {
		t.Fatalf("RemoveAllWritable(%s) failed: %v", root, err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed, stat err = %v", root, err)
	}
}
