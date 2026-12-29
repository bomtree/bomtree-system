package sandbox

import (
	"io/fs"
	"os"
	"path/filepath"
)

// RemoveAllWritable removes root and its contents, retrying after making
// read-only directories (such as Go module cache entries) writable if the
// initial os.RemoveAll fails.
func RemoveAllWritable(root string) error {
	if err := os.RemoveAll(root); err == nil {
		return nil
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			_ = os.Chmod(p, 0o700)
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(root)
}
