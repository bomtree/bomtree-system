package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelocateSharedLibsRefusesSymlinks(t *testing.T) {
	t.Run("symlinked_pkgconfig_dir", func(t *testing.T) {
		tmp := t.TempDir()
		secretDir := filepath.Join(tmp, "secrets")
		if err := os.MkdirAll(secretDir, 0o700); err != nil {
			t.Fatal(err)
		}
		secretFile := filepath.Join(secretDir, "builder.key")
		if err := os.WriteFile(secretFile, []byte("super-secret-key"), 0o600); err != nil {
			t.Fatal(err)
		}

		outDir := filepath.Join(tmp, "out")
		devDir := filepath.Join(tmp, "dev")
		usrLib := filepath.Join(outDir, "usr", "lib")
		if err := os.MkdirAll(usrLib, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(usrLib, "libfoo.so.1"), []byte("fake-so"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretDir, filepath.Join(usrLib, "pkgconfig")); err != nil {
			t.Fatal(err)
		}

		_, err := RelocateSharedLibs(outDir, devDir, "evil", true)
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal error, got %v", err)
		}
		data, rerr := os.ReadFile(secretFile)
		if rerr != nil || string(data) != "super-secret-key" {
			t.Fatalf("secret file was disturbed: data=%q err=%v", string(data), rerr)
		}
	})

	t.Run("symlinked_include_dir", func(t *testing.T) {
		tmp := t.TempDir()
		secretDir := filepath.Join(tmp, "secrets")
		if err := os.MkdirAll(secretDir, 0o700); err != nil {
			t.Fatal(err)
		}
		secretFile := filepath.Join(secretDir, "builder.key")
		if err := os.WriteFile(secretFile, []byte("super-secret-key"), 0o600); err != nil {
			t.Fatal(err)
		}

		outDir := filepath.Join(tmp, "out")
		devDir := filepath.Join(tmp, "dev")
		if err := os.MkdirAll(filepath.Join(outDir, "usr", "lib"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretDir, filepath.Join(outDir, "usr", "include")); err != nil {
			t.Fatal(err)
		}

		if err := moveDevArtifacts(outDir, devDir, "/usr/lib"); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal error, got %v", err)
		}
		if _, rerr := os.ReadFile(secretFile); rerr != nil {
			t.Fatalf("secret file disappeared: %v", rerr)
		}
	})

	t.Run("symlinked_usr_lib_dir", func(t *testing.T) {
		tmp := t.TempDir()
		secretDir := filepath.Join(tmp, "secrets")
		if err := os.MkdirAll(secretDir, 0o700); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(tmp, "out")
		if err := os.MkdirAll(filepath.Join(outDir, "usr"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretDir, filepath.Join(outDir, "usr", "lib")); err != nil {
			t.Fatal(err)
		}

		if _, err := RelocateSharedLibs(outDir, filepath.Join(tmp, "dev"), "evil", true); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("RelocateSharedLibs expected symlink error, got %v", err)
		}
		if err := MoveDSYMs(outDir, filepath.Join(tmp, "debug")); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("MoveDSYMs expected symlink error, got %v", err)
		}
	})

	t.Run("symlinked_bomtree_dir", func(t *testing.T) {
		tmp := t.TempDir()
		secretDir := filepath.Join(tmp, "secrets")
		if err := os.MkdirAll(secretDir, 0o700); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(tmp, "out")
		usrLib := filepath.Join(outDir, "usr", "lib")
		if err := os.MkdirAll(usrLib, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(usrLib, "libfoo.so.1"), []byte("fake-so"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretDir, filepath.Join(usrLib, "bomtree")); err != nil {
			t.Fatal(err)
		}

		if _, err := RelocateSharedLibs(outDir, filepath.Join(tmp, "dev"), "evil", true); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal error for usr/lib/bomtree, got %v", err)
		}
	})

	t.Run("symlinked_pc_file_skipped", func(t *testing.T) {
		tmp := t.TempDir()
		secretFile := filepath.Join(tmp, "builder.pc")
		orig := "libdir=/usr/lib\nsecret=1\n"
		if err := os.WriteFile(secretFile, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		pcDir := filepath.Join(tmp, "pc")
		if err := os.MkdirAll(pcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretFile, filepath.Join(pcDir, "evil.pc")); err != nil {
			t.Fatal(err)
		}
		if err := rewritePkgConfigLibdir(pcDir, "/usr/lib/bomtree/evil-123456789abc"); err != nil {
			t.Fatalf("rewritePkgConfigLibdir: %v", err)
		}
		got, err := os.ReadFile(secretFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != orig {
			t.Fatalf("symlinked target file was modified: got %q", string(got))
		}
	})
}
