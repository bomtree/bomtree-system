//go:build linux

package sandbox

import (
	"context"
	"debug/elf"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestMain(m *testing.M) {
	MaybeRunInit()
	os.Exit(m.Run())
}

func TestSandboxIsolationEnvAndSeccomp(t *testing.T) {
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("should-not-reach"))
	}))
	defer srv.Close()

	work := t.TempDir()
	srcMain := t.TempDir()
	outDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcMain, "hello.txt"), []byte("immutable"), 0o644); err != nil {
		t.Fatal(err)
	}

	script := `
echo "TZ=$TZ"
echo "LC_ALL=$LC_ALL"
echo "EPOCH=$SOURCE_DATE_EPOCH"
echo "HOST=$(uname -n)"
echo "SRC_CONTENT=$(cat /src/main/hello.txt)"

if (echo nope > /src/main/new.txt) 2>/dev/null; then
  echo "FAIL_SRC_WRITABLE"
  exit 1
fi
if (echo nope > /usr/bomtree-test-write) 2>/dev/null; then
  echo "FAIL_USR_WRITABLE"
  exit 1
fi
if (unshare --mount true) 2>/dev/null; then
  echo "FAIL_SECCOMP_UNSHARE"
  exit 1
fi
echo "SECCOMP_OK"

# Verify zero network access (loopback only, no host server reachable).
if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import socket, sys
try:
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=1)
    s.close()
    print("FAIL_NET_REACHABLE")
    sys.exit(1)
except OSError:
    print("NET_ISOLATED_OK")
' "$TEST_PORT"
else
  echo "NET_ISOLATED_SKIP"
fi
`
	port := srv.Listener.Addr().String()
	port = port[strings.LastIndex(port, ":")+1:]

	res, err := Run(ctx, Config{
		WorkDir:      work,
		AllowHostUsr: true,
		SrcMainDir:   srcMain,
		OutDir:       outDir,
		BuildCmd:     script,
		Env:          map[string]string{"TEST_PORT": port},
		Package:      "test-iso",
		Version:      "1.0",
	})
	if err != nil {
		t.Fatalf("sandbox.Run failed: %v\nstdout:\n%s\nstderr:\n%s", err, res.Stdout, res.Stderr)
	}
	for _, want := range []string{
		"TZ=UTC",
		"LC_ALL=C.UTF-8",
		"EPOCH=0",
		"HOST=bomtree-build",
		"SRC_CONTENT=immutable",
		"SECCOMP_OK",
	} {
		if !strings.Contains(res.Stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, res.Stdout)
		}
	}
	if !strings.Contains(res.Stdout, "NET_ISOLATED_OK") && !strings.Contains(res.Stdout, "NET_ISOLATED_SKIP") {
		t.Fatalf("unexpected network isolation output:\n%s", res.Stdout)
	}
}

func TestSharedLibRelocationAndRunpathExecution(t *testing.T) {
	ctx := context.Background()

	// Step 1: Build libgreet.so.1 + greet.h in sandbox.
	libSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(libSrc, "greet.h"), []byte("int greet_num(void);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(libSrc, "greet.c"), []byte("#include \"greet.h\"\nint greet_num(void) { return 42; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	libOut := t.TempDir()
	_, err := Run(ctx, Config{
		WorkDir:      t.TempDir(),
		AllowHostUsr: true,
		SrcMainDir:   libSrc,
		OutDir:       libOut,
		Package:      "libgreet",
		Version:      "1.0",
		BuildCmd: `
mkdir -p "$OUT/out/usr/lib" "$OUT/out/usr/include"
gcc -shared -fPIC -Wl,-soname,libgreet.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libgreet.so.1" greet.c
ln -s libgreet.so.1 "$OUT/out/usr/lib/libgreet.so"
install -m 0644 greet.h "$OUT/out/usr/include/greet.h"
`,
	})
	if err != nil {
		t.Fatalf("building libgreet failed: %v", err)
	}

	libDir, err := RelocateSharedLibs(filepath.Join(libOut, "out"), filepath.Join(libOut, "dev"), "libgreet", true)
	if err != nil {
		t.Fatalf("RelocateSharedLibs: %v", err)
	}
	if !strings.HasPrefix(libDir, "/usr/lib/bomtree/libgreet-") {
		t.Fatalf("unexpected libDir %q", libDir)
	}
	if _, err := os.Stat(filepath.Join(libOut, "out", libDir, "libgreet.so.1")); err != nil {
		t.Fatalf("expected relocated libgreet.so.1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(libOut, "dev", "usr/include/greet.h")); err != nil {
		t.Fatalf("expected greet.h moved to dev: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(libOut, "dev", "usr/lib/libgreet.so")); err != nil {
		t.Fatalf("expected linker symlink moved to dev: %v", err)
	}
	devPkgLink := filepath.Join(libOut, "dev", libDir, "libgreet.so")
	if tgt, err := os.Readlink(devPkgLink); err != nil {
		t.Fatalf("expected linker symlink in dev libDir %s: %v", devPkgLink, err)
	} else if tgt != "libgreet.so.1" {
		t.Fatalf("dev libDir symlink target = %q, want libgreet.so.1", tgt)
	}
	if _, err := os.Lstat(filepath.Join(libOut, "out", libDir, "libgreet.so")); !os.IsNotExist(err) {
		t.Fatalf("expected out libDir to not contain unversioned libgreet.so, got err=%v", err)
	}

	// Step 2: Merge libgreet's out + dev into a staged usrDir (NO /usr/lib/libgreet.so.1!).
	usrStage := t.TempDir()
	if err := copyTree(filepath.Join(libOut, "out", "usr"), usrStage); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(filepath.Join(libOut, "dev", "usr"), usrStage); err != nil {
		t.Fatal(err)
	}

	wrappersUsr := t.TempDir()
	if err := GenerateWrappers(filepath.Join(wrappersUsr, "lib/bomtree-wrappers/bin"), []string{libDir}, ""); err != nil {
		t.Fatalf("GenerateWrappers: %v", err)
	}

	appSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(appSrc, "main.c"), []byte(`
#include <stdio.h>
#include "greet.h"
int main(void) { printf("greet=%d\n", greet_num()); return 0; }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	appOut := t.TempDir()
	_, err = Run(ctx, Config{
		WorkDir:        t.TempDir(),
		UsrDir:         usrStage,
		WrappersUsrDir: wrappersUsr,
		AllowHostUsr:   true,
		SrcMainDir:     appSrc,
		OutDir:         appOut,
		Package:        "greeter",
		Version:        "1.0",
		BuildCmd: `
mkdir -p "$OUT/out/usr/bin"
gcc -c main.c -o main.o
gcc main.o -o "$OUT/out/usr/bin/greeter" -lgreet
`,
	})
	if err != nil {
		t.Fatalf("building greeter failed: %v", err)
	}

	// Inspect built ELF with debug/elf and verify DT_RUNPATH contains libDir.
	binPath := filepath.Join(appOut, "out/usr/bin/greeter")
	ef, err := elf.Open(binPath)
	if err != nil {
		t.Fatalf("elf.Open(%s): %v", binPath, err)
	}
	defer ef.Close()
	runpaths, err := ef.DynString(elf.DT_RUNPATH)
	if err != nil {
		t.Fatalf("DynString(DT_RUNPATH): %v", err)
	}
	foundRunpath := false
	for _, rp := range runpaths {
		if strings.Contains(rp, libDir) {
			foundRunpath = true
		}
	}
	if !foundRunpath {
		t.Fatalf("DT_RUNPATH %v does not contain %q", runpaths, libDir)
	}

	// Step 3: Execute greeter with ONLY libgreet's out (NO dev, NO /usr/lib/libgreet.so.1 symlink!).
	runUsr := t.TempDir()
	if err := copyTree(filepath.Join(libOut, "out", "usr"), runUsr); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(filepath.Join(appOut, "out", "usr"), runUsr); err != nil {
		t.Fatal(err)
	}
	res, err := Run(ctx, Config{
		WorkDir:      t.TempDir(),
		UsrDir:       runUsr,
		AllowHostUsr: true,
		OutDir:       t.TempDir(),
		Package:      "greeter-run",
		Version:      "1.0",
		BuildCmd:     "/usr/bin/greeter",
	})
	if err != nil {
		t.Fatalf("running greeter via DT_RUNPATH failed: %v\nstderr: %s", err, res.Stderr)
	}
	if strings.TrimSpace(res.Stdout) != "greet=42" {
		t.Fatalf("greeter stdout = %q, want greet=42", res.Stdout)
	}
}

func TestWrappersRelocatableAndGCCSharedLibs(t *testing.T) {
	wrapDir := t.TempDir()
	if err := GenerateWrappers(wrapDir, []string{"/usr/lib/bomtree/zlib-123456789abc"}, ""); err != nil {
		t.Fatalf("GenerateWrappers: %v", err)
	}
	ccBytes, err := os.ReadFile(filepath.Join(wrapDir, "gcc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"-r", "-Wl,-r", "-Wl,-relocatable", "-nostdlib", "-L'/usr/lib/bomtree/zlib-123456789abc'", "-L/usr/lib"} {
		if !strings.Contains(string(ccBytes), flag) {
			t.Fatalf("gcc wrapper missing flag %q:\n%s", flag, ccBytes)
		}
	}
	ldBytes, err := os.ReadFile(filepath.Join(wrapDir, "ld"))
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"-r", "-i", "--relocatable", "-L'/usr/lib/bomtree/zlib-123456789abc'", "-L/usr/lib", `exec "$REAL" "$@" -L`} {
		if !strings.Contains(string(ldBytes), flag) {
			t.Fatalf("ld wrapper missing flag %q:\n%s", flag, ldBytes)
		}
	}

	// Verify RelocateSharedLibs keeps gcc runtime shared libs in /usr/lib while moving .a/.h to dev.
	outDir := t.TempDir()
	devDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outDir, "usr/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outDir, "usr/include"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "usr/lib/libgcc_s.so.1"), []byte("so"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "usr/lib/libstdc++.a"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "usr/include/cxx.h"), []byte("h"), 0o644); err != nil {
		t.Fatal(err)
	}

	libDir, err := RelocateSharedLibs(outDir, devDir, "gcc", true)
	if err != nil {
		t.Fatalf("RelocateSharedLibs(gcc): %v", err)
	}
	if libDir != "" {
		t.Fatalf("expected empty libDir for gcc, got %q", libDir)
	}
	if _, err := os.Stat(filepath.Join(outDir, "usr/lib/libgcc_s.so.1")); err != nil {
		t.Fatalf("expected libgcc_s.so.1 to remain in usr/lib: %v", err)
	}
	if _, err := os.Stat(filepath.Join(devDir, "usr/lib/libstdc++.a")); err != nil {
		t.Fatalf("expected libstdc++.a moved to dev: %v", err)
	}
	if _, err := os.Stat(filepath.Join(devDir, "usr/include/cxx.h")); err != nil {
		t.Fatalf("expected cxx.h moved to dev: %v", err)
	}
}

func TestLinkerPrefersBomtreeLibDirOverFallback(t *testing.T) {
	ctx := context.Background()

	// Build a relocated Bomtree libfoo.so.1 exporting foo_v2().
	libSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(libSrc, "foo.c"), []byte("int foo_v2(void) { return 2; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	libOut := t.TempDir()
	_, err := Run(ctx, Config{
		WorkDir:      t.TempDir(),
		AllowHostUsr: true,
		SrcMainDir:   libSrc,
		OutDir:       libOut,
		Package:      "libfoo",
		Version:      "2.0",
		BuildCmd: `
mkdir -p "$OUT/out/usr/lib"
gcc -shared -fPIC -Wl,-soname,libfoo.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libfoo.so.1" foo.c
ln -s libfoo.so.1 "$OUT/out/usr/lib/libfoo.so"
`,
	})
	if err != nil {
		t.Fatalf("building Bomtree libfoo failed: %v", err)
	}
	libDir, err := RelocateSharedLibs(filepath.Join(libOut, "out"), filepath.Join(libOut, "dev"), "libfoo", true)
	if err != nil {
		t.Fatalf("RelocateSharedLibs: %v", err)
	}

	// Build an older conflicting fallback libfoo.so.1 WITHOUT foo_v2() and place it in
	// usr/lib/x86_64-linux-gnu (mirroring host multiarch libs under --host-toolchain).
	oldSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(oldSrc, "old.c"), []byte("int foo_v1(void) { return 1; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldOut := t.TempDir()
	_, err = Run(ctx, Config{
		WorkDir:      t.TempDir(),
		AllowHostUsr: true,
		SrcMainDir:   oldSrc,
		OutDir:       oldOut,
		Package:      "libfoo-old",
		Version:      "1.0",
		BuildCmd: `
mkdir -p "$OUT/out/usr/lib/x86_64-linux-gnu"
gcc -shared -fPIC -Wl,-soname,libfoo.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/x86_64-linux-gnu/libfoo.so.1" old.c
ln -s libfoo.so.1 "$OUT/out/usr/lib/x86_64-linux-gnu/libfoo.so"
`,
	})
	if err != nil {
		t.Fatalf("building fallback libfoo failed: %v", err)
	}

	usrStage := t.TempDir()
	for _, dir := range []string{
		filepath.Join(oldOut, "out", "usr"),
		filepath.Join(libOut, "out", "usr"),
		filepath.Join(libOut, "dev", "usr"),
	} {
		if err := copyTree(dir, usrStage); err != nil {
			t.Fatal(err)
		}
	}

	wrappersUsr := t.TempDir()
	if err := GenerateWrappers(filepath.Join(wrappersUsr, "lib/bomtree-wrappers/bin"), []string{libDir}, ""); err != nil {
		t.Fatalf("GenerateWrappers: %v", err)
	}

	appSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(appSrc, "app.c"), []byte(`
#include <stdio.h>
extern int foo_v2(void);
int main(void) { printf("foo=%d\n", foo_v2()); return 0; }
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify both pkg-config style (-L<libDir> -lfoo) and bare (-lfoo) select Bomtree's libfoo.
	res, err := Run(ctx, Config{
		WorkDir:        t.TempDir(),
		UsrDir:         usrStage,
		WrappersUsrDir: wrappersUsr,
		AllowHostUsr:   true,
		SrcMainDir:     appSrc,
		OutDir:         t.TempDir(),
		Package:        "foo-app",
		Version:        "1.0",
		BuildCmd: `
gcc app.c -o app_pc -L` + libDir + ` -lfoo
gcc app.c -o app_bare -lfoo
./app_pc
./app_bare
`,
	})
	if err != nil {
		t.Fatalf("linking against Bomtree libfoo failed: %v\nstderr:\n%s", err, res.Stderr)
	}
	if got := strings.TrimSpace(res.Stdout); got != "foo=2\nfoo=2" {
		t.Fatalf("stdout = %q, want foo=2 twice", got)
	}
}

func TestUsernsRestrictionHint(t *testing.T) {
	t.Run("apparmor restricts userns", func(t *testing.T) {
		read := func(p string) ([]byte, error) {
			if p == appArmorRestrictUsernsPath {
				return []byte("1\n"), nil
			}
			return nil, os.ErrNotExist
		}
		hint := usernsRestrictionHint(syscall.EACCES, "/home/alice/.local/bin/bomtree", read)
		for _, want := range []string{"AppArmor", "/home/alice/.local/bin/bomtree", "userns,", "apparmor_parser"} {
			if !strings.Contains(hint, want) {
				t.Fatalf("expected hint to contain %q, got:\n%s", want, hint)
			}
		}
	})

	t.Run("unprivileged_userns_clone disabled", func(t *testing.T) {
		read := func(p string) ([]byte, error) {
			if p == unprivilegedUsernsClonePath {
				return []byte("0\n"), nil
			}
			return nil, os.ErrNotExist
		}
		hint := usernsRestrictionHint(syscall.EPERM, "/usr/local/bin/bomtree", read)
		if !strings.Contains(hint, "kernel.unprivileged_userns_clone=1") {
			t.Fatalf("expected sysctl hint, got:\n%s", hint)
		}
	})

	t.Run("unrelated error returns empty", func(t *testing.T) {
		read := func(string) ([]byte, error) { return []byte("1\n"), nil }
		if got := usernsRestrictionHint(syscall.ENOENT, "/usr/local/bin/bomtree", read); got != "" {
			t.Fatalf("expected empty hint for ENOENT, got: %q", got)
		}
	})

	t.Run("no restriction sysctl returns empty", func(t *testing.T) {
		read := func(string) ([]byte, error) { return nil, os.ErrNotExist }
		if got := usernsRestrictionHint(syscall.EACCES, "/usr/local/bin/bomtree", read); got != "" {
			t.Fatalf("expected empty hint when sysctls absent, got: %q", got)
		}
	})
}

