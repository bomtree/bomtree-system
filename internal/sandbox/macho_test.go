package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestMachODylibClassification(t *testing.T) {
	if !isMachODylibName("libssl.3.dylib") || !isMachODylibName("libssl.dylib") {
		t.Fatalf("expected .dylib files to match")
	}
	if isMachODylibName("libssl.3.dylib.dSYM") || isMachODylibName("libssl.so.3") {
		t.Fatalf("unexpected match for non-dylib / dSYM")
	}

	if !isMachOLinkerSymlink("libssl.dylib", true, "libssl.3.dylib") {
		t.Fatalf("expected libssl.dylib -> libssl.3.dylib to be a linker symlink")
	}
	if isMachOLinkerSymlink("libssl.3.dylib", true, "libssl.3.4.dylib") {
		t.Fatalf("expected versioned runtime symlink NOT to be treated as linker symlink")
	}
	if isMachOLinkerSymlink("libssl.dylib", false, "") {
		t.Fatalf("expected regular file NOT to be treated as linker symlink")
	}
}

func TestDarwinRPathAndWrapperFlags(t *testing.T) {
	gotExec := darwinRPathForLibDir("/usr/lib/bomtree/openssl-abc123def456")
	if gotExec != "@loader_path/../lib/bomtree/openssl-abc123def456" {
		t.Fatalf("exec rpath = %q", gotExec)
	}
	gotDylib := darwinDylibRPathForDep("/Users/me/.local/share/bomtree/usr/lib/bomtree/zlib-111222333444")
	if gotDylib != "@loader_path/../zlib-111222333444" {
		t.Fatalf("dylib rpath = %q", gotDylib)
	}

	ccFlags, ldFlags := buildDarwinWrapperFlags([]string{"/usr/lib/bomtree/zlib-aaa", "/usr/lib/bomtree/zlib-aaa"})
	if strings.Contains(ccFlags, "enable-new-dtags") || strings.Contains(ldFlags, "enable-new-dtags") {
		t.Fatalf("Darwin wrapper flags must not contain GNU --enable-new-dtags: cc=%q ld=%q", ccFlags, ldFlags)
	}
	if !strings.Contains(ccFlags, "-Wl,-rpath,'@loader_path/../lib/bomtree/zlib-aaa'") {
		t.Fatalf("missing relative @loader_path rpath in ccFlags: %q", ccFlags)
	}
	if !strings.Contains(ldFlags, "-rpath '@loader_path/../lib/bomtree/zlib-aaa'") {
		t.Fatalf("missing relative @loader_path rpath in ldFlags: %q", ldFlags)
	}
}

func TestDarwinCodesignAndInstallNameHelpers(t *testing.T) {
	cs := darwinCodesignArgs("openssl", "3.4.0", "/tmp/libssl.3.dylib")
	wantCS := []string{"--force", "--sign", "-", "--timestamp=none", "--identifier", "openssl-3.4.0", "/tmp/libssl.3.dylib"}
	if !reflect.DeepEqual(cs, wantCS) {
		t.Fatalf("codesign args = %v, want %v", cs, wantCS)
	}

	if got, ok := rewriteLoadDylibTarget("/usr/lib/bomtree/zlib-aaa/libz.1.dylib", "/tmp/out"); !ok || got != "@rpath/libz.1.dylib" {
		t.Fatalf("rewrite relocated dylib = (%q, %v)", got, ok)
	}
	if got, ok := rewriteLoadDylibTarget("/tmp/out/usr/lib/libfoo.1.dylib", "/tmp/out"); !ok || got != "@rpath/libfoo.1.dylib" {
		t.Fatalf("rewrite outDir dylib = (%q, %v)", got, ok)
	}
	if _, ok := rewriteLoadDylibTarget("/usr/lib/libSystem.B.dylib", "/tmp/out"); ok {
		t.Fatalf("libSystem must not be rewritten")
	}
	if _, ok := rewriteLoadDylibTarget("@rpath/libz.1.dylib", "/tmp/out"); ok {
		t.Fatalf("@rpath entry must not be rewritten")
	}

	// MoveDSYMs moves *.dSYM bundles out of usr/lib into debug/usr/lib.
	root := t.TempDir()
	outDir := filepath.Join(root, "out")
	debugDir := filepath.Join(root, "debug")
	dsym := filepath.Join(outDir, "usr", "lib", "libfoo.1.dylib.dSYM")
	if err := os.MkdirAll(dsym, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := MoveDSYMs(outDir, debugDir); err != nil {
		t.Fatalf("MoveDSYMs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(debugDir, "usr", "lib", "libfoo.1.dylib.dSYM")); err != nil {
		t.Fatalf("expected moved dSYM bundle: %v", err)
	}
}
