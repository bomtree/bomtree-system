package sandbox

import (
	"os"
	"os/exec"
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
	if gotSelf := darwinSelfDylibRPath("/tmp/out/usr/lib/bomtree/ffmpeg-abc123/libavformat.61.dylib", "/usr/lib/bomtree/ffmpeg-abc123"); gotSelf != "@loader_path" {
		t.Fatalf("self dylib rpath = %q, want @loader_path", gotSelf)
	}
	if gotSib := darwinSelfDylibRPath("/tmp/out/usr/lib/bomtree/ffmpeg-abc123/libavformat.61.dylib", "/usr/lib/bomtree/zlib-90b6f020f37b"); gotSib != "@loader_path/../zlib-90b6f020f37b" {
		t.Fatalf("sibling dylib rpath = %q", gotSib)
	}

	// Empty libDirs must still include -headerpad_max_install_names.
	emptyCC, emptyLD := buildDarwinWrapperFlags(nil)
	if !strings.Contains(emptyCC, "-Wl,-headerpad_max_install_names") {
		t.Fatalf("empty ccFlags missing headerpad_max_install_names: %q", emptyCC)
	}
	if !strings.Contains(emptyLD, "-headerpad_max_install_names") {
		t.Fatalf("empty ldFlags missing headerpad_max_install_names: %q", emptyLD)
	}

	ccFlags, ldFlags := buildDarwinWrapperFlags([]string{"/usr/lib/bomtree/zlib-aaa", "/usr/lib/bomtree/zlib-aaa"})
	if strings.Contains(ccFlags, "enable-new-dtags") || strings.Contains(ldFlags, "enable-new-dtags") {
		t.Fatalf("Darwin wrapper flags must not contain GNU --enable-new-dtags: cc=%q ld=%q", ccFlags, ldFlags)
	}
	if !strings.Contains(ccFlags, "-Wl,-headerpad_max_install_names") {
		t.Fatalf("ccFlags missing headerpad_max_install_names: %q", ccFlags)
	}
	if !strings.Contains(ldFlags, "-headerpad_max_install_names") {
		t.Fatalf("ldFlags missing headerpad_max_install_names: %q", ldFlags)
	}
	if !strings.Contains(ccFlags, "-Wl,-rpath,'@loader_path/../lib/bomtree/zlib-aaa'") {
		t.Fatalf("missing relative @loader_path rpath in ccFlags: %q", ccFlags)
	}
	if !strings.Contains(ldFlags, "-rpath '@loader_path/../lib/bomtree/zlib-aaa'") {
		t.Fatalf("missing relative @loader_path rpath in ldFlags: %q", ldFlags)
	}

	gccWrap := buildDarwinCCWrapper("gcc", ccFlags)
	if !strings.Contains(gccWrap, "xcrun -f 'clang'") {
		t.Fatalf("gcc wrapper must resolve clang via xcrun: %q", gccWrap)
	}
	gxxWrap := buildDarwinCCWrapper("g++", ccFlags)
	if !strings.Contains(gxxWrap, "xcrun -f 'clang++'") {
		t.Fatalf("g++ wrapper must resolve clang++ via xcrun: %q", gxxWrap)
	}
}

func TestDarwinCodesignAndInstallNameHelpers(t *testing.T) {
	cs := darwinCodesignArgs("openssl", "3.4.0", "/tmp/libssl.3.dylib")
	wantCS := []string{"--force", "--sign", "-", "--timestamp=none", "--identifier", "openssl-3.4.0", "/tmp/libssl.3.dylib"}
	if !reflect.DeepEqual(cs, wantCS) {
		t.Fatalf("codesign args = %v, want %v", cs, wantCS)
	}

	relocated := map[string]bool{"libavcodec.61.dylib": true}
	if got, ok := rewriteLoadDylibTarget("/usr/lib/bomtree/zlib-aaa/libz.1.dylib", "/tmp/out", relocated); !ok || got != "@rpath/libz.1.dylib" {
		t.Fatalf("rewrite relocated dylib = (%q, %v)", got, ok)
	}
	if got, ok := rewriteLoadDylibTarget("/tmp/out/usr/lib/libfoo.1.dylib", "/tmp/out", relocated); !ok || got != "@rpath/libfoo.1.dylib" {
		t.Fatalf("rewrite outDir dylib = (%q, %v)", got, ok)
	}
	if got, ok := rewriteLoadDylibTarget("/usr/lib/libavcodec.61.dylib", "/tmp/out", relocated); !ok || got != "@rpath/libavcodec.61.dylib" {
		t.Fatalf("rewrite self-shipped dylib = (%q, %v)", got, ok)
	}
	if _, ok := rewriteLoadDylibTarget("/usr/lib/libSystem.B.dylib", "/tmp/out", relocated); ok {
		t.Fatalf("libSystem must not be rewritten")
	}
	if _, ok := rewriteLoadDylibTarget("@rpath/libz.1.dylib", "/tmp/out", relocated); ok {
		t.Fatalf("@rpath entry must not be rewritten")
	}

	// collectRelocatedDylibNames finds regular dylibs and versioned symlinks under usr/lib/bomtree/*/.
	root := t.TempDir()
	outDir := filepath.Join(root, "out")
	relDir := filepath.Join(outDir, "usr", "lib", "bomtree", "ffmpeg-abc123")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relDir, "libavcodec.61.19.100.dylib"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("libavcodec.61.19.100.dylib", filepath.Join(relDir, "libavcodec.61.dylib")); err != nil {
		t.Fatal(err)
	}
	names := collectRelocatedDylibNames(outDir)
	if !names["libavcodec.61.19.100.dylib"] || !names["libavcodec.61.dylib"] {
		t.Fatalf("collectRelocatedDylibNames = %v", names)
	}

	// MoveDSYMs moves *.dSYM bundles out of usr/lib into debug/usr/lib.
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

func TestDarwinCCWrapperNostdlibShared(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := buildDarwinCCWrapper("clang++", "-Wl,-headerpad_max_install_names -L'/usr/lib/bomtree/z' -Wl,-rpath,'@loader_path/../lib/bomtree/z'")
	script = strings.Replace(script, "REAL=\"$(/usr/bin/xcrun -f 'clang++')\"", "REAL="+shellQuote(stub), 1)
	wrap := filepath.Join(dir, "clang++")
	if err := os.WriteFile(wrap, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
		want bool
	}{
		{name: "dynamiclib_nostdlib", args: []string{"-dynamiclib", "-nostdlib", "a.o"}, want: true},
		{name: "shared_nostdlib", args: []string{"-shared", "-nostdlib", "a.o"}, want: true},
		{name: "bare_nostdlib", args: []string{"-nostdlib", "a.o"}, want: false},
		{name: "dynamiclib_nostdlib_nostartfiles", args: []string{"-dynamiclib", "-nostdlib", "-nostartfiles", "a.o"}, want: false},
		{name: "shared_nostdlib_nostartfiles", args: []string{"-shared", "-nostdlib", "-nostartfiles", "a.o"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", append([]string{wrap}, tc.args...)...)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("wrapper failed: %v", err)
			}
			got := strings.Contains(string(out), "-headerpad_max_install_names") && strings.Contains(string(out), "@loader_path/../lib/bomtree/z")
			if got != tc.want {
				t.Fatalf("args=%v injected=%v, want %v; out:\n%s", tc.args, got, tc.want, out)
			}
		})
	}
}

