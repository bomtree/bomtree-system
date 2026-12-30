//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func readELFRunpaths(t *testing.T, p string) []string {
	t.Helper()
	ef, err := elf.Open(p)
	if err != nil {
		t.Fatalf("elf.Open(%s): %v", p, err)
	}
	defer ef.Close()
	rps, err := ef.DynString(elf.DT_RUNPATH)
	if err != nil {
		t.Fatalf("DynString(DT_RUNPATH) on %s: %v", p, err)
	}
	return rps
}

func TestFinalizeLinuxELFSelfRunpath(t *testing.T) {
	ctx := context.Background()

	t.Run("self_linked_binary_and_dylib_coexistence", func(t *testing.T) {
		tmp := t.TempDir()
		srcDir := filepath.Join(tmp, "src")
		outRoot := filepath.Join(tmp, "out")
		wrappersUsr := filepath.Join(tmp, "wrappers")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "self.c"), []byte("int self_val(void) { return 77; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "main.c"), []byte("#include <stdio.h>\nextern int self_val(void);\nint main(void) { printf(\"self=%d\\n\", self_val()); return 0; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		placeholder := SelfLibDirPlaceholder("selfpkg")
		if err := GenerateWrappers(filepath.Join(wrappersUsr, "lib/bomtree-wrappers/bin"), []string{placeholder}, ""); err != nil {
			t.Fatalf("GenerateWrappers: %v", err)
		}
		_, err := Run(ctx, Config{
			WorkDir:        filepath.Join(tmp, "work"),
			WrappersUsrDir: wrappersUsr,
			AllowHostUsr:   true,
			SrcMainDir:     srcDir,
			OutDir:         outRoot,
			BuildCmd: `
mkdir -p "$OUT/out/usr/lib" "$OUT/out/usr/bin"
gcc -shared -fPIC -Wl,-soname,libself.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libself.so.1" self.c
ln -s libself.so.1 "$OUT/out/usr/lib/libself.so"
gcc -Wl,--build-id=none -o "$OUT/out/usr/bin/selftool" main.c -L"$OUT/out/usr/lib" -lself
`,
		})
		if err != nil {
			t.Fatalf("sandbox.Run build: %v", err)
		}

		outDir := filepath.Join(outRoot, "out")
		devDir := filepath.Join(outRoot, "dev")
		libDir, err := RelocateSharedLibs(outDir, devDir, "selfpkg", true)
		if err != nil {
			t.Fatalf("RelocateSharedLibs: %v", err)
		}
		if libDir == "" {
			t.Fatal("expected non-empty libDir for selfpkg")
		}
		if err := FinalizePlatformArtifacts(outDir, "selfpkg", "1.0", []string{libDir}); err != nil {
			t.Fatalf("FinalizePlatformArtifacts: %v", err)
		}

		binPath := filepath.Join(outDir, "usr/bin/selftool")
		soPath := filepath.Join(outDir, filepath.FromSlash(strings.TrimPrefix(libDir, "/")), "libself.so.1")
		for _, p := range []string{binPath, soPath} {
			rps := readELFRunpaths(t, p)
			joined := strings.Join(rps, ":")
			if strings.Contains(joined, SelfLibDirHashPlaceholder) {
				t.Fatalf("%s still contains placeholder in DT_RUNPATH: %q", p, joined)
			}
			if !strings.Contains(joined, libDir) {
				t.Fatalf("%s DT_RUNPATH %q missing self libDir %q", p, joined, libDir)
			}
		}

		// Execute with NO /usr/lib/libself.so.1 symlink and NO LD_LIBRARY_PATH,
		// proving side-by-side coexistence works via self DT_RUNPATH.
		res, err := Run(ctx, Config{
			WorkDir:      filepath.Join(tmp, "run"),
			UsrDir:       filepath.Join(outDir, "usr"),
			AllowHostUsr: true,
			OutDir:       filepath.Join(tmp, "run_out"),
			BuildCmd:     `test ! -e /usr/lib/libself.so.1 && /usr/bin/selftool | grep -qx "self=77"`,
		})
		if err != nil {
			t.Fatalf("running selftool without /usr/lib symlink failed: %v (stderr=%s)", err, res.Stderr)
		}
	})

	t.Run("no_shared_libs_strips_placeholder", func(t *testing.T) {
		tmp := t.TempDir()
		srcDir := filepath.Join(tmp, "src")
		outRoot := filepath.Join(tmp, "out")
		wrappersUsr := filepath.Join(tmp, "wrappers")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "hello.c"), []byte("#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		placeholder := SelfLibDirPlaceholder("plainpkg")
		depDir := "/usr/lib/bomtree/somedep-0123456789ab"
		if err := GenerateWrappers(filepath.Join(wrappersUsr, "lib/bomtree-wrappers/bin"), []string{placeholder, depDir}, ""); err != nil {
			t.Fatalf("GenerateWrappers: %v", err)
		}
		_, err := Run(ctx, Config{
			WorkDir:        filepath.Join(tmp, "work"),
			WrappersUsrDir: wrappersUsr,
			AllowHostUsr:   true,
			SrcMainDir:     srcDir,
			OutDir:         outRoot,
			BuildCmd: `
mkdir -p "$OUT/out/usr/bin"
gcc -Wl,--build-id=none -o "$OUT/out/usr/bin/hello" hello.c
`,
		})
		if err != nil {
			t.Fatalf("sandbox.Run build: %v", err)
		}
		outDir := filepath.Join(outRoot, "out")
		if err := FinalizePlatformArtifacts(outDir, "plainpkg", "1.0", []string{depDir}); err != nil {
			t.Fatalf("FinalizePlatformArtifacts: %v", err)
		}
		binPath := filepath.Join(outDir, "usr/bin/hello")
		joined := strings.Join(readELFRunpaths(t, binPath), ":")
		if strings.Contains(joined, SelfLibDirHashPlaceholder) {
			t.Fatalf("DT_RUNPATH still contains placeholder: %q", joined)
		}
		if !strings.Contains(joined, depDir) || !strings.Contains(joined, "/usr/lib") {
			t.Fatalf("DT_RUNPATH lost depDir or /usr/lib: %q", joined)
		}
		out, err := exec.Command(binPath).Output()
		if err != nil || strings.TrimSpace(string(out)) != "hi" {
			t.Fatalf("patched binary failed to run: err=%v out=%q", err, string(out))
		}
	})

	t.Run("middle_of_runpath_placeholder_handled", func(t *testing.T) {
		tmp := t.TempDir()
		srcC := filepath.Join(tmp, "mid.c")
		if err := os.WriteFile(srcC, []byte("#include <stdio.h>\nint main(void) { puts(\"mid\"); return 0; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		placeholder := SelfLibDirPlaceholder("midpkg")
		outDir := filepath.Join(tmp, "out")
		binDir := filepath.Join(outDir, "usr/bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(binDir, "mid")
		cmd := exec.Command("gcc",
			"-Wl,--enable-new-dtags",
			"-Wl,-rpath,/custom/path:"+placeholder+":/usr/lib",
			"-Wl,--build-id=none",
			"-o", binPath, srcC,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("gcc failed: %v\n%s", err, out)
		}

		// Strip when no shared libs were relocated (Subcase B3).
		if err := FinalizePlatformArtifacts(outDir, "midpkg", "1.0", nil); err != nil {
			t.Fatalf("FinalizePlatformArtifacts(strip): %v", err)
		}
		joined := strings.Join(readELFRunpaths(t, binPath), ":")
		if strings.Contains(joined, SelfLibDirHashPlaceholder) {
			t.Fatalf("middle placeholder not removed: %q", joined)
		}
		if joined != "/custom/path:/usr/lib" {
			t.Fatalf("unexpected DT_RUNPATH after middle strip: %q, want %q", joined, "/custom/path:/usr/lib")
		}
		out, err := exec.Command(binPath).Output()
		if err != nil || strings.TrimSpace(string(out)) != "mid" {
			t.Fatalf("patched mid binary failed: err=%v out=%q", err, string(out))
		}

		// Re-compile and test in-place replacement when self libDir exists.
		cmd = exec.Command("gcc",
			"-Wl,--enable-new-dtags",
			"-Wl,-rpath,/custom/path:"+placeholder+":/usr/lib",
			"-Wl,--build-id=none",
			"-o", binPath, srcC,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("gcc failed: %v\n%s", err, out)
		}
		realSelf := "/usr/lib/bomtree/midpkg-abcdef012345"
		if err := os.MkdirAll(filepath.Join(outDir, filepath.FromSlash(strings.TrimPrefix(realSelf, "/"))), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := FinalizePlatformArtifacts(outDir, "midpkg", "1.0", []string{realSelf}); err != nil {
			t.Fatalf("FinalizePlatformArtifacts(replace): %v", err)
		}
		joined = strings.Join(readELFRunpaths(t, binPath), ":")
		if joined != "/custom/path:"+realSelf+":/usr/lib" {
			t.Fatalf("unexpected DT_RUNPATH after middle replace: %q", joined)
		}
	})

	t.Run("sole_entry_placeholder_removed", func(t *testing.T) {
		tmp := t.TempDir()
		srcC := filepath.Join(tmp, "sole.c")
		if err := os.WriteFile(srcC, []byte("#include <stdio.h>\nint main(void) { puts(\"sole\"); return 0; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		placeholder := SelfLibDirPlaceholder("solepkg")
		outDir := filepath.Join(tmp, "out")
		binDir := filepath.Join(outDir, "usr/bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(binDir, "sole")
		cmd := exec.Command("gcc",
			"-Wl,--enable-new-dtags",
			"-Wl,-rpath,"+placeholder,
			"-Wl,--build-id=none",
			"-o", binPath, srcC,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("gcc failed: %v\n%s", err, out)
		}
		if err := FinalizePlatformArtifacts(outDir, "solepkg", "1.0", nil); err != nil {
			t.Fatalf("FinalizePlatformArtifacts(sole): %v", err)
		}
		rps := readELFRunpaths(t, binPath)
		if len(rps) != 0 {
			t.Fatalf("expected sole placeholder DT_RUNPATH to be removed, got %v", rps)
		}
		out, err := exec.Command(binPath).Output()
		if err != nil || strings.TrimSpace(string(out)) != "sole" {
			t.Fatalf("patched sole binary failed: err=%v out=%q", err, string(out))
		}
	})
}

// injectDynsymTailRef rewrites the first non-null SHT_DYNSYM entry's st_name
// to point at runpathVal + relOff inside .dynstr, simulating linker tail-merging.
func injectDynsymTailRef(t *testing.T, path string, placeholder string, relOffFunc func(oldStr string, start, end int) uint64) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("elf.NewFile(%s): %v", path, err)
	}
	defer ef.Close()

	var dynSec, dynsymSec *elf.Section
	for _, sec := range ef.Sections {
		if sec.Type == elf.SHT_DYNAMIC && dynSec == nil {
			dynSec = sec
		}
		if sec.Type == elf.SHT_DYNSYM && dynsymSec == nil {
			dynsymSec = sec
		}
	}
	if dynSec == nil || dynsymSec == nil {
		t.Fatalf("missing .dynamic or .dynsym in %s", path)
	}
	dynstrSec := ef.Sections[dynSec.Link]
	bo := ef.ByteOrder

	var entSize uint64 = 16
	var valOff uint64 = 8
	var symSize uint64 = 24
	if ef.Class == elf.ELFCLASS32 {
		entSize = 8
		valOff = 4
		symSize = 16
	}

	var runpathVal uint64
	var oldStr string
	found := false
	for off := uint64(0); off+entSize <= dynSec.Size; off += entSize {
		var tag int64
		var val uint64
		if ef.Class == elf.ELFCLASS64 {
			tag = int64(bo.Uint64(data[dynSec.Offset+off : dynSec.Offset+off+8]))
			val = bo.Uint64(data[dynSec.Offset+off+valOff : dynSec.Offset+off+entSize])
		} else {
			tag = int64(int32(bo.Uint32(data[dynSec.Offset+off : dynSec.Offset+off+4])))
			val = uint64(bo.Uint32(data[dynSec.Offset+off+valOff : dynSec.Offset+off+entSize]))
		}
		if tag == int64(elf.DT_NULL) {
			break
		}
		if tag == int64(elf.DT_RUNPATH) {
			runpathVal = val
			ds := dynstrSec.Offset + val
			nul := bytes.IndexByte(data[ds:dynstrSec.Offset+dynstrSec.Size], 0)
			if nul < 0 {
				t.Fatalf("unterminated DT_RUNPATH in %s", path)
			}
			oldStr = string(data[ds : ds+uint64(nul)])
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no DT_RUNPATH found in %s", path)
	}
	start, end, ok := findColonEntry(oldStr, placeholder)
	if !ok {
		t.Fatalf("placeholder %q not found in DT_RUNPATH %q", placeholder, oldStr)
	}
	if dynsymSec.Size < 2*symSize {
		t.Fatalf("expected at least 2 .dynsym entries in %s", path)
	}
	targetOff := runpathVal + relOffFunc(oldStr, start, end)
	bo.PutUint32(data[dynsymSec.Offset+symSize:dynsymSec.Offset+symSize+4], uint32(targetOff))
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	ds := dynstrSec.Offset + targetOff
	nul := bytes.IndexByte(data[ds:dynstrSec.Offset+dynstrSec.Size], 0)
	if nul < 0 {
		t.Fatalf("unterminated target string at %d", targetOff)
	}
	return string(data[ds : ds+uint64(nul)])
}

func readFirstDynsymName(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("elf.NewFile(%s): %v", path, err)
	}
	defer ef.Close()
	var dynsymSec *elf.Section
	for _, sec := range ef.Sections {
		if sec.Type == elf.SHT_DYNSYM {
			dynsymSec = sec
			break
		}
	}
	if dynsymSec == nil {
		t.Fatalf("missing .dynsym in %s", path)
	}
	dynstrSec := ef.Sections[dynsymSec.Link]
	var symSize uint64 = 24
	if ef.Class == elf.ELFCLASS32 {
		symSize = 16
	}
	nameOff := uint64(ef.ByteOrder.Uint32(data[dynsymSec.Offset+symSize : dynsymSec.Offset+symSize+4]))
	ds := dynstrSec.Offset + nameOff
	nul := bytes.IndexByte(data[ds:dynstrSec.Offset+dynstrSec.Size], 0)
	if nul < 0 {
		t.Fatalf("unterminated dynsym name at %d", nameOff)
	}
	return string(data[ds : ds+uint64(nul)])
}

func TestPatchELFSelfRunpathTailMergeProtection(t *testing.T) {
	compileMid := func(t *testing.T, dir, pkg string) (string, string) {
		t.Helper()
		srcC := filepath.Join(dir, "m.c")
		if err := os.WriteFile(srcC, []byte("#include <stdio.h>\nint main(void) { puts(\"ok\"); return 0; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		placeholder := SelfLibDirPlaceholder(pkg)
		binPath := filepath.Join(dir, "m")
		cmd := exec.Command("gcc",
			"-Wl,--enable-new-dtags",
			"-Wl,-rpath,/custom/path:"+placeholder+":/usr/lib",
			"-Wl,--build-id=none",
			"-o", binPath, srcC,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("gcc failed: %v\n%s", err, out)
		}
		return binPath, placeholder
	}

	t.Run("case_a_preserves_trailing_suffix_ref", func(t *testing.T) {
		tmp := t.TempDir()
		binPath, placeholder := compileMid(t, tmp, "tailok")
		realSelf := "/usr/lib/bomtree/tailok-abcdef012345"
		refStr := injectDynsymTailRef(t, binPath, placeholder, func(oldStr string, start, end int) uint64 {
			idx := strings.LastIndex(oldStr, "lib")
			if idx <= end {
				t.Fatalf("expected trailing /usr/lib after %d in %q", end, oldStr)
			}
			return uint64(idx)
		})
		if refStr != "lib" {
			t.Fatalf("injected ref = %q, want %q", refStr, "lib")
		}
		modified, err := patchELFSelfRunpath(binPath, placeholder, realSelf)
		if err != nil {
			t.Fatalf("patchELFSelfRunpath failed: %v", err)
		}
		if !modified {
			t.Fatal("expected binary to be modified")
		}
		if got := strings.Join(readELFRunpaths(t, binPath), ":"); got != "/custom/path:"+realSelf+":/usr/lib" {
			t.Fatalf("DT_RUNPATH = %q, want %q", got, "/custom/path:"+realSelf+":/usr/lib")
		}
		if got := readFirstDynsymName(t, binPath); got != "lib" {
			t.Fatalf("trailing dynsym ref mutated to %q, want %q", got, "lib")
		}
	})

	t.Run("case_a_refuses_overlap_inside_placeholder", func(t *testing.T) {
		tmp := t.TempDir()
		binPath, placeholder := compileMid(t, tmp, "tailbad")
		realSelf := "/usr/lib/bomtree/tailbad-abcdef012345"
		injectDynsymTailRef(t, binPath, placeholder, func(oldStr string, start, end int) uint64 {
			return uint64(end - 2)
		})
		before, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := patchELFSelfRunpath(binPath, placeholder, realSelf); err == nil {
			t.Fatal("expected error refusing overlapping .dynstr reference in Case A, got nil")
		}
		after, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("binary was modified despite returning an error")
		}
	})

	t.Run("subcase_b3_fallback_preserves_trailing_suffix_ref", func(t *testing.T) {
		tmp := t.TempDir()
		binPath, placeholder := compileMid(t, tmp, "b3ok")
		refStr := injectDynsymTailRef(t, binPath, placeholder, func(oldStr string, start, end int) uint64 {
			idx := strings.LastIndex(oldStr, "lib")
			if idx <= end {
				t.Fatalf("expected trailing /usr/lib after %d in %q", end, oldStr)
			}
			return uint64(idx)
		})
		if refStr != "lib" {
			t.Fatalf("injected ref = %q, want %q", refStr, "lib")
		}
		modified, err := patchELFSelfRunpath(binPath, placeholder, "")
		if err != nil {
			t.Fatalf("patchELFSelfRunpath failed: %v", err)
		}
		if !modified {
			t.Fatal("expected binary to be modified")
		}
		wantEntry := "/usr/lib" + strings.Repeat("/", len(placeholder)-len("/usr/lib"))
		wantRunpath := "/custom/path:" + wantEntry + ":/usr/lib"
		if got := strings.Join(readELFRunpaths(t, binPath), ":"); got != wantRunpath {
			t.Fatalf("DT_RUNPATH = %q, want %q", got, wantRunpath)
		}
		if got := readFirstDynsymName(t, binPath); got != "lib" {
			t.Fatalf("trailing dynsym ref mutated to %q, want %q", got, "lib")
		}
	})

	t.Run("subcase_b3_refuses_overlap_inside_placeholder", func(t *testing.T) {
		tmp := t.TempDir()
		binPath, placeholder := compileMid(t, tmp, "b3bad")
		injectDynsymTailRef(t, binPath, placeholder, func(oldStr string, start, end int) uint64 {
			return uint64(end - 2)
		})
		before, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := patchELFSelfRunpath(binPath, placeholder, ""); err == nil {
			t.Fatal("expected error refusing overlapping .dynstr reference in Subcase B3, got nil")
		}
		after, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("binary was modified despite returning an error")
		}
	})
}

func TestAuditELFRPATH(t *testing.T) {
	t.Run("self_linked_with_runpath_clean", func(t *testing.T) {
		tmp := t.TempDir()
		srcC := filepath.Join(tmp, "self.c")
		mainC := filepath.Join(tmp, "main.c")
		if err := os.WriteFile(srcC, []byte("int s(void) { return 1; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mainC, []byte("extern int s(void); int main(void) { return s(); }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(tmp, "out")
		selfDir := filepath.Join(outDir, "usr/lib/bomtree/okself-0123456789ab")
		binDir := filepath.Join(outDir, "usr/bin")
		if err := os.MkdirAll(selfDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		soPath := filepath.Join(selfDir, "libokself.so.1")
		if out, err := exec.Command("gcc", "-shared", "-fPIC", "-Wl,-soname,libokself.so.1", "-o", soPath, srcC).CombinedOutput(); err != nil {
			t.Fatalf("build so: %v\n%s", err, out)
		}
		binPath := filepath.Join(binDir, "app")
		if out, err := exec.Command("gcc", "-Wl,--enable-new-dtags", "-Wl,-rpath,/usr/lib/bomtree/okself-0123456789ab:/usr/lib", "-o", binPath, mainC, soPath).CombinedOutput(); err != nil {
			t.Fatalf("build app: %v\n%s", err, out)
		}

		issues, err := AuditELFRPATH(outDir)
		if err != nil {
			t.Fatalf("AuditELFRPATH: %v", err)
		}
		if len(issues) != 0 {
			t.Fatalf("expected 0 issues, got %+v", issues)
		}
	})

	t.Run("stripped_dep_runpath_reported", func(t *testing.T) {
		tmp := t.TempDir()
		srcC := filepath.Join(tmp, "dep.c")
		mainC := filepath.Join(tmp, "main.c")
		if err := os.WriteFile(srcC, []byte("int d(void) { return 2; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mainC, []byte("extern int d(void); int main(void) { return d(); }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		stagedUsr := filepath.Join(tmp, "staged_usr")
		depVirt := "/usr/lib/bomtree/dep-deadbeef0123"
		depDir := filepath.Join(stagedUsr, "lib/bomtree/dep-deadbeef0123")
		outDir := filepath.Join(tmp, "out")
		binDir := filepath.Join(outDir, "usr/bin")
		if err := os.MkdirAll(depDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		soPath := filepath.Join(depDir, "libdep.so.1")
		if out, err := exec.Command("gcc", "-shared", "-fPIC", "-Wl,-soname,libdep.so.1", "-o", soPath, srcC).CombinedOutput(); err != nil {
			t.Fatalf("build dep so: %v\n%s", err, out)
		}
		binPath := filepath.Join(binDir, "consumer")
		if out, err := exec.Command("gcc", "-Wl,--enable-new-dtags", "-Wl,-rpath,/usr/lib", "-o", binPath, mainC, soPath).CombinedOutput(); err != nil {
			t.Fatalf("build consumer: %v\n%s", err, out)
		}

		issues, err := AuditELFRPATH(outDir, stagedUsr)
		if err != nil {
			t.Fatalf("AuditELFRPATH: %v", err)
		}
		if len(issues) != 1 {
			t.Fatalf("expected 1 issue, got %+v", issues)
		}
		if issues[0].BinaryPath != "usr/bin/consumer" || issues[0].Needed != "libdep.so.1" || len(issues[0].ProviderDirs) != 1 || issues[0].ProviderDirs[0] != depVirt {
			t.Fatalf("unexpected issue: %+v", issues[0])
		}
	})

	t.Run("missing_self_runpath_reported", func(t *testing.T) {
		tmp := t.TempDir()
		srcC := filepath.Join(tmp, "self.c")
		mainC := filepath.Join(tmp, "main.c")
		if err := os.WriteFile(srcC, []byte("int s(void) { return 3; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mainC, []byte("extern int s(void); int main(void) { return s(); }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(tmp, "out")
		selfVirt := "/usr/lib/bomtree/noself-112233445566"
		selfDir := filepath.Join(outDir, "usr/lib/bomtree/noself-112233445566")
		binDir := filepath.Join(outDir, "usr/bin")
		if err := os.MkdirAll(selfDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		soPath := filepath.Join(selfDir, "libnoself.so.1")
		if out, err := exec.Command("gcc", "-shared", "-fPIC", "-Wl,-soname,libnoself.so.1", "-o", soPath, srcC).CombinedOutput(); err != nil {
			t.Fatalf("build so: %v\n%s", err, out)
		}
		binPath := filepath.Join(binDir, "app")
		if out, err := exec.Command("gcc", "-o", binPath, mainC, soPath).CombinedOutput(); err != nil {
			t.Fatalf("build app: %v\n%s", err, out)
		}

		issues, err := AuditELFRPATH(outDir)
		if err != nil {
			t.Fatalf("AuditELFRPATH: %v", err)
		}
		if len(issues) != 1 {
			t.Fatalf("expected 1 issue, got %+v", issues)
		}
		if issues[0].BinaryPath != "usr/bin/app" || issues[0].Needed != "libnoself.so.1" || len(issues[0].ProviderDirs) != 1 || issues[0].ProviderDirs[0] != selfVirt {
			t.Fatalf("unexpected issue: %+v", issues[0])
		}
	})

	t.Run("origin_private_lib_and_libc_clean", func(t *testing.T) {
		tmp := t.TempDir()
		srcC := filepath.Join(tmp, "priv.c")
		mainC := filepath.Join(tmp, "main.c")
		if err := os.WriteFile(srcC, []byte("int p(void) { return 4; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mainC, []byte("#include <stdio.h>\nextern int p(void); int main(void) { printf(\"%d\", p()); return 0; }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(tmp, "out")
		// Also place a same-named library under bomtree/ to verify $ORIGIN resolution counts as resolved.
		privDir := filepath.Join(outDir, "usr/lib/private")
		bomtreeDir := filepath.Join(outDir, "usr/lib/bomtree/privpkg-abcdef012345")
		binDir := filepath.Join(outDir, "usr/bin")
		for _, d := range []string{privDir, bomtreeDir, binDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		privSo := filepath.Join(privDir, "libpriv.so.1")
		if out, err := exec.Command("gcc", "-shared", "-fPIC", "-Wl,-soname,libpriv.so.1", "-o", privSo, srcC).CombinedOutput(); err != nil {
			t.Fatalf("build priv so: %v\n%s", err, out)
		}
		if err := os.WriteFile(filepath.Join(bomtreeDir, "libpriv.so.1"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(binDir, "privapp")
		if out, err := exec.Command("gcc", "-Wl,--enable-new-dtags", "-Wl,-rpath,$ORIGIN/../lib/private", "-o", binPath, mainC, privSo).CombinedOutput(); err != nil {
			t.Fatalf("build privapp: %v\n%s", err, out)
		}

		issues, err := AuditELFRPATH(outDir)
		if err != nil {
			t.Fatalf("AuditELFRPATH: %v", err)
		}
		if len(issues) != 0 {
			t.Fatalf("expected 0 issues with $ORIGIN private lib, got %+v", issues)
		}
	})
}

func TestPatchELFSelfRunpathPreservesSetuid(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not installed")
	}
	tmp := t.TempDir()
	srcC := filepath.Join(tmp, "main.c")
	if err := os.WriteFile(srcC, []byte("#include <stdio.h>\nint main(void) { puts(\"suid\"); return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(tmp, "out")
	binDir := filepath.Join(outDir, "usr/bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "sudo")
	placeholder := SelfLibDirPlaceholder("sudo")
	if out, err := exec.Command("gcc",
		"-Wl,--enable-new-dtags",
		"-Wl,-rpath,"+placeholder+":/usr/lib",
		"-o", binPath, srcC,
	).CombinedOutput(); err != nil {
		t.Fatalf("compile sudo: %v\n%s", err, out)
	}
	if err := os.Chmod(binPath, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	if err := FinalizePlatformArtifacts(outDir, "sudo", "1.9.17p2", nil); err != nil {
		t.Fatalf("FinalizePlatformArtifacts: %v", err)
	}
	info, err := os.Stat(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSetuid == 0 || info.Mode().Perm() != 0o755 {
		t.Fatalf("patched sudo mode = %v (%o), want setuid 0755", info.Mode(), info.Mode().Perm())
	}
}

type synthDynEntry struct {
	tag int64
	val uint64
}

// writeSyntheticELF64 writes a minimal valid 64-bit little-endian ELF file with
// sections: [0] SHT_NULL, [1] SHT_DYNAMIC (with configurable sh_link), [2] .shstrtab.
func writeSyntheticELF64(t *testing.T, path string, typ elf.Type, osabi elf.OSABI, dynLink uint32, entries []synthDynEntry) []byte {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	shstrtab := []byte("\x00.dynamic\x00.shstrtab\x00")
	dynNameOff := uint32(1)
	shstrNameOff := uint32(len("\x00.dynamic\x00"))

	dynOff := uint64(64)
	dynSize := uint64(len(entries) * 16)
	shstrOff := dynOff + dynSize
	shstrSize := uint64(len(shstrtab))
	shOff := shstrOff + shstrSize

	var buf bytes.Buffer
	hdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			0x7f, 'E', 'L', 'F',
			byte(elf.ELFCLASS64),
			byte(elf.ELFDATA2LSB),
			byte(elf.EV_CURRENT),
			byte(osabi),
		},
		Type:      uint16(typ),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     shOff,
		Ehsize:    64,
		Shentsize: 64,
		Shnum:     3,
		Shstrndx:  2,
	}
	if err := binary.Write(&buf, binary.LittleEndian, &hdr); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := binary.Write(&buf, binary.LittleEndian, uint64(e.tag)); err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&buf, binary.LittleEndian, e.val); err != nil {
			t.Fatal(err)
		}
	}
	buf.Write(shstrtab)

	sections := []elf.Section64{
		{
			Type: uint32(elf.SHT_NULL),
		},
		{
			Name:      dynNameOff,
			Type:      uint32(elf.SHT_DYNAMIC),
			Off:       dynOff,
			Size:      dynSize,
			Link:      dynLink,
			Addralign: 8,
			Entsize:   16,
		},
		{
			Name:      shstrNameOff,
			Type:      uint32(elf.SHT_STRTAB),
			Off:       shstrOff,
			Size:      shstrSize,
			Addralign: 1,
		},
	}
	for _, s := range sections {
		if err := binary.Write(&buf, binary.LittleEndian, &s); err != nil {
			t.Fatal(err)
		}
	}

	data := buf.Bytes()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}

	// Prove the fixture parses cleanly with debug/elf and contains SHT_DYNAMIC.
	ef, err := elf.Open(path)
	if err != nil {
		t.Fatalf("elf.Open(%s): %v", path, err)
	}
	defer ef.Close()
	if ef.SectionByType(elf.SHT_DYNAMIC) == nil {
		t.Fatalf("synthetic ELF %s missing SHT_DYNAMIC", path)
	}
	return data
}

func TestPatchELFSelfRunpathNonStandardELF(t *testing.T) {
	placeholder := SelfLibDirPlaceholder("guile")

	t.Run("guile_standalone_dynamic_without_dynstr", func(t *testing.T) {
		tmp := t.TempDir()
		outDir := filepath.Join(tmp, "out")
		goPath := filepath.Join(outDir, "usr/lib/guile/3.0/ccache/ice-9/and-let-star.go")
		before := writeSyntheticELF64(t, goPath, elf.ET_DYN, elf.ELFOSABI_STANDALONE, 0, []synthDynEntry{
			{tag: int64(elf.DT_INIT), val: 0x1000},
			{tag: 0x37146000, val: 0x00030000},
			{tag: int64(elf.DT_NULL), val: 0},
		})

		modified, err := patchELFSelfRunpath(goPath, placeholder, "")
		if err != nil {
			t.Fatalf("patchELFSelfRunpath returned error: %v", err)
		}
		if modified {
			t.Fatal("expected standalone ELF not to be modified")
		}
		after, err := os.ReadFile(goPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("standalone ELF bytes were modified")
		}

		// Also create a dummy relocated library directory so AuditELFRPATH scans all ELFs.
		dummyBomtree := filepath.Join(outDir, "usr/lib/bomtree/guile-0123456789ab")
		if err := os.MkdirAll(dummyBomtree, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dummyBomtree, "libguile-3.0.so.1"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := FinalizePlatformArtifacts(outDir, "guile", "3.0.12", nil); err != nil {
			t.Fatalf("FinalizePlatformArtifacts failed: %v", err)
		}
		issues, err := AuditELFRPATH(outDir)
		if err != nil {
			t.Fatalf("AuditELFRPATH failed: %v", err)
		}
		if len(issues) != 0 {
			t.Fatalf("expected 0 AuditELFRPATH issues, got %+v", issues)
		}
	})

	t.Run("sysv_dynamic_without_dynstr_or_runpath", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "nodystr.so")
		before := writeSyntheticELF64(t, p, elf.ET_DYN, elf.ELFOSABI_NONE, 0, []synthDynEntry{
			{tag: int64(elf.DT_INIT), val: 0x1000},
			{tag: int64(elf.DT_NULL), val: 0},
		})

		modified, err := patchELFSelfRunpath(p, placeholder, "")
		if err != nil {
			t.Fatalf("patchELFSelfRunpath returned error: %v", err)
		}
		if modified {
			t.Fatal("expected dynstr-less ELF without DT_RUNPATH not to be modified")
		}
		after, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("ELF bytes were modified")
		}
	})

	t.Run("sysv_dynamic_with_runpath_and_missing_dynstr_errors", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "badrunpath.so")
		writeSyntheticELF64(t, p, elf.ET_DYN, elf.ELFOSABI_NONE, 0, []synthDynEntry{
			{tag: int64(elf.DT_RUNPATH), val: 1},
			{tag: int64(elf.DT_NULL), val: 0},
		})

		if _, err := patchELFSelfRunpath(p, placeholder, ""); err == nil {
			t.Fatal("expected error for DT_RUNPATH with missing .dynstr link, got nil")
		}
	})

	t.Run("relocatable_elf_skipped", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "obj.o")
		writeSyntheticELF64(t, p, elf.ET_REL, elf.ELFOSABI_NONE, 0, []synthDynEntry{
			{tag: int64(elf.DT_RUNPATH), val: 1},
			{tag: int64(elf.DT_NULL), val: 0},
		})

		modified, err := patchELFSelfRunpath(p, placeholder, "")
		if err != nil {
			t.Fatalf("patchELFSelfRunpath returned error for ET_REL: %v", err)
		}
		if modified {
			t.Fatal("expected ET_REL ELF not to be modified")
		}
	})
}
