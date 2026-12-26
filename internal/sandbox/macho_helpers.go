package sandbox

import (
	"debug/macho"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bomtree/bomtree-system/internal/store"
)

const bomtreeLibMarker = "/lib/bomtree/"

// isMachODylibName reports whether name is a Mach-O dynamic library (*.dylib),
// excluding *.dSYM debug symbol bundles.
func isMachODylibName(name string) bool {
	if strings.HasSuffix(name, ".dSYM") {
		return false
	}
	return strings.HasSuffix(name, ".dylib")
}

// isMachOLinkerSymlink reports whether a symlink is an unversioned linker alias
// (e.g. libssl.dylib -> libssl.3.dylib) rather than a versioned runtime symlink.
func isMachOLinkerSymlink(name string, isSymlink bool, target string) bool {
	if !isSymlink || !strings.HasSuffix(name, ".dylib") {
		return false
	}
	base := strings.TrimSuffix(name, ".dylib")
	// Versioned dylibs contain a dot-separated numeric version segment (e.g. libfoo.1, libfoo.1.2.3).
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && isAllDigits(base[dot+1:]) {
		return false
	}
	tgtBase := path.Base(target)
	return strings.HasSuffix(tgtBase, ".dylib") && tgtBase != name
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// darwinRPathForLibDir returns the relative @loader_path LC_RPATH for executables in
// usr/bin/ or usr/sbin/ inside a materialized Bomtree closure.
func darwinRPathForLibDir(libDir string) string {
	slash := filepath.ToSlash(libDir)
	if idx := strings.Index(slash, bomtreeLibMarker); idx >= 0 {
		sub := strings.Trim(slash[idx+len(bomtreeLibMarker):], "/")
		if sub != "" {
			return "@loader_path/../lib/bomtree/" + sub
		}
	}
	return libDir
}

// darwinDylibRPathForDep returns the relative @loader_path LC_RPATH for a dylib
// located inside usr/lib/bomtree/<pkg>-<hash>/ referencing a sibling dep directory.
func darwinDylibRPathForDep(depDir string) string {
	slash := filepath.ToSlash(depDir)
	if idx := strings.Index(slash, bomtreeLibMarker); idx >= 0 {
		sub := strings.Trim(slash[idx+len(bomtreeLibMarker):], "/")
		if sub != "" {
			return "@loader_path/../" + sub
		}
	}
	return depDir
}

// darwinSelfDylibRPath returns "@loader_path" when a relocated dylib references its own
// usr/lib/bomtree/<pkg>-<hash>/ directory, or "@loader_path/../<dep>" for sibling deps.
func darwinSelfDylibRPath(machoPath, depDir string) string {
	mSlash := filepath.ToSlash(machoPath)
	dSlash := filepath.ToSlash(depDir)
	mIdx := strings.Index(mSlash, bomtreeLibMarker)
	dIdx := strings.Index(dSlash, bomtreeLibMarker)
	if mIdx >= 0 && dIdx >= 0 {
		mSub := path.Dir(mSlash[mIdx+len(bomtreeLibMarker):])
		dSub := strings.Trim(dSlash[dIdx+len(bomtreeLibMarker):], "/")
		if mSub != "" && mSub == dSub {
			return "@loader_path"
		}
	}
	return darwinDylibRPathForDep(depDir)
}

func darwinRealCompilerTool(tool string) string {
	switch tool {
	case "gcc":
		return "clang"
	case "g++":
		return "clang++"
	default:
		return tool
	}
}

// buildDarwinWrapperFlags formats compiler and ld64 linker flags for macOS.
// It always includes -headerpad_max_install_names so install_name_tool can rewrite
// load commands and add @loader_path rpaths, and never emits GNU-only flags such as
// --enable-new-dtags.
func buildDarwinWrapperFlags(libDirs []string) (ccFlags, ldFlags string) {
	unique := dedupLibDirs(libDirs)
	cc := []string{"-Wl,-headerpad_max_install_names"}
	ld := []string{"-headerpad_max_install_names"}
	for _, d := range unique {
		qDir := shellQuote(d)
		rp := shellQuote(darwinRPathForLibDir(d))
		cc = append(cc, "-L"+qDir, "-Wl,-rpath,"+rp)
		ld = append(ld, "-L"+qDir, "-rpath", rp)
	}
	return strings.Join(cc, " "), strings.Join(ld, " ")
}

func buildDarwinCCWrapper(tool, flags string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "REAL=\"$(/usr/bin/xcrun -f %s)\"\n", shellQuote(darwinRealCompilerTool(tool)))
	if flags == "" {
		b.WriteString("exec \"$REAL\" \"$@\"\n")
		return b.String()
	}
	b.WriteString(`link=1
shared=0
nostdlib=0
nostartfiles=0
for arg in "$@"; do
  case "$arg" in
    -c|-S|-E|-M|-MM|-r|-Wl,-r|-###|--help|--version|-v|-dumpversion|-dumpmachine|-print-*)
      link=0
      break
      ;;
    -shared|-dynamiclib)
      shared=1
      ;;
    -nostdlib)
      nostdlib=1
      ;;
    -nostartfiles)
      nostartfiles=1
      ;;
  esac
done
if [ "$nostdlib" -eq 1 ] && { [ "$shared" -eq 0 ] || [ "$nostartfiles" -eq 1 ]; }; then
  link=0
fi
if [ "$link" -eq 1 ]; then
`)
	fmt.Fprintf(&b, "  exec \"$REAL\" \"$@\" %s\n", flags)
	b.WriteString("fi\n")
	b.WriteString("exec \"$REAL\" \"$@\"\n")
	return b.String()
}

func buildDarwinLDWrapper(flags string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("REAL=\"$(/usr/bin/xcrun -f ld)\"\n")
	if flags == "" {
		b.WriteString("exec \"$REAL\" \"$@\"\n")
		return b.String()
	}
	b.WriteString(`for arg in "$@"; do
  case "$arg" in
    -r|--help|--version|-v)
      exec "$REAL" "$@"
      ;;
  esac
done
`)
	fmt.Fprintf(&b, "exec \"$REAL\" \"$@\" %s\n", flags)
	return b.String()
}

func darwinCodesignArgs(pkgName, version, targetPath string) []string {
	ident := store.SafeName(pkgName)
	if version != "" {
		ident += "-" + store.SafeName(version)
	}
	return []string{"--force", "--sign", "-", "--timestamp=none", "--identifier", ident, targetPath}
}

func darwinInstallNameIDArgs(dylibName, targetPath string) []string {
	return []string{"-id", "@rpath/" + dylibName, targetPath}
}

func darwinInstallNameChangeArgs(oldName, newName, targetPath string) []string {
	return []string{"-change", oldName, newName, targetPath}
}

func darwinAddRPathArgs(rpath, targetPath string) []string {
	return []string{"-add_rpath", rpath, targetPath}
}

// isMachOFile reports whether path is a valid Mach-O binary or dynamic library.
func isMachOFile(p string) bool {
	f, err := macho.Open(p)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// MoveDSYMs moves any *.dSYM debug symbol bundles from outDir/usr/lib into debugDir/usr/lib.
func MoveDSYMs(outDir, debugDir string) error {
	srcLib, ok, err := lstatRealDir(outDir, "usr", "lib")
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	entries, err := os.ReadDir(srcLib)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, de := range entries {
		if !strings.HasSuffix(de.Name(), ".dSYM") {
			continue
		}
		dstLib := filepath.Join(debugDir, "usr", "lib")
		if err := os.MkdirAll(dstLib, 0o755); err != nil {
			return err
		}
		if err := os.Rename(filepath.Join(srcLib, de.Name()), filepath.Join(dstLib, de.Name())); err != nil {
			return err
		}
	}
	return nil
}

// collectRelocatedDylibNames returns the basenames of all *.dylib entries (files and
// symlinks) placed under outDir/usr/lib/bomtree/*/.
func collectRelocatedDylibNames(outDir string) map[string]bool {
	root := filepath.Join(outDir, "usr", "lib", "bomtree")
	pkgs, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	names := make(map[string]bool)
	for _, pkg := range pkgs {
		if !pkg.IsDir() {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(root, pkg.Name()))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".dylib") {
				names[e.Name()] = true
			}
		}
	}
	return names
}

// rewriteLoadDylibTarget converts an absolute load path referencing a Bomtree relocated
// library, a build-time outDir path, or a self-shipped relocated dylib (e.g. /usr/lib/libavcodec.61.dylib)
// to @rpath/<basename>. Returns ("", false) if the load path should be left untouched
// (e.g. /usr/lib/libSystem.B.dylib or /System/...).
func rewriteLoadDylibTarget(loadPath, outDir string, relocatedNames map[string]bool) (string, bool) {
	if strings.HasPrefix(loadPath, "@rpath/") || strings.HasPrefix(loadPath, "@loader_path/") || strings.HasPrefix(loadPath, "@executable_path/") {
		return "", false
	}
	slash := filepath.ToSlash(loadPath)
	outSlash := strings.TrimRight(filepath.ToSlash(outDir), "/")
	base := path.Base(slash)
	if !strings.HasSuffix(base, ".dylib") {
		return "", false
	}
	if strings.Contains(slash, bomtreeLibMarker) ||
		(outSlash != "" && strings.HasPrefix(slash, outSlash+"/")) ||
		relocatedNames[base] {
		return "@rpath/" + base, true
	}
	return "", false
}
