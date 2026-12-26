package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/store"
)

// GenerateWrappers creates executable compiler/linker wrapper scripts in wrapperBinDir
// that automatically embed -L<dir> and DT_RUNPATH (-Wl,--enable-new-dtags -Wl,-rpath,<dir>)
// pointing to every declared runtime library directory.
func GenerateWrappers(wrapperBinDir string, libDirs []string, targetCC string) error {
	if err := os.MkdirAll(wrapperBinDir, 0o755); err != nil {
		return err
	}

	// Deduplicate preserving order.
	seen := make(map[string]bool, len(libDirs))
	var unique []string
	for _, d := range libDirs {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		unique = append(unique, d)
	}

	var ccFlags, ldFlags []string
	for _, d := range unique {
		q := shellQuote(d)
		ccFlags = append(ccFlags, "-L"+q, "-Wl,--enable-new-dtags", "-Wl,-rpath,"+q)
		ldFlags = append(ldFlags, "-L"+q, "--enable-new-dtags", "-rpath", q)
	}
	// Ensure Bomtree /usr/lib (dev *.so symlinks, *.a archives, and self-shipped libs)
	// is searched before foreign-distro multiarch dirs (e.g. /usr/lib/x86_64-linux-gnu).
	ccFlags = append(ccFlags, "-L/usr/lib", "-Wl,--enable-new-dtags", "-Wl,-rpath,/usr/lib")
	ldFlags = append(ldFlags, "-L/usr/lib", "--enable-new-dtags", "-rpath", "/usr/lib")
	ccFlagStr := strings.Join(ccFlags, " ")
	ldFlagStr := strings.Join(ldFlags, " ")

	ccTools := []string{"cc", "gcc", "g++", "c++"}
	if targetCC != "" && !strings.Contains(targetCC, "/") {
		found := false
		for _, t := range ccTools {
			if t == targetCC {
				found = true
				break
			}
		}
		if !found {
			ccTools = append(ccTools, targetCC)
		}
	}

	for _, tool := range ccTools {
		realBin := "/usr/bin/" + tool
		script := buildCCWrapper(realBin, ccFlagStr)
		p := filepath.Join(wrapperBinDir, tool)
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			return err
		}
	}

	ldScript := buildLDWrapper("/usr/bin/ld", ldFlagStr)
	return os.WriteFile(filepath.Join(wrapperBinDir, "ld"), []byte(ldScript), 0o755)
}

func buildCCWrapper(realBin, flags string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "REAL=%s\n", shellQuote(realBin))
	if flags == "" {
		b.WriteString("exec \"$REAL\" \"$@\"\n")
		return b.String()
	}
	b.WriteString(`link=1
for arg in "$@"; do
  case "$arg" in
    -c|-S|-E|-M|-MM|-static|-r|-Wl,-r|-Wl,-relocatable|-nostdlib|-###|--help|--version|-v|-dumpversion|-dumpmachine|-print-*)
      link=0
      break
      ;;
  esac
done
if [ "$link" -eq 1 ]; then
`)
	fmt.Fprintf(&b, "  exec \"$REAL\" \"$@\" %s\n", flags)
	b.WriteString("fi\n")
	b.WriteString("exec \"$REAL\" \"$@\"\n")
	return b.String()
}

func buildLDWrapper(realBin, flags string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "REAL=%s\n", shellQuote(realBin))
	if flags == "" {
		b.WriteString("exec \"$REAL\" \"$@\"\n")
		return b.String()
	}
	b.WriteString(`for arg in "$@"; do
  case "$arg" in
    -r|-i|--relocatable|--help|--version|-v|-V)
      exec "$REAL" "$@"
      ;;
  esac
done
`)
	fmt.Fprintf(&b, "exec \"$REAL\" \"$@\" %s\n", flags)
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// isSharedLibName reports whether name is a shared object (*.so or *.so.*).
func isSharedLibName(name string) bool {
	return strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.")
}

// isLinkerSymlink reports whether an entry is an unversioned linker symlink (libfoo.so -> ...).
func isLinkerSymlink(name string, isSymlink bool) bool {
	return isSymlink && strings.HasSuffix(name, ".so")
}

// RelocateSharedLibs implements Bomtree's proactive private RPATH layout:
//  1. Scans outDir/usr/lib for shared libraries (*.so, *.so.*).
//  2. Computes a deterministic content hash over those shared library files.
//  3. Moves runtime shared objects into outDir/usr/lib/bomtree/<pkg>-<hash[:12]>/.
//  4. If hasDevOutput is true, moves unversioned linker symlinks (*.so) into both
//     dev/usr/lib/ and dev/<libDir>/ (so pkg-config libdir=<libDir> and wrapper -L<libDir>
//     flags find them while runtime-only out stays clean), and moves usr/include,
//     usr/lib/pkgconfig, and usr/lib/*.a into devDir (rewriting libdir=/usr/lib in .pc files).
//
// Returns the container-visible libDir (e.g. "/usr/lib/bomtree/libmath-a1b2c3d4e5f6")
// or "" if the package installs no shared libraries.
func RelocateSharedLibs(outDir, devDir, pkgName string, hasDevOutput bool) (string, error) {
	if pkgName == "glibc" || pkgName == "gcc" {
		if hasDevOutput {
			if err := moveDevArtifacts(outDir, devDir, "/usr/lib"); err != nil {
				return "", err
			}
		}
		return "", nil
	}
	usrLib := filepath.Join(outDir, "usr", "lib")
	dirEntries, err := os.ReadDir(usrLib)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}

	type libItem struct {
		name      string
		srcPath   string
		isSymlink bool
		target    string
		digest    string
	}
	var libs []libItem

	for _, de := range dirEntries {
		name := de.Name()
		if name == "bomtree" || name == "debug" || name == "pkgconfig" {
			continue
		}
		if !isSharedLibName(name) {
			continue
		}
		full := filepath.Join(usrLib, name)
		info, err := os.Lstat(full)
		if err != nil {
			return "", err
		}
		item := libItem{name: name, srcPath: full}
		if info.Mode()&os.ModeSymlink != 0 {
			tgt, err := os.Readlink(full)
			if err != nil {
				return "", err
			}
			item.isSymlink = true
			item.target = tgt
		} else if info.Mode().IsRegular() {
			sum, err := sha256File(full)
			if err != nil {
				return "", err
			}
			item.digest = sum
		} else {
			continue
		}
		libs = append(libs, item)
	}

	if len(libs) == 0 {
		return "", nil
	}

	sort.Slice(libs, func(i, j int) bool {
		return libs[i].name < libs[j].name
	})
	hashInput, err := json.Marshal(func() []map[string]string {
		out := make([]map[string]string, len(libs))
		for i, l := range libs {
			out[i] = map[string]string{
				"name":   l.name,
				"target": l.target,
				"sha256": l.digest,
			}
		}
		return out
	}())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(hashInput)
	shortHash := hex.EncodeToString(sum[:])[:12]

	safePkg := store.SafeName(pkgName)
	relDir := filepath.ToSlash(filepath.Join("usr", "lib", "bomtree", safePkg+"-"+shortHash))
	libDir := "/" + relDir
	dstLibDir := filepath.Join(outDir, filepath.FromSlash(relDir))
	if err := os.MkdirAll(dstLibDir, 0o755); err != nil {
		return "", err
	}

	for _, l := range libs {
		if hasDevOutput && isLinkerSymlink(l.name, l.isSymlink) {
			// Move unversioned linker symlink to dev output pointing into /usr/lib/bomtree/<pkg>-<hash>/<target>,
			// and also link it under dev/<libDir>/<name> so pkg-config libdir=<libDir> and wrapper -L<libDir>
			// flags find it before foreign-distro multiarch directories while runtime-only out stays clean.
			devLib := filepath.Join(devDir, "usr", "lib")
			if err := os.MkdirAll(devLib, 0o755); err != nil {
				return "", err
			}
			relTarget := l.target
			linkTarget := l.target
			if !strings.HasPrefix(linkTarget, "/") {
				relTarget = filepath.Base(l.target)
				linkTarget = libDir + "/" + relTarget
			}
			devLink := filepath.Join(devLib, l.name)
			_ = os.Remove(devLink)
			if err := os.Symlink(linkTarget, devLink); err != nil {
				return "", err
			}
			devRelLibDir := filepath.Join(devDir, filepath.FromSlash(relDir))
			if err := os.MkdirAll(devRelLibDir, 0o755); err != nil {
				return "", err
			}
			devPkgLink := filepath.Join(devRelLibDir, l.name)
			_ = os.Remove(devPkgLink)
			if err := os.Symlink(relTarget, devPkgLink); err != nil {
				return "", err
			}
			if err := os.Remove(l.srcPath); err != nil {
				return "", err
			}
			continue
		}
		dst := filepath.Join(dstLibDir, l.name)
		if err := os.Rename(l.srcPath, dst); err != nil {
			return "", err
		}
	}

	if hasDevOutput {
		if err := moveDevArtifacts(outDir, devDir, libDir); err != nil {
			return "", err
		}
	}

	// Clean up empty outDir/usr/lib if nothing remains.
	if rem, err := os.ReadDir(usrLib); err == nil && len(rem) == 0 {
		_ = os.Remove(usrLib)
	}
	return libDir, nil
}

func moveDevArtifacts(outDir, devDir, libDir string) error {
	// Move usr/include -> devDir/usr/include if present in outDir.
	srcInc := filepath.Join(outDir, "usr", "include")
	if info, err := os.Stat(srcInc); err == nil && info.IsDir() {
		dstInc := filepath.Join(devDir, "usr", "include")
		if err := moveMergeDir(srcInc, dstInc); err != nil {
			return err
		}
	}

	// Move usr/lib/pkgconfig -> devDir/usr/lib/pkgconfig and rewrite libdir=/usr/lib.
	srcPC := filepath.Join(outDir, "usr", "lib", "pkgconfig")
	if info, err := os.Stat(srcPC); err == nil && info.IsDir() {
		dstPC := filepath.Join(devDir, "usr", "lib", "pkgconfig")
		if err := moveMergeDir(srcPC, dstPC); err != nil {
			return err
		}
		if err := rewritePkgConfigLibdir(dstPC, libDir); err != nil {
			return err
		}
	}

	// Move static archives usr/lib/*.a -> devDir/usr/lib/*.a.
	srcLib := filepath.Join(outDir, "usr", "lib")
	if entries, err := os.ReadDir(srcLib); err == nil {
		for _, de := range entries {
			if strings.HasSuffix(de.Name(), ".a") {
				dstLib := filepath.Join(devDir, "usr", "lib")
				if err := os.MkdirAll(dstLib, 0o755); err != nil {
					return err
				}
				if err := os.Rename(filepath.Join(srcLib, de.Name()), filepath.Join(dstLib, de.Name())); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func moveMergeDir(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, de := range entries {
		sp := filepath.Join(src, de.Name())
		dp := filepath.Join(dst, de.Name())
		if de.IsDir() {
			if err := moveMergeDir(sp, dp); err != nil {
				return err
			}
		} else {
			_ = os.Remove(dp)
			if err := os.Rename(sp, dp); err != nil {
				return err
			}
		}
	}
	return os.Remove(src)
}

func rewritePkgConfigLibdir(pcDir, libDir string) error {
	entries, err := os.ReadDir(pcDir)
	if err != nil {
		return err
	}
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".pc") {
			continue
		}
		p := filepath.Join(pcDir, de.Name())
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		lines := strings.Split(string(raw), "\n")
		changed := false
		for i, line := range lines {
			if strings.TrimSpace(line) == "libdir=/usr/lib" || strings.TrimSpace(line) == "libdir=${exec_prefix}/lib" {
				lines[i] = "libdir=" + libDir
				changed = true
			}
		}
		if changed {
			if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
