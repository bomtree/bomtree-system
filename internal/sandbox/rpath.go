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

func buildCCWrapper(realBin, flags string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "REAL=%s\n", shellQuote(realBin))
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
    -c|-S|-E|-M|-MM|-static|-r|-Wl,-r|-Wl,-relocatable|-###|--help|--version|-v|-dumpversion|-dumpmachine|-print-*)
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

func dedupLibDirs(libDirs []string) []string {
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
	return unique
}

// SelfLibDirHashPlaceholder is a 12-character sentinel matching the length of
// RelocateSharedLibs's 12-hex-char content hash. Tildes are used because they
// cannot appear in C/C++ symbol names or ELF symbol versioning, avoiding
// .dynstr tail-merging collisions with symbol suffixes such as "_" or "__".
// On Linux, GenerateWrappers reserves a DT_RUNPATH slot using
// SelfLibDirPlaceholder(pkgName) so FinalizePlatformArtifacts can patch the
// exact relocated libDir hash in place (or advance DT_RUNPATH past it when the
// package produces no shared libraries).
const SelfLibDirHashPlaceholder = "~~~~~~~~~~~~"

// SelfLibDirPlaceholder returns the fixed-length placeholder path reserved in
// DT_RUNPATH during Linux linking before RelocateSharedLibs computes the hash.
func SelfLibDirPlaceholder(pkgName string) string {
	return "/usr/lib/bomtree/" + store.SafeName(pkgName) + "-" + SelfLibDirHashPlaceholder
}

// IsSelfLibDirPlaceholder reports whether dir is a self-libDir DT_RUNPATH placeholder.
func IsSelfLibDirPlaceholder(dir string) bool {
	return strings.HasPrefix(dir, "/usr/lib/bomtree/") && strings.HasSuffix(dir, "-"+SelfLibDirHashPlaceholder)
}

type libRelocSpec struct {
	isSharedLib     func(name string) bool
	isLinkerSymlink func(name string, isSymlink bool, target string) bool
	skipPackages    map[string]bool
	defaultLibDir   string
}

// lstatRealDir checks each component of relParts under root using os.Lstat,
// refusing any symlink component so host-side post-processing cannot traverse
// out of a sandbox output directory via a crafted symlink.
func lstatRealDir(root string, relParts ...string) (string, bool, error) {
	cur := root
	for _, part := range relParts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return "", false, nil
			}
			return "", false, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("refusing symlinked path %s", cur)
		}
		if !info.IsDir() {
			return "", false, nil
		}
	}
	return cur, true, nil
}

func relocateSharedLibsWithSpec(outDir, devDir, pkgName string, hasDevOutput bool, spec libRelocSpec) (string, []string, error) {
	if spec.skipPackages[pkgName] {
		if hasDevOutput {
			if err := moveDevArtifacts(outDir, devDir, spec.defaultLibDir); err != nil {
				return "", nil, err
			}
		}
		return "", nil, nil
	}
	usrLib, ok, err := lstatRealDir(outDir, "usr", "lib")
	if err != nil {
		return "", nil, err
	}
	if !ok {
		return "", nil, nil
	}
	dirEntries, err := os.ReadDir(usrLib)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil, nil
		}
		return "", nil, err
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
		if !spec.isSharedLib(name) {
			continue
		}
		full := filepath.Join(usrLib, name)
		info, err := os.Lstat(full)
		if err != nil {
			return "", nil, err
		}
		item := libItem{name: name, srcPath: full}
		if info.Mode()&os.ModeSymlink != 0 {
			tgt, err := os.Readlink(full)
			if err != nil {
				return "", nil, err
			}
			item.isSymlink = true
			item.target = tgt
		} else if info.Mode().IsRegular() {
			sum, err := sha256File(full)
			if err != nil {
				return "", nil, err
			}
			item.digest = sum
		} else {
			continue
		}
		libs = append(libs, item)
	}

	if len(libs) == 0 {
		return "", nil, nil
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
		return "", nil, err
	}
	sum := sha256.Sum256(hashInput)
	shortHash := hex.EncodeToString(sum[:])[:12]

	safePkg := store.SafeName(pkgName)
	relDir := filepath.ToSlash(filepath.Join("usr", "lib", "bomtree", safePkg+"-"+shortHash))
	libDir := "/" + relDir
	if _, _, err := lstatRealDir(outDir, "usr", "lib", "bomtree"); err != nil {
		return "", nil, err
	}
	dstLibDir := filepath.Join(outDir, filepath.FromSlash(relDir))
	if err := os.MkdirAll(dstLibDir, 0o755); err != nil {
		return "", nil, err
	}

	var movedRegular []string
	for _, l := range libs {
		if hasDevOutput && spec.isLinkerSymlink(l.name, l.isSymlink, l.target) {
			devLib := filepath.Join(devDir, "usr", "lib")
			if err := os.MkdirAll(devLib, 0o755); err != nil {
				return "", nil, err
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
				return "", nil, err
			}
			devRelLibDir := filepath.Join(devDir, filepath.FromSlash(relDir))
			if err := os.MkdirAll(devRelLibDir, 0o755); err != nil {
				return "", nil, err
			}
			devPkgLink := filepath.Join(devRelLibDir, l.name)
			_ = os.Remove(devPkgLink)
			if err := os.Symlink(relTarget, devPkgLink); err != nil {
				return "", nil, err
			}
			if err := os.Remove(l.srcPath); err != nil {
				return "", nil, err
			}
			continue
		}
		dst := filepath.Join(dstLibDir, l.name)
		if err := os.Rename(l.srcPath, dst); err != nil {
			return "", nil, err
		}
		if !l.isSymlink {
			movedRegular = append(movedRegular, dst)
		}
	}

	if hasDevOutput {
		if err := moveDevArtifacts(outDir, devDir, libDir); err != nil {
			return "", nil, err
		}
	}

	// Clean up empty outDir/usr/lib if nothing remains.
	if rem, err := os.ReadDir(usrLib); err == nil && len(rem) == 0 {
		_ = os.Remove(usrLib)
	}
	return libDir, movedRegular, nil
}

// MoveDevArtifacts moves usr/include, usr/lib/pkgconfig (rewriting libdir to libDir),
// and usr/lib/*.a from outDir into devDir.
func MoveDevArtifacts(outDir, devDir, libDir string) error {
	return moveDevArtifacts(outDir, devDir, libDir)
}

func moveDevArtifacts(outDir, devDir, libDir string) error {
	// Move usr/include -> devDir/usr/include if present as a real directory.
	srcInc, ok, err := lstatRealDir(outDir, "usr", "include")
	if err != nil {
		return err
	}
	if ok {
		dstInc := filepath.Join(devDir, "usr", "include")
		if err := moveMergeDir(srcInc, dstInc); err != nil {
			return err
		}
	}

	// Move usr/lib/pkgconfig -> devDir/usr/lib/pkgconfig and rewrite libdir=/usr/lib.
	srcPC, ok, err := lstatRealDir(outDir, "usr", "lib", "pkgconfig")
	if err != nil {
		return err
	}
	if ok {
		dstPC := filepath.Join(devDir, "usr", "lib", "pkgconfig")
		if err := moveMergeDir(srcPC, dstPC); err != nil {
			return err
		}
		if err := rewritePkgConfigLibdir(dstPC, libDir); err != nil {
			return err
		}
	}

	// Move static archives usr/lib/*.a -> devDir/usr/lib/*.a.
	srcLib, ok, err := lstatRealDir(outDir, "usr", "lib")
	if err != nil {
		return err
	}
	if ok {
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
	}
	return nil
}

func moveMergeDir(src, dst string) error {
	sinfo, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if sinfo.Mode()&os.ModeSymlink != 0 || !sinfo.IsDir() {
		return fmt.Errorf("refusing non-directory or symlinked source %s", src)
	}
	if dinfo, derr := os.Lstat(dst); derr == nil && dinfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked destination %s", dst)
	}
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
		linfo, err := os.Lstat(sp)
		if err != nil {
			return err
		}
		if linfo.Mode()&os.ModeSymlink == 0 && linfo.IsDir() {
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
		if !strings.HasSuffix(de.Name(), ".pc") {
			continue
		}
		p := filepath.Join(pcDir, de.Name())
		linfo, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			continue
		}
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
