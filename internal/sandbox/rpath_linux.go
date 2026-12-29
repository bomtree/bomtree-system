//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
)

// GenerateWrappers creates executable compiler/linker wrapper scripts in wrapperBinDir
// that automatically embed -L<dir> and DT_RUNPATH (-Wl,--enable-new-dtags -Wl,-rpath,<dir>)
// pointing to every declared runtime library directory.
func GenerateWrappers(wrapperBinDir string, libDirs []string, targetCC string) error {
	if err := os.MkdirAll(wrapperBinDir, 0o755); err != nil {
		return err
	}

	unique := dedupLibDirs(libDirs)

	var ccFlags, ldFlags []string
	for _, d := range unique {
		q := shellQuote(d)
		if IsSelfLibDirPlaceholder(d) {
			ccFlags = append(ccFlags, "-Wl,--enable-new-dtags", "-Wl,-rpath,"+q)
			ldFlags = append(ldFlags, "--enable-new-dtags", "-rpath", q)
			continue
		}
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

// isSharedLibName reports whether name is a shared object (*.so or *.so.*).
func isSharedLibName(name string) bool {
	return strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.")
}

// isLinkerSymlink reports whether an entry is an unversioned linker symlink (libfoo.so -> ...).
func isLinkerSymlink(name string, isSymlink bool, _ string) bool {
	return isSymlink && strings.HasSuffix(name, ".so")
}

// RelocateSharedLibs implements Bomtree's proactive private RPATH layout for Linux ELF:
//  1. Scans outDir/usr/lib for shared libraries (*.so, *.so.*).
//  2. Computes a deterministic content hash over those shared library files.
//  3. Moves runtime shared objects into outDir/usr/lib/bomtree/<pkg>-<hash[:12]>/.
//  4. If hasDevOutput is true, moves unversioned linker symlinks (*.so) into both
//     dev/usr/lib/ and dev/<libDir>/, and moves usr/include, usr/lib/pkgconfig, and
//     usr/lib/*.a into devDir.
func RelocateSharedLibs(outDir, devDir, pkgName string, hasDevOutput bool) (string, error) {
	libDir, _, err := relocateSharedLibsWithSpec(outDir, devDir, pkgName, hasDevOutput, libRelocSpec{
		isSharedLib:     isSharedLibName,
		isLinkerSymlink: isLinkerSymlink,
		skipPackages:    map[string]bool{"glibc": true, "gcc": true},
		defaultLibDir:   "/usr/lib",
	})
	return libDir, err
}

// FinalizePlatformArtifacts patches reserved self-libDir DT_RUNPATH placeholders on Linux
// ELF binaries and shared libraries (or removes them when no shared libraries were relocated).
func FinalizePlatformArtifacts(outDir, pkgName, _ string, depLibDirs []string) error {
	return finalizeLinuxELFArtifacts(outDir, pkgName, depLibDirs)
}

// FinalizeSplitPlatformArtifacts patches multiple self/sibling split DT_RUNPATH placeholders
// on Linux ELF binaries and shared libraries in splitDir (stripping any entry mapped to "").
func FinalizeSplitPlatformArtifacts(splitDir string, placeholderToReal map[string]string, _ []string) error {
	return finalizeLinuxELFSplitArtifacts(splitDir, placeholderToReal)
}
