//go:build darwin

package sandbox

import (
	"debug/macho"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GenerateWrappers creates executable macOS compiler/linker wrapper scripts in wrapperBinDir
// backed by Xcode CLT (xcrun -f) that inject -L<dir> and relative @loader_path LC_RPATH entries.
func GenerateWrappers(wrapperBinDir string, libDirs []string, targetCC string) error {
	if err := os.MkdirAll(wrapperBinDir, 0o755); err != nil {
		return err
	}

	ccFlagStr, ldFlagStr := buildDarwinWrapperFlags(libDirs)
	ccTools := []string{"cc", "clang", "clang++", "c++", "gcc", "g++"}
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
		script := buildDarwinCCWrapper(tool, ccFlagStr)
		if err := os.WriteFile(filepath.Join(wrapperBinDir, tool), []byte(script), 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(wrapperBinDir, "ld"), []byte(buildDarwinLDWrapper(ldFlagStr)), 0o755)
}

// RelocateSharedLibs implements Bomtree's proactive private @rpath/@loader_path layout
// for macOS Mach-O dynamic libraries (*.dylib), skipping *.dSYM bundles.
func RelocateSharedLibs(outDir, devDir, pkgName string, hasDevOutput bool) (string, error) {
	libDir, movedDylibs, err := relocateSharedLibsWithSpec(outDir, devDir, pkgName, hasDevOutput, libRelocSpec{
		isSharedLib:     isMachODylibName,
		isLinkerSymlink: isMachOLinkerSymlink,
		defaultLibDir:   "/usr/lib",
	})
	if err != nil {
		return "", err
	}
	// Set LC_ID_DYLIB to @rpath/<name> on every relocated dylib.
	for _, p := range movedDylibs {
		if !isMachOFile(p) {
			continue
		}
		args := darwinInstallNameIDArgs(filepath.Base(p), p)
		if out, err := exec.Command("/usr/bin/install_name_tool", args...).CombinedOutput(); err != nil {
			return "", fmt.Errorf("install_name_tool -id %s: %w: %s", p, err, strings.TrimSpace(string(out)))
		}
	}
	return libDir, nil
}

// FinalizePlatformArtifacts rewrites absolute Bomtree/build-dir/self-shipped LC_LOAD_DYLIB
// entries to @rpath/<name>, adds relative @loader_path LC_RPATH entries for depLibDirs, and
// applies deterministic ad-hoc code signatures to every Mach-O executable and dylib in outDir.
func FinalizePlatformArtifacts(outDir, pkgName, version string, depLibDirs []string) error {
	relocatedNames := collectRelocatedDylibNames(outDir)

	var machos []string
	err := filepath.WalkDir(outDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if isMachOFile(p) {
			machos = append(machos, p)
		}
		return nil
	})
	if err != nil {
		return err
	}

	for _, p := range machos {
		mf, err := macho.Open(p)
		if err != nil {
			continue
		}
		libs, _ := mf.ImportedLibraries()
		existingRPaths := extractMachORPaths(mf)
		_ = mf.Close()

		var editArgs []string
		for _, loadPath := range libs {
			if newTarget, ok := rewriteLoadDylibTarget(loadPath, outDir, relocatedNames); ok {
				editArgs = append(editArgs, "-change", loadPath, newTarget)
			}
		}

		isDylib := strings.HasSuffix(p, ".dylib") && strings.Contains(filepath.ToSlash(p), bomtreeLibMarker)
		for _, depDir := range depLibDirs {
			rp := darwinRPathForLibDir(depDir)
			if isDylib {
				rp = darwinSelfDylibRPath(p, depDir)
			}
			if rp == "" || existingRPaths[rp] {
				continue
			}
			editArgs = append(editArgs, "-add_rpath", rp)
			existingRPaths[rp] = true
		}

		if len(editArgs) > 0 {
			args := append(editArgs, p)
			if out, err := exec.Command("/usr/bin/install_name_tool", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("install_name_tool %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
		}

		csArgs := darwinCodesignArgs(pkgName, version, p)
		if out, err := exec.Command("/usr/bin/codesign", csArgs...).CombinedOutput(); err != nil {
			return fmt.Errorf("codesign %s: %w: %s", p, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// FinalizeSplitPlatformArtifacts finalizes Mach-O artifacts inside a single split directory.
func FinalizeSplitPlatformArtifacts(splitDir string, _ map[string]string, depLibDirs []string) error {
	return FinalizePlatformArtifacts(splitDir, "", "", depLibDirs)
}

func extractMachORPaths(mf *macho.File) map[string]bool {
	out := make(map[string]bool)
	for _, load := range mf.Loads {
		if rp, ok := load.(*macho.Rpath); ok {
			out[rp.Path] = true
		}
	}
	return out
}
