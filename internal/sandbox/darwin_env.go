package sandbox

import (
	"path/filepath"
	"sort"
	"strings"
)

const (
	// DarwinDeploymentTarget is the pinned MACOSX_DEPLOYMENT_TARGET for arm64 builds.
	DarwinDeploymentTarget = "14.0"

	// DarwinSandboxProfile denies outbound/inbound network access during Phase 2 builds
	// via macOS Seatbelt (sandbox-exec) on a best-effort basis.
	DarwinSandboxProfile = "(version 1)(allow default)(deny network*)"
)

// buildDarwinEnv constructs a scrubbed, deterministic environment for a native macOS Phase 2 build.
// It excludes host user environment variables (e.g. Homebrew paths, credentials, locale overrides).
func buildDarwinEnv(cfg Config, tmpDir, sdkRoot string) []string {
	var pathParts []string
	if cfg.WrappersUsrDir != "" {
		pathParts = append(pathParts, filepath.Join(cfg.WrappersUsrDir, "lib", "bomtree-wrappers", "bin"))
	}
	if cfg.UsrDir != "" {
		pathParts = append(pathParts, filepath.Join(cfg.UsrDir, "bin"))
	}
	pathParts = append(pathParts, "/usr/bin", "/bin")

	merged := map[string]string{
		"PATH":                     strings.Join(pathParts, ":"),
		"SOURCE_DATE_EPOCH":        "0",
		"ZERO_AR_DATE":             "1",
		"TZ":                       "UTC",
		"LC_ALL":                   "C.UTF-8",
		"MACOSX_DEPLOYMENT_TARGET": DarwinDeploymentTarget,
		"HOME":                     cfg.WorkDir,
		"TMPDIR":                   tmpDir,
		"BUILD":                    cfg.WorkDir,
		"SRC":                      cfg.SrcMainDir,
		"SRC_EXTRA":                filepath.Join(tmpDir, "src_extra"),
		"OUT":                      cfg.OutDir,
	}
	if sdkRoot != "" {
		merged["SDKROOT"] = sdkRoot
	}
	if cfg.UsrDir != "" {
		merged["CPATH"] = filepath.Join(cfg.UsrDir, "include")
		merged["LIBRARY_PATH"] = filepath.Join(cfg.UsrDir, "lib")
		merged["PKG_CONFIG_PATH"] = strings.Join([]string{
			filepath.Join(cfg.UsrDir, "lib", "pkgconfig"),
			filepath.Join(cfg.UsrDir, "share", "pkgconfig"),
		}, ":")
	}
	for k, v := range cfg.Env {
		merged[k] = v
	}

	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

// buildDarwinExecCommand returns the executable and arguments to run buildCmd under /bin/sh,
// wrapped with sandbox-exec network denial when sandboxExecPath is non-empty.
func buildDarwinExecCommand(sandboxExecPath, buildCmd string) (exe string, args []string, usedSandboxExec bool) {
	if sandboxExecPath != "" {
		return sandboxExecPath, []string{"-p", DarwinSandboxProfile, "/bin/sh", "-eu", "-c", buildCmd}, true
	}
	return "/bin/sh", []string{"-eu", "-c", buildCmd}, false
}

// mapDarwinWrapperLibDirs maps container-style /usr/... library paths to their actual
// staged host paths under usrDir when building natively on macOS without a mount namespace.
func mapDarwinWrapperLibDirs(usrDir string, libDirs []string) []string {
	if usrDir == "" || len(libDirs) == 0 {
		return libDirs
	}
	out := make([]string, len(libDirs))
	for i, d := range libDirs {
		if strings.HasPrefix(d, "/usr/") {
			out[i] = filepath.Join(usrDir, filepath.FromSlash(strings.TrimPrefix(d, "/usr/")))
		} else {
			out[i] = d
		}
	}
	return out
}
