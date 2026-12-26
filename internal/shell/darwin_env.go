package shell

import (
	"os"
	"path/filepath"
	"sort"
)

// findClosureCACert looks for a CA bundle inside a materialized Bomtree closure tree.
func findClosureCACert(usrDir string) string {
	if usrDir == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(usrDir, "ssl", "cert.pem"),
		filepath.Join(usrDir, "etc", "ssl", "certs", "ca-certificates.crt"),
		filepath.Join(usrDir, "share", "ssl", "certs", "ca-certificates.crt"),
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// buildDarwinShellEnv builds the environment for a native macOS Bomtree shell.
// It uses a minimal system PATH (hiding /opt/homebrew and /usr/local) prefixed with
// the materialized closure's bin directory, preserves caller HOME/USER/TERM, sets
// BOMTREE_ENV, and sets SSL_CERT_FILE when a CA bundle exists inside the closure.
func buildDarwinShellEnv(cfg LaunchConfig, caCert string) []string {
	pathVal := filepath.Join(cfg.UsrDir, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin"
	env := map[string]string{
		"PATH":        pathVal,
		"BOMTREE_ENV": cfg.UsrDir,
	}
	if cfg.HomeDir != "" {
		env["HOME"] = cfg.HomeDir
	}
	if cfg.User != "" {
		env["USER"] = cfg.User
	}
	if cfg.Term != "" {
		env["TERM"] = cfg.Term
	}
	if caCert != "" {
		env["SSL_CERT_FILE"] = caCert
	}
	if info, err := os.Stat(filepath.Join(cfg.UsrDir, "share", "man")); err == nil && info.IsDir() {
		env["MANPATH"] = filepath.Join(cfg.UsrDir, "share", "man") + ":/usr/share/man"
	}
	if info, err := os.Stat(filepath.Join(cfg.UsrDir, "share", "terminfo")); err == nil && info.IsDir() {
		env["TERMINFO_DIRS"] = filepath.Join(cfg.UsrDir, "share", "terminfo") + ":/usr/share/terminfo"
	}
	for k, v := range cfg.Env {
		env[k] = v
	}

	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

// resolveDarwinShellCommand selects the command to execute inside a native macOS Bomtree shell.
func resolveDarwinShellCommand(cfg LaunchConfig, hostShell string) []string {
	if len(cfg.Command) > 0 {
		return cfg.Command
	}
	if hostShell != "" {
		return []string{hostShell}
	}
	return []string{"/bin/zsh"}
}
